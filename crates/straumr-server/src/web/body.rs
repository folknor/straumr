use super::{Reader, drive};
use crate::{BodyLimit, exchange::BodyBudget};
use futures_lite::{AsyncRead, AsyncReadExt, Stream, future::block_on, io::Cursor};
use std::{
    io::{self, Read},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    task::{Context, Poll, ready},
};

pub(super) type Packet = io::Result<Vec<u8>>;
pub(super) type Receiver = Pin<Box<async_channel::Receiver<Packet>>>;

pub(super) struct Incoming {
    /// Where each emptied packet goes back to the sender, to be filled again,
    /// so packets alternate between a few buffers instead of being freed here,
    /// often on another thread than the one that allocated them.
    pub(super) back: Option<async_channel::Sender<Vec<u8>>>,
    /// Whether the sender waits for the emptied packet as its demand for the
    /// next one. Otherwise it runs ahead on its own and the return may drop.
    pub(super) pull: bool,
    pub(super) data: Receiver,
    pub(super) pending: bool,
    pub(super) ended: bool,
    pub(super) current: Cursor<Vec<u8>>,
}
impl AsyncRead for Incoming {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.ended || out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let n = ready!(Pin::new(&mut self.current).poll_read(cx, out))?;
            if n > 0 {
                return Poll::Ready(Ok(n));
            }
            if !self.pending {
                let mut spent = std::mem::take(self.current.get_mut());
                self.current.set_position(0);
                spent.clear();
                match &self.back {
                    Some(back) if self.pull => back
                        .try_send(spent)
                        .map_err(|_| io::ErrorKind::UnexpectedEof)?,
                    Some(back) => {
                        drop(back.try_send(spent));
                    }
                    None => {}
                }
                self.pending = true;
            }
            let packet =
                ready!(self.data.as_mut().poll_next(cx)).ok_or(io::ErrorKind::UnexpectedEof)??;
            self.pending = false;
            if packet.is_empty() {
                self.ended = true;
                return Poll::Ready(Ok(0));
            }
            self.current = Cursor::new(packet);
        }
    }
}

/// Owned futures-io reader, suitable for forwarding directly to straumr-http.
pub struct Body {
    pub(super) source: Option<Reader>,
    pub(super) budget: BodyBudget,
    pub(super) known: Option<u64>,
    pub(super) failure: Arc<AtomicU16>,
}
impl AsyncRead for Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.failure.load(Ordering::Acquire) == 413 {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        let cap = self.budget.read_size(buf.len());
        let n = ready!(
            Pin::new(
                self.source
                    .as_mut()
                    .ok_or(io::ErrorKind::PermissionDenied)?
            )
            .poll_read(cx, &mut buf[..cap])
        )?;
        if self.budget.take(n).is_err() {
            self.failure.store(413, Ordering::Release);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "route limit",
            )));
        }
        Poll::Ready(Ok(n))
    }
}
impl From<Vec<u8>> for Body {
    fn from(data: Vec<u8>) -> Self {
        let len = data.len() as u64;
        let mut body = Self::new(Box::new(Cursor::new(data)), Arc::default());
        body.known = Some(len);
        body
    }
}
impl Body {
    pub(super) fn new(source: Reader, failure: Arc<AtomicU16>) -> Self {
        Self {
            source: Some(source),
            budget: BodyLimit(u64::MAX).streaming(),
            known: None,
            failure,
        }
    }
    /// Read synchronously, in a synchronous handler or layer, or on a thread
    /// of your own. Never block the task driving a Tokio connection, which
    /// supplies this reader's input.
    pub fn blocking(self) -> BlockingBody {
        BlockingBody(self)
    }
    /// Collect only up to the route limit and the caller's independent cap.
    pub async fn collect(mut self, cap: BodyLimit) -> io::Result<Vec<u8>> {
        self.budget.restrict_collection(cap);
        let mut data = Vec::new();
        // Incoming yields between packets. Growing the read buffer to its
        // capacity on each poll would repeatedly clear the same spare bytes.
        let mut buf = vec![0; self.budget.read_size(drive::BLOCK)];
        loop {
            let n = self.read(&mut buf).await?;
            if n == 0 {
                return Ok(data);
            }
            data.extend_from_slice(&buf[..n]);
        }
    }
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(self, cap: BodyLimit) -> io::Result<T> {
        serde_json::from_slice(&self.collect(cap).await?).map_err(io::Error::other)
    }
    #[cfg(feature = "form")]
    pub async fn form<T: serde::de::DeserializeOwned>(self, cap: BodyLimit) -> io::Result<T> {
        serde_urlencoded::from_bytes(&self.collect(cap).await?).map_err(io::Error::other)
    }
}

/// A [`Body`] for synchronous code, from [`Body::blocking`].
pub struct BlockingBody(Body);
impl Read for BlockingBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        block_on(futures_lite::AsyncReadExt::read(&mut self.0, buf))
    }
}
impl BlockingBody {
    /// The whole body, up to the route limit and this cap.
    pub fn collect(self, cap: BodyLimit) -> io::Result<Vec<u8>> {
        block_on(self.0.collect(cap))
    }
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(self, cap: BodyLimit) -> io::Result<T> {
        block_on(self.0.json(cap))
    }
    #[cfg(feature = "form")]
    pub fn form<T: serde::de::DeserializeOwned>(self, cap: BodyLimit) -> io::Result<T> {
        block_on(self.0.form(cap))
    }
}
