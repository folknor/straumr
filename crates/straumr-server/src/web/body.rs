use super::drive;
use crate::{
    BodyLimit,
    blocking::BodyError,
    exchange::{BodyBudget, UploadState, Waiting},
};
use futures_lite::{AsyncRead, AsyncReadExt, Stream, future::block_on, io::Cursor};
use std::{
    io::{self, Read},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

pub(super) type Packet = io::Result<Vec<u8>>;
pub(super) type Receiver = Pin<Box<async_channel::Receiver<Packet>>>;

/// The upload a driver feeds, packet by packet.
pub(super) struct Incoming {
    /// Where each emptied packet goes back to the driver, as the demand for
    /// the next one and to be filled again, so packets alternate between a few
    /// buffers instead of being freed here, often on another thread than the
    /// one that allocated them.
    pub(super) back: async_channel::Sender<Vec<u8>>,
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
                self.back
                    .try_send(spent)
                    .map_err(|_| io::ErrorKind::UnexpectedEof)?;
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

/// Where the bytes of a request body come from.
pub(super) trait Feed: Send {
    /// As [`AsyncRead::poll_read`]. With `blocks` the caller waits for the
    /// result on a thread of its own, so the peer may be waited for right here.
    fn poll_feed(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        blocks: bool,
    ) -> Poll<io::Result<usize>>;
}
impl<R: AsyncRead + Unpin + Send> Feed for R {
    fn poll_feed(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        _: bool,
    ) -> Poll<io::Result<usize>> {
        Pin::new(self).poll_read(cx, buf)
    }
}

/// Owned futures-io reader, suitable for forwarding directly to straumr-http.
/// It never blocks the thread that polls it, whichever that is.
pub struct Body {
    pub(super) source: Option<Box<dyn Feed>>,
    pub(super) budget: BodyBudget,
    pub(super) known: Option<u64>,
    pub(super) state: Arc<UploadState>,
    /// Set for good by [`blocking`](Self::blocking).
    blocks: bool,
    /// A read waits, and is woken when the state is closed, which its source
    /// may know nothing of.
    waits: bool,
}
impl Drop for Body {
    /// Nobody can ask for the rest, so nobody waits for it any longer, and a
    /// peer that is late with it has not failed the request.
    fn drop(&mut self) {
        // No need to wake whoever drops it.
        self.stop_waiting();
        self.state.close();
    }
}
impl AsyncRead for Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        // Whoever polled last need not be the one who does now.
        self.stop_waiting();
        if self.source.is_none() {
            return Poll::Ready(if buf.is_empty() || self.state.finished() {
                Ok(0)
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            });
        }
        if !self.state.open(!buf.is_empty())? {
            return Poll::Ready(Ok(0));
        }
        let cap = self.budget.read_size(buf.len());
        let blocks = self.blocks;
        let source = self.source.as_mut();
        let source = source.ok_or(io::ErrorKind::PermissionDenied)?;
        let polled = source.poll_feed(cx, &mut buf[..cap], blocks);
        if polled.is_pending() {
            self.waits = true;
            ready!(self.state.poll_closed(Waiting::Reader, cx));
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        let n = ready!(polled)?;
        if self.budget.take(n).is_err() {
            return Poll::Ready(Err(self.state.fail(BodyError::TooLarge)));
        }
        self.state.delivered(n)?;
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
    pub(super) fn new(source: Box<dyn Feed>, state: Arc<UploadState>) -> Self {
        Self {
            source: Some(source),
            budget: BodyBudget::streaming(BodyLimit(u64::MAX)),
            known: None,
            state,
            blocks: false,
            waits: false,
        }
    }
    fn stop_waiting(&mut self) {
        if std::mem::take(&mut self.waits) {
            self.state.stop_waiting(Waiting::Reader);
        }
    }
    /// Take the body away from whoever holds it, as if they had dropped it.
    pub(super) fn refuse(&mut self) {
        self.stop_waiting();
        self.state.close();
        self.source = None;
    }
    /// Read synchronously, in a synchronous handler or layer, or on a thread
    /// of your own. Never block the task driving a Tokio connection, which
    /// supplies this reader's input.
    pub fn blocking(mut self) -> BlockingBody {
        self.blocks = true;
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
