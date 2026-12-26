use super::*;
use crate::error::Unbuilt;
use futures_lite::{AsyncRead, AsyncReadExt, io::Cursor};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_base::panics::Contained;
use straumr_crypto::rng::{EntropySource, OsRng};

pub(crate) type Reader = Box<dyn AsyncRead + Unpin + Send>;

/// A replayable byte string or a one-shot reader. A declared length is checked
/// against EOF including a final read for excess bytes.
pub struct Body {
    pub(crate) length: Option<u64>,
    source: Source,
}
enum Source {
    Bytes(Arc<[u8]>),
    Stream(Reader),
}
impl Body {
    pub fn empty() -> Self {
        Self::bytes(Vec::new())
    }
    pub fn bytes(data: impl Into<Vec<u8>>) -> Self {
        let bytes = data.into();
        Self {
            length: Some(bytes.len() as u64),
            source: Source::Bytes(bytes.into()),
        }
    }
    /// Reads from `reader` as the connection takes it. That can happen in the task
    /// that drives the connection, and so can the drop of a reader whose request
    /// is over. Neither may block: least of all may it wait for another request of
    /// the same client, which can need this very connection or its place. See
    /// `Self::reader` for one that blocks as it reads.
    pub fn stream(reader: impl AsyncRead + Unpin + Send + 'static, length: Option<u64>) -> Self {
        Self {
            source: Source::Stream(Box::new(Guarded(Contained::new(reader)))),
            length,
        }
    }
    #[cfg(feature = "blocking")]
    /// Isolate potentially blocking reads from every socket pump.
    pub fn reader(reader: impl io::Read + Send + 'static, length: Option<u64>) -> Self {
        // A read that is under way has the reader itself, and drops it where it ends if nobody
        // waits for it any more. A panic there would end the process.
        let reader = Guarded(Contained::new(reader));
        Self::stream(
            blocking::Unblock::with_capacity(crate::limits::BLOCKING_READER_BUFFER, reader),
            length,
        )
    }
    #[cfg(feature = "tokio")]
    pub fn tokio(
        reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
        length: Option<u64>,
    ) -> Self {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        Self::stream(reader.compat(), length)
    }
    pub(crate) fn replay(&self) -> Option<Self> {
        match &self.source {
            Source::Bytes(bytes) => Some(Self {
                length: self.length,
                source: Source::Bytes(std::sync::Arc::<_>::clone(bytes)),
            }),
            Source::Stream(_) => None,
        }
    }
    pub(crate) fn open(self) -> Reader {
        match self.source {
            Source::Bytes(b) => Box::new(Cursor::new(b)),
            Source::Stream(source) => Box::new(Checked {
                source,
                left: self.length,
                last: None,
            }),
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        matches!(&self.source,Source::Bytes(b) if b.is_empty())
    }
}
/// The caller's reader. It goes wherever its request is dropped: with an answer
/// under way, beside other readers, in a task that is being taken down. A panic
/// there would cost other requests their answers, and a second one the process.
struct Guarded<R>(Contained<R>);
#[cfg(feature = "blocking")]
impl<R: io::Read> io::Read for Guarded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl<R: AsyncRead + Unpin> AsyncRead for Guarded<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

/// Only [`Checked`] says this. The reader's own error can look like a
/// [`BodyMismatch`] too, and is about something else.
#[derive(Debug)]
pub(crate) struct Missed(pub(crate) BodyMismatch);
impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Missed {}

struct Checked {
    source: Reader,
    left: Option<u64>,
    last: Option<u8>,
}
impl AsyncRead for Checked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Do not put the last promised byte on the wire until EOF has
        // confirmed the length. Otherwise a fast final could mask an
        // overlong file, including a file embedded in a multipart body.
        let Some(left) = self.left else {
            return Pin::new(&mut self.source).poll_read(cx, buf);
        };
        let missed = |mismatch| {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                Missed(mismatch),
            )))
        };
        if left == 0 && self.last.is_none() {
            let n = std::task::ready!(Pin::new(&mut self.source).poll_read(cx, &mut [0]))?;
            return if n == 0 {
                Poll::Ready(Ok(0))
            } else {
                missed(BodyMismatch::Long)
            };
        }
        if self.last.is_none() {
            let n = std::task::ready!(Pin::new(&mut self.source).poll_read(cx, buf))?;
            if n == 0 {
                return missed(BodyMismatch::Short);
            }
            if n as u64 > left {
                return missed(BodyMismatch::Long);
            }
            self.left = Some(left - n as u64);
            if (n as u64) < left {
                return Poll::Ready(Ok(n));
            }
            self.last = Some(buf[n - 1]);
            if n > 1 {
                return Poll::Ready(Ok(n - 1));
            }
        }
        let n = std::task::ready!(Pin::new(&mut self.source).poll_read(cx, &mut [0]))?;
        if n != 0 {
            return missed(BodyMismatch::Long);
        }
        buf[0] = self.last.take().unwrap();
        self.source = Box::new(futures_lite::io::empty());
        Poll::Ready(Ok(1))
    }
}

/// Streaming multipart/form-data with per-part length enforcement.
///
/// Its methods do not fail. The first part that cannot be sent takes the place of all
/// others, and [`Request::multipart`] returns the error, which is about a request
/// that was never sent, as those of [`Request`].
#[must_use]
pub struct Multipart {
    entropy: Arc<dyn EntropySource>,
    parts: Result<Vec<(String, Body)>>,
}
impl Default for Multipart {
    fn default() -> Self {
        Self {
            entropy: Arc::new(OsRng),
            parts: Ok(Vec::new()),
        }
    }
}
impl Multipart {
    pub fn new() -> Self {
        Self::default()
    }
    /// Draws the boundary between the parts from `source` instead of the system's
    /// [`OsRng`], once, in [`Request::multipart`]. Whoever can predict it can end a part
    /// from inside its content.
    // A setting of the client would come too late. The boundary is in the content type,
    // and a request is complete before a client sees it, so that an application can look
    // at its fields or sign them.
    pub fn with_entropy(mut self, source: Arc<dyn EntropySource>) -> Self {
        self.entropy = source;
        self
    }
    pub fn text(self, name: &str, value: impl Into<Vec<u8>>) -> Self {
        // The conversion is the caller's, and has no use any more.
        if self.parts.is_err() {
            return self;
        }
        self.part(name, None, "text/plain; charset=utf-8", Body::bytes(value))
    }
    pub fn part(mut self, name: &str, filename: Option<&str>, mime: &str, body: Body) -> Self {
        self.parts = self.parts.and_then(|mut parts| {
            parts.push((Self::head(name, filename, mime)?, body));
            Ok(parts)
        });
        self
    }
    fn head(name: &str, filename: Option<&str>, mime: &str) -> Result<String> {
        fn quote(s: &str) -> Result<String> {
            if s.chars().any(char::is_control) {
                return Err(Unbuilt::Invalid(InvalidRequest::PartName).into());
            }
            Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
        }
        HeaderValue::from_str(mime).map_err(|_| Unbuilt::Invalid(InvalidRequest::PartType))?;
        let mut head = format!("Content-Disposition: form-data; name=\"{}\"", quote(name)?);
        if let Some(file) = filename {
            head.push_str(&format!("; filename=\"{}\"", quote(file)?));
        }
        head.push_str(&format!("\r\nContent-Type: {mime}\r\n\r\n"));
        Ok(head)
    }
    pub(crate) fn finish(self) -> Result<(Body, String)> {
        let given = self.parts?;
        let mut salt = [0; 16];
        self.entropy
            .try_fill(&mut salt)
            .inspect_err(|_| {
                straumr_diagnostics::report!(straumr_diagnostics::Event::EntropyUnavailable);
            })
            .map_err(Unbuilt::Random)?;
        let boundary = format!("straumr-{:032x}", u128::from_le_bytes(salt));
        let mut len = Some(0u64);
        let mut parts = std::collections::VecDeque::new();
        for (head, body) in given {
            let prefix = format!("--{boundary}\r\n{head}").into_bytes();
            len = len
                .zip(body.length)
                .and_then(|(n, m)| n.checked_add(m)?.checked_add(prefix.len() as u64 + 2));
            parts.push_back(Box::new(
                Cursor::new(prefix)
                    .chain(body.open())
                    .chain(Cursor::new(b"\r\n")),
            ) as Reader);
        }
        let end = format!("--{boundary}--\r\n").into_bytes();
        len = len.and_then(|n| n.checked_add(end.len() as u64));
        parts.push_back(Box::new(Cursor::new(end)));
        Ok((
            Body::stream(Parts(parts), len),
            format!("multipart/form-data; boundary={boundary}"),
        ))
    }
}
struct Parts(std::collections::VecDeque<Reader>);
impl AsyncRead for Parts {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        while let Some(r) = self.0.front_mut() {
            let n = std::task::ready!(Pin::new(r).poll_read(cx, buf))?;
            if n != 0 {
                return Poll::Ready(Ok(n));
            }
            self.0.pop_front();
        }
        Poll::Ready(Ok(0))
    }
}

impl Body {
    /// Upload a fallible byte stream with backpressure. An error from the
    /// stream aborts this exchange, including when a length was supplied.
    pub fn chunks<S>(stream: S, length: Option<u64>) -> Self
    where
        S: futures_lite::Stream<Item = io::Result<Bytes>> + Send + 'static,
    {
        use futures_util::TryStreamExt;
        Self::stream(Box::pin(stream).into_async_read(), length)
    }
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};
    use std::{sync::mpsc, time::Duration};

    /// The request is given up while a thread reads for it, and that drops the reader.
    #[test]
    fn a_blocking_reader_that_panics_when_a_read_drops_it_stays_there() {
        /// What the reader panics with. It is only dropped where the panic is stopped.
        struct Stopped(mpsc::Sender<()>);
        impl Drop for Stopped {
            fn drop(&mut self) {
                self.0.send(()).unwrap();
                panic!("a payload that panics when it is dropped");
            }
        }
        struct Bomb {
            reads: mpsc::Sender<()>,
            go_on: mpsc::Receiver<()>,
            stopped: mpsc::Sender<()>,
        }
        impl io::Read for Bomb {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                let _told = self.reads.send(());
                let _released = self.go_on.recv();
                Ok(0)
            }
        }
        impl Drop for Bomb {
            fn drop(&mut self) {
                std::panic::panic_any(Stopped(self.stopped.clone()));
            }
        }
        const PATIENCE: Duration = Duration::from_secs(20);
        let (reads, reading) = mpsc::channel();
        let (release, go_on) = mpsc::channel();
        let (stopped, stops) = mpsc::channel();
        let bomb = Bomb {
            reads,
            go_on,
            stopped,
        };
        let mut reader = Body::reader(bomb, None).open();
        let first = block_on(poll_once(reader.read(&mut [0])));
        assert!(first.is_none());
        reading.recv_timeout(PATIENCE).unwrap();
        drop(reader);
        release.send(()).unwrap();
        stops.recv_timeout(PATIENCE).unwrap();
    }
}
