pub(crate) mod budget;
use super::*;
use crate::error::Unbuilt;
use futures_lite::{AsyncRead, AsyncReadExt, io::Cursor};
#[cfg(feature = "blocking")]
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
#[cfg(feature = "blocking")]
use straumr_base::wakers::QuietWaker;
use straumr_base::{nothing_locked, panics::Contained};
use straumr_crypto::rng::{EntropySource, OsRng};
#[cfg(feature = "blocking")]
use straumr_host::{NamedThread, ThreadRole};

pub(crate) type Reader = Box<dyn AsyncRead + Unpin + Send>;

/// Bounded admission to dedicated reader threads. Clones share both limits.
#[cfg(feature = "blocking")]
#[derive(Clone)]
pub struct ReaderService(Arc<crate::offload::Places>);

#[cfg(feature = "blocking")]
impl ReaderService {
    /// A running reader owns a pipe. A waiting reader owns only a registration.
    pub fn new(running: std::num::NonZeroUsize, waiting: std::num::NonZeroUsize) -> Self {
        Self(crate::offload::Places::bounded(
            running.get(),
            waiting.get(),
        ))
    }
}

#[cfg(feature = "blocking")]
impl Default for ReaderService {
    fn default() -> Self {
        static SHARED: std::sync::OnceLock<ReaderService> = std::sync::OnceLock::new();
        SHARED
            .get_or_init(|| Self::new(64.try_into().unwrap(), 1024.try_into().unwrap()))
            .clone()
    }
}

/// A replayable byte string or a one-shot reader. A declared length is checked
/// against EOF including a final read for excess bytes.
pub struct Body {
    source: Source,
}
enum Source {
    Bytes(Bytes),
    Stream(Reader, Option<u64>),
}
/// A checked zero-length reader needs no upload but remains a one-shot source.
pub(crate) enum Content {
    Bytes(Bytes),
    VerifiedEmpty,
    Stream(Reader, Option<std::num::NonZeroU64>),
}
impl Content {
    pub(crate) fn length(&self) -> Option<u64> {
        match self {
            Self::Bytes(b) => Some(b.len() as u64),
            Self::VerifiedEmpty => Some(0),
            Self::Stream(_, n) => n.map(std::num::NonZeroU64::get),
        }
    }
    fn replay_bytes(&self) -> Option<Bytes> {
        match self {
            Self::Bytes(bytes) => Some(bytes.clone()),
            Self::VerifiedEmpty | Self::Stream(..) => None,
        }
    }
    pub(crate) fn again(&self) -> Option<Self> {
        self.replay_bytes().map(Self::Bytes)
    }
    pub(crate) fn redirect(&self) -> Option<Body> {
        Some(Body {
            source: Source::Bytes(self.replay_bytes()?),
        })
    }
    pub(crate) fn open(self) -> Option<Producer> {
        Some(Producer(match self {
            Self::Bytes(b) if !b.is_empty() => Producing::Bytes(Cursor::new(b)),
            Self::Stream(source, n) => Producing::Stream(Checked::new(
                source,
                n.map(std::num::NonZeroU64::get),
            )),
            _ => return None,
        }))
    }
}

/// Only the source can certify that a nonempty block is the last one.
pub(crate) struct Producer(Producing);
enum Producing {
    Bytes(Cursor<Bytes>),
    Stream(Checked),
}
pub(crate) struct Block {
    pub size: usize,
    pub last: bool,
}
impl Producer {
    pub(crate) fn poll_block(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<Block>> {
        debug_assert!(!buf.is_empty());
        let block = match &mut self.0 {
            Producing::Bytes(bytes) => {
                let size = std::task::ready!(Pin::new(&mut *bytes).poll_read(cx, buf))?;
                Block {
                    size,
                    last: bytes.position() == bytes.get_ref().len() as u64,
                }
            }
            Producing::Stream(reader) => {
                let size = std::task::ready!(Pin::new(&mut *reader).poll_read(cx, buf))?;
                Block {
                    size,
                    last: size == 0 || (reader.left == Some(0) && reader.last.is_none()),
                }
            }
        };
        Poll::Ready(Ok(block))
    }
}

impl Body {
    pub fn empty() -> Self {
        Self::bytes(Vec::new())
    }
    pub fn bytes(data: impl Into<Bytes>) -> Self {
        Self {
            source: Source::Bytes(data.into()),
        }
    }
    /// Reads from `reader` as the connection takes it. That can happen in the task
    /// that drives the connection, and so can the drop of a reader whose request
    /// is over. Neither may block: least of all may it wait for another request of
    /// the same client, which can need this very connection or its place. See
    /// `Self::reader` for one that blocks as it reads.
    ///
    /// If the reader panics while the connection reads from it, its request fails, as it does with
    /// an error. One with a declared length of zero is read before there is a connection, and there
    /// the panic goes on in the task of the caller.
    pub fn stream(reader: impl AsyncRead + Unpin + Send + 'static, length: Option<u64>) -> Self {
        Self {
            source: Source::Stream(Box::new(Guarded(Contained::new(reader))), length),
        }
    }
    #[cfg(feature = "blocking")]
    /// Isolate potentially blocking reads from every socket pump.
    pub fn reader(reader: impl io::Read + Send + 'static, length: Option<u64>) -> Self {
        Self::reader_on(ReaderService::default(), reader, length)
    }

    #[cfg(feature = "blocking")]
    /// Charge the service on first read, including a zero-length probe. A full
    /// queue gives [`LocalKind::ReaderAdmission`] with [`io::ErrorKind::QuotaExceeded`].
    /// A thread that could not start gives [`LocalKind::ReaderThread`] with the OS error.
    pub fn reader_on(
        service: ReaderService,
        reader: impl io::Read + Send + 'static,
        length: Option<u64>,
    ) -> Self {
        Self::reader_thread(service, reader, length, NamedThread::new(ThreadRole::Read))
    }

    #[cfg(feature = "blocking")]
    fn reader_thread(
        service: ReaderService,
        reader: impl io::Read + Send + 'static,
        length: Option<u64>,
        thread: NamedThread,
    ) -> Self {
        let reader: BlockingSource = Contained::new(Box::new(reader));
        let start = Box::pin(async move {
            let place = service
                .0
                .take_reporting(|| {})
                .await
                .map_err(|e| ReaderRefusal::wrap(LocalKind::ReaderAdmission, e))?;
            Pipe::start(thread, reader, place)
                .map_err(|e| ReaderRefusal::wrap(LocalKind::ReaderThread, e))
        });
        Self::stream(
            Blocking {
                source: Startup::Waiting(start),
                waker: QuietWaker::new(),
            },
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
    pub(crate) fn length(&self) -> Option<u64> {
        match &self.source {
            Source::Bytes(b) => Some(b.len() as u64),
            Source::Stream(_, length) => *length,
        }
    }
    pub(crate) async fn prepare(self) -> Result<Content> {
        match self.source {
            Source::Bytes(bytes) => Ok(Content::Bytes(bytes)),
            Source::Stream(source, Some(0)) => {
                let mut reader = Checked::new(source, Some(0));
                reader.read(&mut [0]).await.map_err(Error::request_body)?;
                Ok(Content::VerifiedEmpty)
            }
            Source::Stream(source, length) => Ok(Content::Stream(
                source,
                length.and_then(std::num::NonZeroU64::new),
            )),
        }
    }
    pub(crate) fn open(self) -> Reader {
        match self.source {
            Source::Bytes(b) => Box::new(Cursor::new(b)),
            Source::Stream(source, length) => Box::new(Checked::new(source, length)),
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
impl<R: AsyncRead + Unpin> AsyncRead for Guarded<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        nothing_locked();
        let n = std::task::ready!(Pin::new(&mut *self.0).poll_read(cx, buf))?;
        // Checked and the upload pump both account for exactly this many bytes.
        Poll::Ready(checked(buf.len(), n))
    }
}

#[cfg(feature = "blocking")]
type BlockingSource = Contained<Box<dyn io::Read + Send>>;

#[cfg(feature = "blocking")]
struct Fill {
    bytes: Vec<u8>,
    // A cancelled read may leave an error or panic with a panicking destructor.
    outcome: Contained<Option<std::thread::Result<io::Result<usize>>>>,
    finished: Option<BlockingSource>,
}

#[cfg(feature = "blocking")]
struct Pipe {
    request: std::sync::mpsc::SyncSender<Vec<u8>>,
    reply: Pin<Box<async_channel::Receiver<Fill>>>,
    buffer: Option<Vec<u8>>,
    available: std::ops::Range<usize>,
    finished: Option<BlockingSource>,
}

#[cfg(feature = "blocking")]
impl Pipe {
    fn start(
        thread: NamedThread,
        mut reader: BlockingSource,
        place: crate::offload::Place,
    ) -> io::Result<Self> {
        // One buffer moves back and forth. Only the next poll can ask for
        // another read, so cancellation cannot start speculative work.
        let (request, work) = std::sync::mpsc::sync_channel::<Vec<u8>>(1);
        let (send, reply) = async_channel::bounded(1);
        thread.spawn(move || {
            let _place = place;
            while let Ok(mut bytes) = work.recv() {
                // panic: resume in the waiting task, or contain on cancellation.
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    let n = reader.read(&mut bytes)?;
                    checked(bytes.len(), n)
                }));
                let more = match &outcome {
                    Ok(Ok(n)) => *n != 0,
                    Ok(Err(e)) => e.kind() == io::ErrorKind::Interrupted,
                    Err(_) => false,
                };
                let mut fill = Fill {
                    bytes,
                    outcome: Contained::new(Some(outcome)),
                    finished: None,
                };
                if !more {
                    fill.finished = Some(reader);
                    let _sent = send.try_send(fill);
                    break;
                }
                if send.try_send(fill).is_err() {
                    break;
                }
            }
        })?;
        Ok(Self {
            request,
            reply: Box::pin(reply),
            buffer: Some(vec![0; crate::limits::BLOCKING_READER_BUFFER]),
            available: 0..0,
            finished: None,
        })
    }

    fn poll(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        use futures_lite::Stream;
        // After a failure `Checked` asks no more.
        if self.finished.is_some() {
            return Poll::Ready(Ok(0));
        }
        if self.available.is_empty() {
            if let Some(bytes) = self.buffer.take() {
                self.request
                    .try_send(bytes)
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            let mut fill = std::task::ready!(self.reply.as_mut().poll_next(cx))
                .ok_or(io::ErrorKind::BrokenPipe)?;
            self.finished = fill.finished;
            self.buffer = Some(fill.bytes);
            let result = fill
                .outcome
                .take()
                .expect("one receiver")
                // panic: resume the reader panic in the task waiting for this read.
                .unwrap_or_else(|panic| resume_unwind(panic));
            match result {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    straumr_base::panics::discard(error);
                    return straumr_time::come_again(cx);
                }
                result => self.available = 0..result?,
            }
        }
        let n = buf.len().min(self.available.len());
        let start = self.available.start;
        self.available.start += n;
        buf[..n].copy_from_slice(&self.buffer.as_ref().expect("filled buffer")[start..start + n]);
        Poll::Ready(Ok(n))
    }
}

/// Only startup can make this marker. The application reader can return
/// exactly the same I/O kinds once it runs.
#[cfg(feature = "blocking")]
#[derive(Debug)]
pub(crate) struct ReaderRefusal(pub(crate) LocalKind, pub(crate) io::Error);

#[cfg(feature = "blocking")]
impl ReaderRefusal {
    fn wrap(kind: LocalKind, error: io::Error) -> io::Error {
        io::Error::new(error.kind(), Self(kind, error))
    }
}

#[cfg(feature = "blocking")]
impl std::fmt::Display for ReaderRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&ErrorKind::Local(self.0), f)
    }
}

#[cfg(feature = "blocking")]
impl std::error::Error for ReaderRefusal where Self: Send + Sync + 'static {}

#[cfg(feature = "blocking")]
enum Startup {
    Waiting(Pin<Box<dyn Future<Output = io::Result<Pipe>> + Send>>),
    Running(Pipe),
    Refused,
}
#[cfg(feature = "blocking")]
struct Blocking {
    source: Startup,
    waker: QuietWaker,
}
#[cfg(feature = "blocking")]
impl AsyncRead for Blocking {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Self { source, waker } = self.get_mut();
        let mut cx = Context::from_waker(waker.of(cx.waker()));
        if let Startup::Waiting(start) = source {
            match std::task::ready!(start.as_mut().poll(&mut cx)) {
                Ok(pipe) => *source = Startup::Running(pipe),
                Err(error) => {
                    *source = Startup::Refused;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match source {
            Startup::Running(pipe) => pipe.poll(&mut cx, buf),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

/// The kind is that of an impossible count from any other stream, and the count is the source. The
/// type is apart from it: the reader's own error can hold the count of a stream that it reads from,
/// and that is no fault of the reader.
fn checked(offered: usize, reported: usize) -> io::Result<usize> {
    let count = straumr_base::Transfer::Read.check(offered, reported);
    count.map_err(|bad| io::Error::new(io::Error::from(bad).kind(), ImpossibleCount(bad)))
}

#[derive(Debug)]
pub(crate) struct ImpossibleCount(straumr_base::BadCount);
impl std::fmt::Display for ImpossibleCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request body reader returned more bytes than its buffer holds")
    }
}
impl std::error::Error for ImpossibleCount
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// The source of the error of a request whose reader panicked while the connection read from it.
#[derive(Debug)]
pub(crate) struct Panicked;
impl std::fmt::Display for Panicked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the reader of the request body panicked")
    }
}
impl std::error::Error for Panicked where Self: Send + Sync + 'static {}

/// Only [`Checked`] says this. The reader's own error can look like a
/// [`BodyMismatch`] too, and is about something else.
#[derive(Debug)]
pub(crate) struct Missed(pub(crate) BodyMismatch);
impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Missed where Self: Send + Sync + 'static {}

struct Checked {
    source: Reader,
    left: Option<u64>,
    last: Option<u8>,
    /// How it failed. A source that has given an error can say next that it has ended, and a
    /// body that is cut short must never look whole.
    failed: Option<io::ErrorKind>,
}
impl Checked {
    fn new(source: Reader, left: Option<u64>) -> Self {
        Self {
            source,
            left,
            last: None,
            failed: None,
        }
    }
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
        if let Some(kind) = self.failed {
            return Poll::Ready(Err(kind.into()));
        }
        // It stays if the source panics.
        self.failed = Some(io::ErrorKind::BrokenPipe);
        let read = self.poll_checked(cx, buf);
        self.failed = match &read {
            // An interrupted read is made again.
            Poll::Ready(Err(e)) if e.kind() != io::ErrorKind::Interrupted => Some(e.kind()),
            _ => None,
        };
        read
    }
}
impl Checked {
    fn poll_checked(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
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
///
/// Names and file names are written as browsers do it, by the HTML standard: `"` is `%22`,
/// CR is `%0D` and LF is `%0A`, and nothing else is escaped, neither a backslash nor `%` itself. So a
/// server cannot tell `"` from `%22`. Every line break in a name, though not in a file name, becomes
/// CR LF first. Any other control character is a mistake.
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
        self.part(
            name,
            None,
            "text/plain; charset=utf-8",
            Body::bytes(value.into()),
        )
    }
    pub fn part(mut self, name: &str, filename: Option<&str>, mime: &str, body: Body) -> Self {
        self.parts = self.parts.and_then(|mut parts| {
            parts.push((Self::head(name, filename, mime)?, body));
            Ok(parts)
        });
        self
    }
    fn head(name: &str, filename: Option<&str>, mime: &str) -> Result<String> {
        // A server that knows no escapes would take a quote behind a backslash for the end of
        // the name, and what follows for parameters.
        fn quote(s: &str) -> Result<String> {
            if s.chars()
                .any(|c| c.is_control() && !matches!(c, '\r' | '\n'))
            {
                return Err(Unbuilt::Invalid(BuildError::PartName).into());
            }
            Ok(s.replace('"', "%22")
                .replace('\r', "%0D")
                .replace('\n', "%0A"))
        }
        let name = name
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', "\r\n");
        HeaderValue::from_str(mime).map_err(|_| Unbuilt::Invalid(BuildError::PartType))?;
        let mut head = format!("Content-Disposition: form-data; name=\"{}\"", quote(&name)?);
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
                straumr_diagnostics::report!(straumr_crypto::telemetry::Event::EntropyUnavailable);
            })
            .map_err(Unbuilt::Random)?;
        let boundary = format!("straumr-{:032x}", u128::from_le_bytes(salt));
        let mut len = Some(0u64);
        let mut parts = std::collections::VecDeque::new();
        for (head, body) in given {
            let prefix = format!("--{boundary}\r\n{head}").into_bytes();
            len = len
                .zip(body.length())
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
        // into_async_read skips every ready empty chunk in the same poll.
        // Even a stream of only empty chunks must let the connection check
        // its deadlines and drive the other requests.
        let mut stream = Box::pin(stream);
        let chunks = futures_lite::stream::poll_fn(move |cx| {
            for _ in 0..crate::limits::EMPTY_CHUNKS {
                match stream.as_mut().poll_next(cx) {
                    Poll::Ready(Some(Ok(bytes))) if bytes.is_empty() => {}
                    next => return next,
                }
            }
            straumr_time::repoll(cx.waker());
            Poll::Pending
        });
        Self::stream(chunks.into_async_read(), length)
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};

    #[test]
    fn only_verified_final_blocks_end_with_the_last_byte() {
        block_on(async {
            for width in 1..=9 {
                for declared in [None, Some(8)] {
                    let bytes = b"12345678";
                    let mut producer = Body::stream(Cursor::new(bytes), declared)
                        .prepare()
                        .await
                        .unwrap()
                        .open()
                        .unwrap();
                    let mut out = Vec::new();
                    let mut buf = vec![0; width];
                    loop {
                        let block = std::future::poll_fn(|cx| producer.poll_block(cx, &mut buf))
                            .await
                            .unwrap();
                        out.extend_from_slice(&buf[..block.size]);
                        if block.last {
                            assert_eq!(block.size == 0, declared.is_none());
                            break;
                        }
                        assert!(block.size > 0);
                        if declared.is_some() {
                            assert!(out.len() < bytes.len());
                        }
                    }
                    assert_eq!(out, bytes);
                }
            }
        });
    }

    /// Whatever the source says after its error, and whether the length was given or not.
    #[test]
    fn a_body_that_has_failed_never_ends_well() {
        struct Fails(u8);
        impl Fails {
            fn next(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => {
                        buf[0] = 7;
                        Ok(1)
                    }
                    2 => Err(io::ErrorKind::PermissionDenied.into()),
                    _ => Ok(0),
                }
            }
        }
        impl AsyncRead for Fails {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(self.next(buf))
            }
        }
        #[cfg(feature = "blocking")]
        impl io::Read for Fails {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.next(buf)
            }
        }
        let fails = |mut body: Reader, kind| {
            let mut bytes = Vec::new();
            for _ in 0..3 {
                let read = block_on(body.read_to_end(&mut bytes));
                assert_eq!(read.unwrap_err().kind(), kind);
            }
            bytes
        };
        for length in [None, Some(1), Some(2)] {
            let chunks = || {
                let bytes = Ok(Bytes::from_static(&[7]));
                futures_lite::stream::iter([bytes, Err(io::ErrorKind::PermissionDenied.into())])
            };
            for body in [
                Body::stream(Fails(0), length),
                Body::chunks(chunks(), length),
                #[cfg(feature = "blocking")]
                Body::reader(Fails(0), length),
                #[cfg(feature = "blocking")]
                Multipart::new()
                    .part("a", None, "a/b", Body::reader(Fails(0), length))
                    .finish()
                    .unwrap()
                    .0,
            ] {
                fails(body.open(), io::ErrorKind::PermissionDenied);
            }
        }
        // It is too long, and then there is no more.
        for (bytes, length) in [("ab", 0), ("ab", 1)] {
            let source = futures_lite::stream::iter(
                bytes
                    .bytes()
                    .take(usize::try_from(length).unwrap() + 1)
                    .map(|b| Ok(Bytes::from(vec![b]))),
            );
            let body = Body::chunks(source, Some(length)).open();
            assert_eq!(fails(body, io::ErrorKind::InvalidData), b"");
        }
        // Nor does one end well whose reader has panicked.
        struct Panics(bool);
        impl AsyncRead for Panics {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                assert!(std::mem::replace(&mut self.0, true), "reader");
                Poll::Ready(Ok(0))
            }
        }
        let mut body = Body::stream(Panics(false), None).open();
        let read = std::panic::AssertUnwindSafe(|| block_on(body.read(&mut [0])));
        assert!(std::panic::catch_unwind(read).is_err());
        fails(body, io::ErrorKind::BrokenPipe);
    }

    /// The multipart/form-data encoding algorithm of the HTML standard.
    #[test]
    fn the_names_of_parts_are_written_as_browsers_do_it() {
        use straumr_test_support::multipart as plain;
        for (name, sent, filename, file) in [
            ("a", "a", "b.txt", "b.txt"),
            (
                "a\"; filename=\"x",
                "a%22; filename=%22x",
                "\"\"",
                "%22%22",
            ),
            ("a\\", "a\\", "C:\\b\\", "C:\\b\\"),
            ("a\\\"", "a\\%22", "%22%", "%22%"),
            (
                "a\nb\rc\r\nd\n\r",
                "a%0D%0Ab%0D%0Ac%0D%0Ad%0D%0A%0D%0A",
                "a\nb\rc\r\nd",
                "a%0Ab%0Dc%0D%0Ad",
            ),
            ("bl\u{e5} b;c", "bl\u{e5} b;c", "", ""),
        ] {
            let (body, kind) = Multipart::new()
                .part(name, Some(filename), "a/b", Body::bytes("data"))
                .finish()
                .unwrap();
            let mut wire = Vec::new();
            block_on(body.open().read_to_end(&mut wire)).unwrap();
            let head = format!(
                "\r\nContent-Disposition: form-data; name=\"{sent}\"; filename=\"{file}\"\r\nContent-Type: a/b\r\n\r\n"
            );
            let text = std::str::from_utf8(&wire).unwrap();
            assert!(text.contains(&head), "{text}");
            let limits = plain::Limits {
                parts: 1,
                header: 1000,
                part: 1000,
                total: 1000,
            };
            let boundary = kind.split_once("boundary=").unwrap().1;
            let form = plain::read(&wire, boundary, limits, |_| Default::default());
            assert_eq!((form.end, form.parts.len()), (plain::End::Good, 1));
            assert_eq!(form.parts[0].head.name, sent);
            assert_eq!(form.parts[0].head.filename.as_deref(), Some(file));
        }
    }

    #[test]
    fn empty_upload_chunks_yield_without_ending_the_body() {
        let count = crate::limits::EMPTY_CHUNKS;
        let empty = std::iter::repeat_with(|| Ok(Bytes::new())).take(count);
        let data = [Ok(Bytes::from_static(b"a")), Ok(Bytes::from_static(b"b"))];
        let chunks = futures_lite::stream::iter(empty.chain(data));
        let mut body = Body::chunks(chunks, Some(2)).open();
        assert!(block_on(poll_once(body.read(&mut [0]))).is_none());
        let mut bytes = Vec::new();
        block_on(body.read_to_end(&mut bytes)).unwrap();
        assert_eq!(bytes, b"ab");
    }

    #[test]
    fn an_upload_cannot_count_more_bytes_than_the_buffer_holds() {
        struct TooMany;
        impl AsyncRead for TooMany {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len() + 1))
            }
        }
        for length in [None, Some(2), Some(3)] {
            let mut body = Body::stream(TooMany, length).open();
            let error = block_on(body.read(&mut [0])).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let count = error.get_ref().and_then(std::error::Error::source).unwrap();
            let count: &straumr_base::BadCount = count.downcast_ref().unwrap();
            assert_eq!((count.offered, count.reported), (1, 2));
            let error = Error::request_body(error);
            assert!(format!("{error:?}").contains("ImpossibleCount"));
            let shown = straumr_base::OperatorError::new(&error, crate::known).to_string();
            assert!(shown.contains("ImpossibleCount"), "{shown}");
            assert!(matches!(
                error.body_failure(),
                Some(RequestBodyFailure::ImpossibleCount)
            ));
        }
        // The count of a stream that the reader reads from is the reader's own error.
        let below = straumr_base::Transfer::Read.check(1, 2).unwrap_err();
        let error = Error::request_body(below.into());
        assert!(matches!(
            error.body_failure(),
            Some(RequestBodyFailure::Reader(_))
        ));
    }
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};
    use std::sync::mpsc;
    use straumr_test_support::hostile::{Dropped, Payload};

    #[test]
    fn a_blocking_upload_reuses_the_buffer_across_partial_reads() {
        let bytes: Vec<_> = (0..=255)
            .cycle()
            .take(2 * crate::limits::BLOCKING_READER_BUFFER + 7)
            .collect();
        let mut reader =
            Body::reader(io::Cursor::new(bytes.clone()), Some(bytes.len() as u64)).open();
        let mut chunk = [0; 997];
        let mut got = Vec::new();
        loop {
            let n = block_on(reader.read(&mut chunk)).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(got, bytes);
    }

    #[test]
    fn a_blocking_upload_stops_at_the_first_eof() {
        struct Growing(u8);
        impl io::Read for Growing {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 | 3 => {
                        buf[0] = self.0;
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        for length in [None, Some(1)] {
            let mut body = Body::reader(Growing(0), length).open();
            let mut bytes = Vec::new();
            block_on(body.read_to_end(&mut bytes)).unwrap();
            assert_eq!(bytes, [1]);
        }
    }

    #[test]
    fn a_blocking_upload_retries_an_interrupted_eof_probe() {
        struct Interrupted(u8);
        impl io::Read for Interrupted {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => {
                        buf[0] = 7;
                        Ok(1)
                    }
                    2 => Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        Payload::depth(2),
                    )),
                    _ => Ok(0),
                }
            }
        }
        let mut body = Body::reader(Interrupted(0), Some(1)).open();
        let mut bytes = Vec::new();
        block_on(body.read_to_end(&mut bytes)).unwrap();
        assert_eq!(bytes, [7]);
    }

    #[test]
    fn a_blocking_upload_checks_counts_before_filling_the_pipe() {
        struct TooMany;
        impl io::Read for TooMany {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                Ok(buf.len() + 1)
            }
        }
        let mut reader = Body::reader(TooMany, None).open();
        assert_eq!(block_on(reader.read(&mut [])).unwrap(), 0);
        assert_eq!(
            block_on(reader.read(&mut [0])).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    #[test]
    fn reader_start_refusal_releases_admission_and_reports_once() {
        let one = std::num::NonZeroUsize::MIN;
        let service = ReaderService::new(one, one);
        for _ in 0..2 {
            let thread = NamedThread::new(ThreadRole::Read).with_stack_size(1 << 60);
            let mut reader =
                Body::reader_thread(service.clone(), io::empty(), Some(0), thread).open();
            let (read, events) = straumr_diagnostics::gather(|| block_on(reader.read(&mut [0])));
            let failure = Error::request_body(read.unwrap_err());
            assert_eq!(failure.kind(), ErrorKind::Local(LocalKind::ReaderThread));
            assert!(failure.body_failure().is_none());
            let error = std::error::Error::source(&failure)
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap();
            assert!(error.raw_os_error().is_some());
            assert_eq!(
                events,
                [straumr_host::telemetry::Event::ThreadStartFailed {
                    role: ThreadRole::Read,
                    kind: error.kind()
                }]
            );
            let mut next = Body::reader_on(service.clone(), io::empty(), None).open();
            assert_eq!(block_on(next.read(&mut [0])).unwrap(), 0);
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Ends {
        Reads,
        Fails,
        Panics,
    }

    /// Waits to be let go, and then ends with something that panics when it is dropped, as it
    /// does itself.
    struct Held {
        reads: mpsc::Sender<()>,
        go_on: mpsc::Receiver<()>,
        ends: Ends,
        carries: Option<Payload>,
        _own: Payload,
    }
    impl Held {
        /// With the number of drops: the reader, and what the read gives if that is a failure.
        fn new(ends: Ends) -> (Self, mpsc::Receiver<()>, mpsc::Sender<()>, Dropped) {
            let (reads, reading) = mpsc::channel();
            let (release, go_on) = mpsc::channel();
            let (own, dropped) = Payload::counted();
            let held = Self {
                reads,
                go_on,
                ends,
                carries: (!matches!(ends, Ends::Reads)).then(|| own.another()),
                _own: own,
            };
            (held, reading, release, dropped)
        }
    }
    impl io::Read for Held {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            let _told = self.reads.send(());
            let _released = self.go_on.recv();
            match self.ends {
                Ends::Reads => Ok(0),
                Ends::Fails => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    self.carries.take().unwrap(),
                )),
                Ends::Panics => std::panic::panic_any(self.carries.take().unwrap()),
            }
        }
    }

    #[test]
    fn a_readers_own_quota_error_stays_its_own() {
        struct Full;
        impl io::Read for Full {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::QuotaExceeded.into())
            }
        }
        let error = block_on(Body::reader(Full, Some(0)).prepare())
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::RequestBody);
        assert!(matches!(
            error.body_failure(),
            Some(RequestBodyFailure::Reader(e)) if e.kind() == io::ErrorKind::QuotaExceeded
        ));
    }

    #[test]
    fn a_reader_keeps_its_place_until_the_worker_returns() {
        let one = std::num::NonZeroUsize::MIN;
        let service = ReaderService::new(one, one);
        let (held, reading, release, _) = Held::new(Ends::Reads);
        let mut first = Body::reader_on(service.clone(), held, None).open();
        assert!(block_on(poll_once(first.read(&mut [0]))).is_none());
        reading
            .recv_timeout(straumr_test_support::patience())
            .unwrap();
        drop(first);
        let another = || Body::reader_on(service.clone(), io::empty(), Some(0)).open();
        let mut queued = another();
        assert!(block_on(poll_once(queued.read(&mut [0]))).is_none());
        assert_eq!(
            block_on(another().read(&mut [0])).unwrap_err().kind(),
            io::ErrorKind::QuotaExceeded
        );
        let refused = Body::reader_on(service.clone(), io::empty(), Some(0));
        let error = block_on(poll_once(refused.prepare()))
            .expect("full reader service")
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Local(LocalKind::ReaderAdmission));
        assert!(error.body_failure().is_none());
        assert_eq!(
            error.diagnostic(),
            crate::model::HttpFailure::Local(Some(io::ErrorKind::QuotaExceeded))
        );
        assert_eq!(io::Error::from(error).kind(), io::ErrorKind::QuotaExceeded);
        drop(queued);
        let mut next = another();
        assert!(block_on(poll_once(next.read(&mut [0]))).is_none());
        release.send(()).unwrap();
        assert_eq!(block_on(next.read(&mut [0])).unwrap(), 0);
    }

    /// The request is given up while a thread reads for it, and that drops the reader and what
    /// came of the read. The process would end if a panic got away, so it is one of its own.
    #[test]
    fn a_blocking_read_that_nobody_waits_for_ends_no_process() {
        use straumr_test_support::child;
        const NAME: &str = "body::tests::the_child_gives_up_its_reads";
        let mut command = child::command(NAME, "");
        command.arg("--ignored");
        child::run(&mut command, NAME, "");
    }

    #[test]
    #[ignore = "run in a process of its own by the test that wants to see it survive"]
    fn the_child_gives_up_its_reads() {
        use straumr_test_support::child;
        const NAME: &str = "body::tests::the_child_gives_up_its_reads";
        if !child::enter(NAME, "") {
            return;
        }
        for (ends, drops) in [(Ends::Reads, 1), (Ends::Fails, 2), (Ends::Panics, 2)] {
            let (held, reading, release, dropped) = Held::new(ends);
            let mut reader = Body::reader(held, None).open();
            let first = block_on(poll_once(reader.read(&mut [0])));
            assert!(first.is_none());
            reading
                .recv_timeout(straumr_test_support::patience())
                .unwrap();
            drop(reader);
            release.send(()).unwrap();
            straumr_test_support::eventually("cancelled reader drops", || dropped.count() == drops);
            assert_eq!(dropped.count(), drops, "{ends:?}");
        }
        child::complete(NAME, "");
    }

    /// The error is the reader's own, and so is what it panicked with.
    #[test]
    fn a_blocking_read_that_is_waited_for_gives_what_came_of_it() {
        for ends in [Ends::Fails, Ends::Panics] {
            let (held, _reading, release, dropped) = Held::new(ends);
            let mut reader = Body::reader(held, None).open();
            release.send(()).unwrap();
            let read = AssertUnwindSafe(|| block_on(reader.read(&mut [0])));
            let bomb = match catch_unwind(read) {
                Ok(read) => {
                    let error = read.unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{ends:?}");
                    error.downcast::<Payload>().unwrap()
                }
                Err(payload) => {
                    assert!(matches!(ends, Ends::Panics));
                    *payload.downcast::<Payload>().unwrap()
                }
            };
            assert_eq!(dropped.count(), 0);
            straumr_base::panics::discard(bomb);
            drop(reader);
            assert_eq!(dropped.count(), 2);
        }
    }

    /// A body of a declared length of zero is read in the task of the caller.
    #[test]
    fn a_blocking_read_wakes_a_task_whose_waker_panics() {
        let (held, reading, release, dropped) = Held::new(Ends::Reads);
        let mut reader = Body::reader(held, None).open();
        let (waker, worst) = straumr_test_support::hostile::waker();
        let polled = Pin::new(&mut reader).poll_read(&mut Context::from_waker(&waker), &mut [0]);
        assert!(polled.is_pending());
        reading
            .recv_timeout(straumr_test_support::patience())
            .unwrap();
        release.send(()).unwrap();
        straumr_test_support::eventually("the wake", || worst.counts().0 > 0);
        assert_eq!(block_on(reader.read(&mut [0])).unwrap(), 0);
        drop(reader);
        straumr_base::panics::discard(waker);
        assert_eq!((worst.counts().1, dropped.count()), (1, 1));
    }
}
