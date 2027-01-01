//! Admission shares the dial worker limit mechanism. A one-shot offload
//! cannot own this loop. Each read requires a new demand from the caller,
//! and cancellation must contain a pending result or panic without another read.
use super::*;
/// Bounded admission to dedicated reader threads. Clones share both limits.
#[derive(Clone)]
pub struct ReaderService(Arc<crate::offload::Places>);

impl ReaderService {
    /// A running reader owns a pipe. A waiting reader owns only a registration.
    pub fn new(running: std::num::NonZeroUsize, waiting: std::num::NonZeroUsize) -> Self {
        Self(crate::offload::Places::bounded(
            running.get(),
            waiting.get(),
        ))
    }
}

impl Default for ReaderService {
    fn default() -> Self {
        static SHARED: std::sync::OnceLock<ReaderService> = std::sync::OnceLock::new();
        SHARED
            .get_or_init(|| Self::new(64.try_into().unwrap(), 1024.try_into().unwrap()))
            .clone()
    }
}

impl Body {
    /// Isolate potentially blocking reads from every socket pump.
    pub fn reader(reader: impl io::Read + Send + 'static, length: Option<u64>) -> Self {
        Self::reader_on(ReaderService::default(), reader, length)
    }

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

    pub(super) fn reader_thread(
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
                .map_err(|e| Error::reader_refused(LocalKind::ReaderAdmission, e))?;
            Pipe::start(thread, reader, place)
                .map_err(|e| Error::reader_refused(LocalKind::ReaderThread, e))
        });
        Self::sourced(
            Blocking {
                source: Startup::Waiting(start),
                waker: QuietWaker::new(),
            },
            length,
        )
    }
}
type BlockingSource = Contained<Box<dyn io::Read + Send>>;

type Counted = std::result::Result<usize, straumr_base::BadCount>;

struct Fill {
    bytes: Vec<u8>,
    // A cancelled read may leave an error or panic with a panicking destructor.
    outcome: Contained<Option<std::thread::Result<io::Result<Counted>>>>,
    finished: Option<BlockingSource>,
}

struct Pipe {
    request: std::sync::mpsc::SyncSender<Vec<u8>>,
    reply: Pin<Box<async_channel::Receiver<Fill>>>,
    buffer: Option<Vec<u8>>,
    available: std::ops::Range<usize>,
    finished: Option<BlockingSource>,
}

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
                let outcome = catch_unwind(AssertUnwindSafe(|| -> io::Result<Counted> {
                    nothing_locked();
                    let n = reader.read(&mut bytes)?;
                    Ok(straumr_base::Transfer::Read.check(bytes.len(), n))
                }));
                let more = match &outcome {
                    Ok(Ok(Ok(n))) => *n != 0,
                    Ok(Err(e)) => e.kind() == io::ErrorKind::Interrupted,
                    Ok(Ok(Err(_))) | Err(_) => false,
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
            buffer: Some(vec![0; crate::tuning::body::BLOCKING_READER_BUFFER]),
            available: 0..0,
            finished: None,
        })
    }

    /// The thread answers every request until it gives its reader back. If it is gone before
    /// that, the fault is ours and not the reader's.
    fn poll(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize>> {
        // After a failure `Checked` asks no more.
        if self.finished.is_some() {
            return Poll::Ready(Ok(0));
        }
        if self.available.is_empty() {
            if let Some(bytes) = self.buffer.take() {
                self.request
                    .try_send(bytes)
                    .map_err(|_| Error::invariant())?;
            }
            let mut fill = std::task::ready!(self.reply.as_mut().poll_next(cx))
                .ok_or_else(|| Error::invariant())?;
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
                    return straumr_host::stream::come_again(cx);
                }
                Err(error) => return Poll::Ready(Err(Error::reader(error))),
                Ok(count) => self.available = 0..count.map_err(Error::impossible_count)?,
            }
        }
        let n = buf.len().min(self.available.len());
        let start = self.available.start;
        self.available.start += n;
        buf[..n].copy_from_slice(&self.buffer.as_ref().expect("filled buffer")[start..start + n]);
        Poll::Ready(Ok(n))
    }
}

enum Startup {
    Waiting(Pin<Box<dyn Future<Output = Result<Pipe>> + Send>>),
    Running(Pipe),
    Refused,
}
struct Blocking {
    source: Startup,
    waker: QuietWaker,
}
impl BodySource for Blocking {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Self { source, waker } = self;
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
            // `Checked` asks no more after the refusal.
            _ => Poll::Ready(Err(Error::invariant())),
        }
    }
}
