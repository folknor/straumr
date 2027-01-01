//! Synchronous handlers, layers and body producers. A thread that may block,
//! the connection's own or a worker, runs them in place. Anything else hands
//! them to a worker, and what is nested in one stays there.
use super::{
    Reader, Reply, Whose,
    blocks::Owed,
    drive::BLOCK,
    filter::{self, BodySink, Chain},
};
use crate::locks::BlockLock;
use crate::{
    Phase,
    events::Owing,
    streaming::reports::{Reading, Writing},
    threads::{Reserved, Threads},
};
#[cfg(test)]
use futures_lite::future::block_on;
use futures_lite::{AsyncRead, Stream as _, io::Cursor};
use std::{
    any::Any,
    cell::Cell,
    io::{self, Write},
    marker::PhantomData,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use straumr_base::panics::discard;
#[cfg(all(test, feature = "tokio"))]
mod tests;

/// Counts running synchronous calls against a limit, without a queue. The
/// limit is the app's, not a server's: every server sharing the app shares
/// it, so its default is deliberately not derived from any one server's
/// `Admission::max_connections`. On the blocking server, HTTP/1.1 work
/// running on the connection's own thread takes no permit. An HTTP/2
/// connection must keep driving all its streams, including uploads a
/// handler may be waiting for, so synchronous work there needs a worker.
#[derive(Clone)]
pub(crate) struct Permits(Arc<straumr_base::Capacity>);
impl Default for Permits {
    fn default() -> Self {
        Self::new(crate::tuning::streaming::DEFAULT_MAX_WORKERS)
    }
}
pub(crate) type Permit = straumr_base::Permit<Arc<straumr_base::Capacity>>;
impl Permits {
    pub(crate) fn set_limit(&self, limit: usize) {
        self.0.set_limit(limit);
    }
    pub(crate) fn new(limit: usize) -> Self {
        Self(Arc::new(straumr_base::Capacity::new(limit)))
    }
    pub(super) fn permit(&self) -> Option<Permit> {
        self.0.take_owned().ok()
    }
}

/// A limit on workers and the threads they run on, for the synchronous bodies of replies that
/// are not to go by the limit of an [`App`](crate::web::App), or that never see one. A clone is the same limit.
/// See [`Reply::with_workers`].
#[derive(Clone)]
pub struct Workers {
    pub(crate) permits: Permits,
    pub(crate) threads: Threads,
}
impl Workers {
    /// At most `limit` at once. Nobody waits: the next one is refused, with
    /// [`NoWorker::Full`].
    #[must_use]
    pub fn new(limit: usize, threads: Threads) -> Self {
        Self {
            permits: Permits::new(limit),
            threads,
        }
    }
    /// The one of the process, for the replies that were given no other: 256 at once on
    /// [`Threads::shared`]. Whoever needs a limit that nobody else uses up makes one.
    #[must_use]
    pub fn shared() -> Self {
        static SHARED: std::sync::LazyLock<Workers> = std::sync::LazyLock::new(|| {
            Workers::new(crate::tuning::streaming::SHARED_WORKERS, Threads::shared())
        });
        SHARED.clone()
    }
}

thread_local! {
    /// The innermost [`scoped`] call of this thread that is still running.
    static SCOPE: Cell<Option<straumr_base::ids::ScopeId>> = const { Cell::new(None) };
}
/// Leave for a chain of layers to block: it holds on the thread of the
/// [`scoped`] or [`lend`] call that gave it, until that call returns. Moved to
/// any other thread, or found again later on the same one, it is void. A
/// connection has one for all its life, which holds wherever that is run.
///
/// The owner of the scope can still spend its own thread badly. A layer that
/// drives a runtime of its own right there, and has the rest of the chain
/// spawned on that, holds up this runtime as any blocking call would.
#[derive(Clone, Copy, Default)]
pub(crate) struct Leave(Option<straumr_base::ids::ScopeId>);
/// Only the executor owns the authority to enter this scope. It lends
/// the proof to one poll, ending before a continuation can be scheduled.
pub(crate) struct Scope(Leave);
impl Scope {
    pub fn new() -> Self {
        Self(Leave(Some(straumr_base::ids::ScopeId::next())))
    }
    pub fn enter<T>(&mut self, call: impl FnOnce() -> T) -> T {
        lend(self.0, call)
    }
}
impl Leave {
    /// That of the call in progress on this thread, if any.
    pub fn here() -> Self {
        Self(SCOPE.get())
    }
    pub(crate) fn holds(self) -> bool {
        self.0.is_some() && self.0 == SCOPE.get()
    }
}
/// Only `Exec::run`, `SyncNext::run` and `App::call_blocking` lend their
/// thread to the chain. A waker or runtime handle can follow a task to
/// another thread and cannot grant permission to block there.
pub(crate) fn scoped<T>(call: impl FnOnce(Leave) -> T) -> T {
    Scope::new().enter(|| call(Leave::here()))
}
/// Let this thread block for whoever has this leave. No other may have it at
/// the same time.
fn lend<T>(leave: Leave, call: impl FnOnce() -> T) -> T {
    struct Restore(Option<straumr_base::ids::ScopeId>, PhantomData<*const ()>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SCOPE.set(self.0);
        }
    }
    let _outer = Restore(SCOPE.replace(leave.0), PhantomData);
    call()
}

/// The Tokio runtime work comes from, entered again on the thread it moves
/// to. Captured where work is handed over on behalf of a request and not in
/// [`Threads::submit`], which the poller also uses, from the thread of whoever
/// notified a connection. The job alone holds it: a pooled thread keeps none.
#[derive(Clone, Default)]
pub(crate) struct Ambient {
    #[cfg(feature = "tokio")]
    runtime: Option<tokio::runtime::Handle>,
}
impl Ambient {
    pub fn here() -> Self {
        Self {
            #[cfg(feature = "tokio")]
            runtime: tokio::runtime::Handle::try_current().ok(),
        }
    }
    pub fn run<T>(self, job: impl FnOnce() -> T) -> T {
        #[cfg(feature = "tokio")]
        let _entered = self.runtime.as_ref().map(|r| r.enter());
        job()
    }
}

/// Where a reply's synchronous body runs when the wire cannot run it in
/// place: under the app's permits and on the serving driver's threads, unless it was
/// given [`Workers`], in the runtime its request was called in.
#[derive(Clone)]
pub(crate) struct Offload {
    pub workers: Workers,
    pub whose: Whose,
    pub ambient: Ambient,
}
impl Offload {
    /// Run a synchronous part of a request: in place where the chain has
    /// leave to block, otherwise on a worker of its own. Decided at the first
    /// poll, because a layer can hand the future to another thread.
    pub(crate) async fn run<R: Send + 'static>(
        self,
        req: R,
        leave: Leave,
        job: impl FnOnce(R) -> Reply + Send + 'static,
    ) -> Reply {
        if leave.holds() {
            return job(req);
        }
        match self.admit() {
            Ok(worker) => launch(worker, req, job).await,
            Err(error) => error.into(),
        }
    }

    /// Reserve the worker before the head is sent, its place under the limit
    /// and its thread. A 200 cannot be taken back once its body turns out to
    /// have nobody to write it.
    pub fn admit(self) -> Result<Admitted, NoWorker> {
        let permit = self.workers.permits.permit().ok_or(NoWorker::Full)?;
        let thread = self.workers.threads.reserve().map_err(NoWorker::thread)?;
        Ok(Admitted {
            thread,
            permit,
            whose: self.whose,
            ambient: self.ambient,
        })
    }
}
/// An offload with its worker reserved, not started yet. Given up, the thread
/// goes back first: whoever gets the place then finds it.
pub(crate) struct Admitted {
    thread: Reserved,
    permit: Permit,
    whose: Whose,
    ambient: Ambient,
}
/// There is no worker for synchronous code. It is the cause of the
/// [`io::Error`] from [`Reply::into_reader`] and
/// [`Reply::into_blocking_reader`], and a handler or layer that returns that
/// error answers 503.
#[derive(Clone)]
#[non_exhaustive]
pub enum NoWorker {
    /// As many run as [`App::max_workers`](crate::web::App::max_workers) or the limit of the [`Workers`] allows.
    Full,
    /// The system has no thread to give.
    NoThread(Arc<io::Error>),
    /// The result channel closed without delivering a result.
    NoResult,
}
impl NoWorker {
    fn thread(error: io::Error) -> Self {
        Self::NoThread(Arc::new(error))
    }
}
impl std::fmt::Debug for NoWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => f.write_str("Full"),
            Self::NoResult => f.write_str("NoResult"),
            Self::NoThread(error) => f
                .debug_tuple("NoThread")
                .field(&straumr_base::Shown::new(error))
                .finish(),
        }
    }
}
impl std::fmt::Display for NoWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Full => "every worker under the limit is taken",
            Self::NoResult => "the worker returned no result",
            Self::NoThread(_) => "no thread could be started for a worker",
        })
    }
}
impl std::error::Error for NoWorker
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Full | Self::NoResult => None,
            Self::NoThread(error) => Some(&**error),
        }
    }
}
impl straumr_base::QuotesNobody for NoWorker {}
impl From<NoWorker> for io::Error {
    fn from(error: NoWorker) -> Self {
        let kind = match &error {
            NoWorker::Full => io::ErrorKind::WouldBlock,
            NoWorker::NoResult => io::ErrorKind::BrokenPipe,
            NoWorker::NoThread(error) => error.kind(),
        };
        Self::new(kind, error)
    }
}
/// A 503 with this as its [`refusal`](Reply::refusal).
impl From<NoWorker> for Reply {
    fn from(error: NoWorker) -> Self {
        super::Refusal::from(error).into()
    }
}

/// A panic caught on a worker, on its way to whoever waits for the work. It
/// belongs to the connection, which reports it and ends. If it never gets
/// there, because the exchange went on without it after a request timeout for
/// one, it reports itself wherever it is dropped.
pub(super) struct Panicked {
    payload: Option<Box<dyn Any + Send>>,
    owing: Owing,
    phase: Phase,
}
impl Panicked {
    /// As if the work had run in place. Whoever catches it from here on has
    /// heard of it.
    fn resume(mut self) -> ! {
        debug_assert!(self.payload.is_some(), "only this and its drop take it");
        // panic: goes on.
        resume_unwind(self.payload.take().unwrap_or_else(|| Box::new(())))
    }
}
impl Drop for Panicked {
    fn drop(&mut self) {
        let Some(payload) = self.payload.take() else {
            return;
        };
        self.owing.panicked(self.phase);
        // It is the application's, and this may run in the middle of another
        // panic, where a second one would end the process.
        discard(payload);
    }
}
/// Do a job on a worker for whoever has the other end of `tx`, unless nobody
/// does any more. A panic ends the thread, once it has been handed on. What
/// the job works `with` goes after its outcome is there, and not while a panic
/// unwinds: it may wake somebody.
fn perform<T, W>(
    tx: async_channel::Sender<Result<T, Panicked>>,
    permit: Permit,
    owing: Owing,
    phase: Phase,
    mut with: W,
    job: impl FnOnce(&mut W) -> T,
) {
    // A job that is not done is dropped in here, which may panic as well.
    // panic: goes to whoever waits, or is dropped by `Panicked`.
    let done = catch_unwind(AssertUnwindSafe(|| {
        let job = job;
        (!tx.is_closed()).then(|| job(&mut with))
    }))
    .map_err(|payload| Panicked {
        payload: Some(payload),
        owing,
        phase,
    });
    // A keep-alive peer may issue its next request immediately.
    drop(permit);
    let panicked = done.is_err();
    if let Some(done) = done.transpose() {
        drop(tx.try_send(done));
    }
    drop(tx);
    drop(with);
    if panicked {
        // Whatever the job left in this thread's locals goes with the thread.
        // panic: has been handed on, and this one only ends the thread.
        resume_unwind(Box::new(()));
    }
}

/// An error from a source that nobody can ask again. An asynchronous reader
/// may not return these two kinds, which would call for another try. The cause
/// stays the same, since a [`NoWorker`] is recognised by it.
pub(super) fn terminal(error: io::Error) -> io::Error {
    let kind = straumr_host::lasting(error.kind());
    if kind == error.kind() {
        return error;
    }
    if error.get_ref().is_none() {
        return io::Error::new(kind, error);
    }
    match error.into_inner() {
        Some(cause) => io::Error::new(kind, cause),
        None => kind.into(),
    }
}
/// The outcome of a body's producer, read as the end of the body.
struct Checked {
    /// First, see there. None inside of a pipe, which has its own.
    _reading: Option<Reading>,
    outcome: Pin<Box<async_channel::Receiver<Checking>>>,
    /// It ended well, and does so again for whoever asks. A failure is told
    /// once and never turns into an end.
    ended: bool,
}
type Checking = Result<io::Result<()>, Panicked>;
impl Checked {
    fn new(reading: Option<Reading>, outcome: async_channel::Receiver<Checking>) -> Self {
        Self {
            _reading: reading,
            outcome: Box::pin(outcome),
            ended: false,
        }
    }
}
impl AsyncRead for Checked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.ended || out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Poll::Ready(match ready!(self.outcome.as_mut().poll_next(cx)) {
            Some(Ok(checked)) => {
                self.ended = checked.is_ok();
                checked.map(|()| 0).map_err(terminal)
            }
            Some(Err(panic)) => panic.resume(),
            None => Err(NoWorker::NoResult.into()),
        })
    }
}
/// Run a body that should turn out empty on its worker, and return a reader
/// that ends once it has. The job is given a way to ask whether that reader
/// still wants to know, whose error says why not.
pub(super) fn check(
    admitted: Admitted,
    job: impl FnOnce(&dyn Fn() -> io::Result<()>) -> io::Result<()> + Send + 'static,
) -> Reader {
    let Admitted {
        thread,
        permit,
        whose,
        ambient,
    } = admitted;
    let (tx, rx) = async_channel::bounded(1);
    let asked = tx.clone();
    let (reading, writing) = Reading::new(whose.reports.clone());
    let owing = whose.owing();
    let work = move || {
        let job = move |(): &mut ()| {
            let writing = writing;
            job(&|| {
                if asked.is_closed() {
                    return Err(writing.error());
                }
                Ok(())
            })
        };
        perform(tx, permit, owing, Phase::Response, (), job);
    };
    thread.run(Box::new(move || ambient.run(work)));
    Reader::plain(Checked::new(Some(reading), rx))
}

/// A worker keeps its permit until the call returns, even if nobody waits.
async fn launch<R: Send + 'static>(
    worker: Admitted,
    req: R,
    job: impl FnOnce(R) -> Reply + Send + 'static,
) -> Reply {
    let Admitted {
        thread,
        permit,
        whose,
        ambient,
    } = worker;
    let owing = whose.owing();
    let (tx, rx) = async_channel::bounded(1);
    thread.run(Box::new(move || {
        ambient.run(|| perform(tx, permit, owing, Phase::Handler, (), |()| job(req)));
    }));
    match rx.recv().await {
        Ok(Ok(reply)) => reply,
        Ok(Err(panic)) => panic.resume(),
        Err(_) => NoWorker::NoResult.into(),
    }
}

/// The worker's side of a pipe. One block at most is on its way to the reader:
/// from `free` giving its message until the reader gives that back. `ready`
/// lets the reader take the block, and the lock decides what is in it by then.
struct PipeWriter {
    block: Arc<BlockLock<Vec<u8>>>,
    ready: async_channel::Sender<()>,
    free: async_channel::Receiver<()>,
    buf: Vec<u8>,
    /// Set if pieces may join a block the reader has not taken: what is still to
    /// come of them. So a reader's do, which come as they please and must all be
    /// there for the taking before it is asked again. What a writer flushes stays
    /// a block of its own.
    joins: Option<Owed>,
    /// Why the reader has gone, once it has.
    writing: Writing,
}
impl PipeWriter {
    /// Whether all of `buf` could go into the block that waits. The piece that
    /// completes the body never does: the driver holds it back until the source
    /// has ended, which may be waiting for somebody to see what came before. Nor
    /// does one that is too much, which the driver refuses. See
    /// [`blocks`](super::blocks).
    fn join(&mut self) -> bool {
        let n = self.buf.len();
        if n == BLOCK || self.joins.is_none_or(|owed| owed.ends_within(n)) {
            return false;
        }
        let mut block = self.block.lock();
        if block.is_empty() || block.len() + n > BLOCK {
            return false;
        }
        block.append(&mut self.buf);
        true
    }
    /// Wait until the last block has been taken, and make `buf` the next.
    fn publish(&mut self) -> io::Result<()> {
        let free = self.free.recv_blocking();
        free.map_err(|_| self.writing.error())?;
        std::mem::swap(&mut *self.block.lock(), &mut self.buf);
        // The message that there is room outlives the reader that sent it.
        self.ready.try_send(()).map_err(|refused| {
            debug_assert!(refused.is_closed(), "two blocks under way");
            self.writing.error()
        })
    }
}
impl Write for PipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len() == BLOCK {
            self.flush()?;
        }
        if self.buf.capacity() < BLOCK {
            self.buf.reserve_exact(BLOCK - self.buf.len());
        }
        let n = data.len().min(BLOCK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        let n = self.buf.len();
        if n == 0 {
            return self.alive();
        }
        let sent = if self.join() {
            self.alive()
        } else {
            self.publish()
        };
        // The driver is the one to refuse too much. Until it does, every later
        // piece stays apart: a failed count has left what is owed as it was.
        if let Some(owed) = &mut self.joins
            && owed.take(n).is_err()
        {
            self.joins = None;
        }
        sent
    }
}
impl BodySink for PipeWriter {
    fn alive(&mut self) -> io::Result<()> {
        if self.ready.is_closed() {
            return Err(self.writing.error());
        }
        Ok(())
    }
}
/// Reads the blocks of a [`PipeWriter`], and then how its producer ended.
struct Piped {
    /// First, see there.
    _reading: Reading,
    block: Arc<BlockLock<Vec<u8>>>,
    ready: Pin<Box<async_channel::Receiver<()>>>,
    free: async_channel::Sender<()>,
    current: Cursor<Vec<u8>>,
    end: Checked,
}
impl AsyncRead for Piped {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let n = ready!(Pin::new(&mut self.current).poll_read(cx, out))?;
            if n > 0 {
                return Poll::Ready(Ok(n));
            }
            if ready!(self.ready.as_mut().poll_next(cx)).is_none() {
                return Pin::new(&mut self.end).poll_read(cx, out);
            }
            // The spent block goes back to be filled again.
            let mut spent = std::mem::take(self.current.get_mut());
            spent.clear();
            std::mem::swap(&mut *self.block.lock(), &mut spent);
            self.current = Cursor::new(spent);
            // A worker that is done wants no answer to its last block.
            let told = self.free.try_send(());
            debug_assert!(!told.is_err_and(|e| e.is_full()), "two blocks under way");
        }
    }
}
/// The two ends of a pipe.
fn ends(
    joins: Option<Owed>,
    (reading, writing): (Reading, Writing),
    end: async_channel::Receiver<Checking>,
) -> (PipeWriter, Piped) {
    let block = Arc::<BlockLock<_>>::default();
    let (ready_tx, ready_rx) = async_channel::bounded(1);
    let (free_tx, free_rx) = async_channel::bounded(1);
    let told = free_tx.try_send(());
    debug_assert!(told.is_ok(), "a new channel has room");
    let writer = PipeWriter {
        block: Arc::clone(&block),
        ready: ready_tx,
        free: free_rx,
        buf: Vec::new(),
        joins,
        writing,
    };
    let reader = Piped {
        _reading: reading,
        block,
        ready: Box::pin(ready_rx),
        free: free_tx,
        current: Cursor::new(Vec::new()),
        end: Checked::new(None, end),
    };
    (writer, reader)
}
/// Run a source on a pooled thread, one block ahead of the reader. Its filters
/// belong to the job, whose panics are caught, also while it is dropped. The
/// `length` is that of what comes out of them.
pub(super) fn pipe(
    source: filter::Work,
    chain: Option<Box<Chain>>,
    length: Option<u64>,
    admitted: Admitted,
) -> Reader {
    let Admitted {
        thread,
        permit,
        whose,
        ambient,
    } = admitted;
    let two = Reading::new(whose.reports.clone());
    let owing = whose.owing();
    let joins = matches!(source, filter::Work::Read(_)).then(|| Owed::new(length));
    let (ended, end) = async_channel::bounded(1);
    let (out, reader) = ends(joins, two, end);
    let job = move || {
        // The outcome is there before the writer goes, so whoever has read
        // the last block finds it.
        perform(
            ended,
            permit,
            owing,
            Phase::Response,
            out,
            move |out: &mut PipeWriter| {
                let done = source.run(chain, out).and_then(|()| out.flush());
                // An error of its own is nobody else's then.
                out.writing = Writing::default();
                done
            },
        );
    };
    thread.run(Box::new(move || ambient.run(job)));
    Reader::plain(reader)
}

#[cfg(test)]
mod pipe_tests;
