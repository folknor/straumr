//! Synchronous handlers, layers and body producers. A thread that may block,
//! the connection's own or a worker, runs them in place. Anything else hands
//! them to a worker, and what is nested in one stays there.
use super::{
    App, Body, Concurrency, Next, NoPlace, Reader, Reply, Request, Route, Routes, Task, Whose,
    blocks::Owed,
    concurrency::{Held, Stake},
    drive::BLOCK,
    filter::{self, BodySink, Chain},
    routes::Layer,
};
use crate::locks::{BlockLock, RefusingLock, SpareLock};
use crate::{
    BodyLimit, Phase,
    events::{Owing, WeakSink},
    exchange::{Reading, Writing},
    failure::shown,
    time::Deadline,
};
use futures_lite::{
    AsyncRead, Stream as _,
    future::{block_on, poll_once},
    io::Cursor,
};
use std::{
    any::Any,
    cell::Cell,
    io::{self, Write},
    marker::PhantomData,
    num::NonZeroU64,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use straumr_base::{RankedGuard, panics::discard};

/// Counts running synchronous calls against a limit, without a queue. The
/// limit is the app's, not a server's: every server sharing the app shares
/// it, so its default is deliberately not derived from any one server's
/// `Admission::max_connections`. On the blocking server, HTTP/1.1 work
/// running on the connection's own thread takes no permit. An HTTP/2
/// connection must keep driving all its streams, including uploads a
/// handler may be waiting for, so synchronous work there needs a worker.
pub(crate) struct Permits {
    used: AtomicUsize,
    // Work that outlives its call holds this Arc, also while max_workers sets it.
    // Relaxed suffices for the scalar. Only used tracks permits.
    limit: AtomicUsize,
}
impl Default for Permits {
    fn default() -> Self {
        Self::new(crate::tuning::web::DEFAULT_MAX_WORKERS)
    }
}
pub(crate) struct Permit(Arc<Permits>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::Release);
    }
}
impl Permits {
    fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(limit),
        }
    }
    pub(super) fn permit(self: &Arc<Self>) -> Option<Permit> {
        let limit = self.limit.load(Ordering::Relaxed);
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()
            .map(|_| Permit(std::sync::Arc::<_>::clone(self)))
    }
    /// Run a synchronous part of a request: in place where the chain has
    /// leave to block, otherwise on a worker of its own. Decided at the first
    /// poll, because a layer can hand the future to another thread.
    async fn run(
        self: Arc<Self>,
        req: Request,
        leave: Leave,
        whose: Whose,
        job: impl FnOnce(Request) -> Reply + Send + 'static,
    ) -> Reply {
        if leave.holds() {
            return job(req);
        }
        let Some(permit) = self.permit() else {
            return NoWorker::Full.into();
        };
        launch(permit, req, whose, job).await
    }
}

/// A limit on workers and the threads they run on, for the synchronous bodies of replies that
/// are not to go by the limit of an [`App`], or that never see one. A clone is the same limit.
/// See [`Reply::with_workers`].
#[derive(Clone)]
pub struct Workers {
    pub(super) permits: Arc<Permits>,
    pub(super) threads: Threads,
}
impl Workers {
    /// At most `limit` at once. Nobody waits: the next one is refused, with
    /// [`NoWorker::Full`].
    #[must_use]
    pub fn new(limit: usize, threads: Threads) -> Self {
        Self {
            permits: Arc::new(Permits::new(limit)),
            threads,
        }
    }
    /// The one of the process, for the replies that were given no other: 256 at once on
    /// [`Threads::shared`]. Whoever needs a limit that nobody else uses up makes one.
    #[must_use]
    pub fn shared() -> Self {
        static SHARED: std::sync::LazyLock<Workers> = std::sync::LazyLock::new(|| {
            Workers::new(crate::tuning::web::SHARED_WORKERS, Threads::shared())
        });
        SHARED.clone()
    }
}

thread_local! {
    /// The innermost [`scoped`] call of this thread that is still running.
    static SCOPE: Cell<Option<NonZeroU64>> = const { Cell::new(None) };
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
pub(crate) struct Leave(Option<NonZeroU64>);
impl Leave {
    /// For one owner, that [lends](lend) it to a thread at a time.
    pub fn new() -> Self {
        static IDS: AtomicU64 = AtomicU64::new(1);
        Self(NonZeroU64::new(IDS.fetch_add(1, Ordering::Relaxed)))
    }
    /// That of the call in progress on this thread, if any.
    pub fn here() -> Self {
        Self(SCOPE.get())
    }
    fn holds(self) -> bool {
        self.0.is_some() && self.0 == SCOPE.get()
    }
}
/// Only `Exec::run`, `SyncNext::run` and `App::call_blocking` lend their
/// thread to the chain. A waker or runtime handle can follow a task to
/// another thread and cannot grant permission to block there.
pub(crate) fn scoped<T>(call: impl FnOnce(Leave) -> T) -> T {
    let leave = Leave::new();
    lend(leave, || call(leave))
}
/// Let this thread block for whoever has this leave. No other may have it at
/// the same time.
pub(crate) fn lend<T>(leave: Leave, call: impl FnOnce() -> T) -> T {
    struct Restore(Option<NonZeroU64>, PhantomData<*const ()>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SCOPE.set(self.0);
        }
    }
    let _outer = Restore(SCOPE.replace(leave.0), PhantomData);
    call()
}

pub(crate) type Job = Box<dyn FnOnce() + Send>;

/// The threads a server runs its work on: connections handed over by the
/// blocking server's poller, offloaded synchronous handlers, layers and body
/// producers. It keeps finished threads for reuse, so a job costs no thread
/// spawn and runs where the allocator's thread cache is already warm. It only
/// keeps threads: it never caps them. Connections are bounded by admission,
/// offloads by the [`App`]'s permits, which a server shares with every other
/// server serving the same `App`, or by those of the [`Workers`] that a reply
/// was given. The newest idle thread is taken first, and
/// one left idle for the idle timeout ends, as do all of them with the last
/// clone.
///
/// Each server builds its own from its `worker_idle_timeout`. Work that no
/// server drives uses [`shared`](Self::shared), unless it is told otherwise:
///
/// - a connection that you drive yourself by [`Resources::threads`](super::Resources::threads),
/// - a request made in the process by [`Request::set_threads`],
/// - the body of a reply that has not been through an app by [`Reply::with_workers`].
///
/// Clones share the threads, and a clone stays usable after its server has stopped.
#[derive(Clone)]
pub struct Threads(Arc<Pool>);
struct Pool {
    idle_timeout: Duration,
    /// Threads waiting for work, newest last. One that waits and is not
    /// listed belongs to a [`Reserved`].
    spare: SpareLock<Vec<Spare>>,
    ids: AtomicU64,
    /// Those of the server whose threads these are. The process-wide default has none.
    events: WeakSink,
    /// The last thread that was asked for did not start.
    refusing: RefusingLock<bool>,
    /// No thread can be started, as on a system that has run out of them.
    #[cfg(test)]
    barren: std::sync::atomic::AtomicBool,
}
/// The way to hand a thread some work. There is one for each thread, and it is
/// in the list, in a [`Reserved`] or with the job the thread has. An idle
/// thread has neither this nor the pool, so it ends when nobody else has.
struct Worker {
    id: u64,
    tx: mpsc::Sender<Message>,
}
struct Spare {
    worker: Worker,
    /// When it has been idle for long enough.
    until: Deadline,
}
enum Message {
    Run(Work),
    /// A reservation was given back without a job.
    Idle(Deadline),
}
struct Work {
    job: Job,
    worker: Worker,
    threads: Threads,
}
impl Default for Threads {
    /// New ones, which end after ten idle seconds.
    fn default() -> Self {
        Self::new(crate::tuning::web::DEFAULT_WORKER_IDLE_TIMEOUT)
    }
}
impl Threads {
    /// Threads of one's own, which nobody shares but the clones. No
    /// [`ListenerEvent::NoThread`](crate::ListenerEvent::NoThread) tells of them, since they are
    /// no server's.
    pub fn new(idle_timeout: Duration) -> Self {
        Self::of_server(idle_timeout, WeakSink::default())
    }
    /// The server hears if the system gives it no threads.
    pub(crate) fn of_server(idle_timeout: Duration, events: WeakSink) -> Self {
        Self(Arc::new(Pool {
            idle_timeout,
            spare: SpareLock::default(),
            ids: AtomicU64::new(0),
            events,
            refusing: RefusingLock::default(),
            #[cfg(test)]
            barren: false.into(),
        }))
    }
    /// Those of the server, if these are the threads of one.
    pub(crate) fn events(&self) -> &WeakSink {
        &self.0.events
    }
    #[cfg(test)]
    pub(super) fn set_barren(&self, barren: bool) {
        self.0.barren.store(barren, Ordering::Relaxed);
    }
    /// Those of the process, for work that no server drives. They end after ten idle seconds.
    #[must_use]
    pub fn shared() -> Self {
        static SHARED: std::sync::LazyLock<Threads> = std::sync::LazyLock::new(Threads::default);
        SHARED.clone()
    }
    fn spare(&self) -> RankedGuard<'_, Vec<Spare>> {
        self.0.spare.lock()
    }
    /// List a thread that is idle from now on.
    fn rest(&self, worker: Worker, notify: bool) -> Deadline {
        let mut spare = self.spare();
        // real-time: servers with clocks of their own can share the threads.
        let until = Deadline::after(Instant::now(), self.0.idle_timeout);
        // Send before listing it so the timer cannot arrive after its next job.
        if !self.0.idle_timeout.is_zero()
            && (!notify || worker.tx.send(Message::Idle(until)).is_ok())
        {
            spare.push(Spare { worker, until });
        }
        until
    }
    /// Take an idle thread, or start one, without giving it anything to do
    /// yet. Only that can fail.
    pub(crate) fn reserve(&self) -> io::Result<Reserved> {
        let spare = {
            let mut spare = self.spare();
            // A worker can still be waiting for this lock when its time is up.
            // The newest entry has the latest deadline.
            // real-time: see `rest`.
            if spare.last().is_some_and(|s| s.until.passed(Instant::now())) {
                spare.clear();
            }
            spare.pop()
        };
        let worker = match spare {
            Some(spare) => spare.worker,
            None => self.start()?,
        };
        Ok(Reserved {
            threads: self.clone(),
            worker: Some(worker),
        })
    }
    fn start(&self) -> io::Result<Worker> {
        let started = self.spawn();
        let loss = {
            let mut refusing = self.0.refusing.lock();
            let before = std::mem::replace(&mut *refusing, started.is_err());
            // Under the lock, so that the events are in the order of the streaks.
            let refused = started.as_ref().err().filter(|_| !before);
            refused.and_then(|error| self.0.events.no_thread(error.kind()))
        };
        if let Some(loss) = loss {
            loss.report();
        }
        started
    }
    fn spawn(&self) -> io::Result<Worker> {
        #[cfg(test)]
        if self.0.barren.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        let id = self.0.ids.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        let pool = Arc::downgrade(&self.0);
        straumr_diagnostics::NamedThread::new("worker").spawn(move || {
            Self::work(&pool, id, &rx);
        })?;
        Ok(Worker { id, tx })
    }
    /// Hand `job` to an idle thread, or start one. When no thread can be
    /// started the job comes back unstarted with the error.
    pub(crate) fn submit(&self, job: Job) -> Result<(), (Job, io::Error)> {
        match self.reserve() {
            Ok(thread) => {
                thread.run(job);
                Ok(())
            }
            Err(error) => Err((job, error)),
        }
    }
    /// A thread of the pool: run jobs until none comes for a while. A
    /// panicking job ends its thread, which was in no idle list at the time.
    fn work(pool: &Weak<Pool>, id: u64, jobs: &mpsc::Receiver<Message>) {
        // A reservation lasts until its owner sends a job or gives it back.
        let mut until = Deadline::NEVER;
        loop {
            // real-time: see `rest`.
            let next = match until.step(Instant::now()) {
                None => jobs.recv().map_err(Into::into),
                // real-time: as above.
                Some(step) => jobs.recv_timeout(step),
            };
            match next {
                Ok(Message::Run(Work {
                    job,
                    worker,
                    threads,
                })) => {
                    job();
                    until = threads.rest(worker, false);
                }
                Ok(Message::Idle(end)) => until = end,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let Some(threads) = pool.upgrade().map(Self) else {
                        return;
                    };
                    let mut spare = threads.spare();
                    let Some(at) = spare.iter().position(|spare| spare.worker.id == id) else {
                        until = Deadline::NEVER;
                        continue;
                    };
                    until = spare[at].until;
                    // real-time: see `rest`.
                    if until.passed(Instant::now()) {
                        spare.remove(at);
                        return;
                    }
                }
            }
        }
    }
}
/// A thread that waits for one job. Dropped without one, it is idle again at
/// once, and starts its idle timer.
pub(crate) struct Reserved {
    threads: Threads,
    worker: Option<Worker>,
}
impl Reserved {
    pub fn run(mut self, job: Job) {
        if let Some(worker) = self.worker.take() {
            let tx = worker.tx.clone();
            let work = Work {
                job,
                worker,
                threads: self.threads.clone(),
            };
            // It ends only while it is listed as idle, or by the panic of a
            // job it has.
            assert!(
                tx.send(Message::Run(work)).is_ok(),
                "a reserved thread ended"
            );
        }
    }
}
impl Drop for Reserved {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.threads.rest(worker, true);
        }
    }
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
/// Wait for a place with an upload that nobody reads before there is one. It is parked
/// for as long: whoever has the place may need the room that it takes up.
async fn admitted_with(limit: &Concurrency, body: &mut Body) -> Result<Held, NoPlace> {
    let mut turn = std::pin::pin!(limit.turn(Stake::Unread));
    if let Some(done) = poll_once(turn.as_mut()).await {
        return done;
    }
    body.park(true);
    let done = turn.await;
    body.park(false);
    done
}

/// There is no worker for synchronous code. It is the cause of the
/// [`io::Error`] from [`Reply::into_reader`] and
/// [`Reply::into_blocking_reader`], and a handler or layer that returns that
/// error answers 503.
#[derive(Clone)]
#[non_exhaustive]
pub enum NoWorker {
    /// As many run as [`App::max_workers`] or the limit of the [`Workers`] allows.
    Full,
    /// The system has no thread to give.
    NoThread(Arc<io::Error>),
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
            Self::NoThread(error) => f.debug_tuple("NoThread").field(&shown(error)).finish(),
        }
    }
}
impl std::fmt::Display for NoWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Full => "every worker under the limit is taken",
            Self::NoThread(_) => "no thread could be started for a worker",
        })
    }
}
impl std::error::Error for NoWorker
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Full => None,
            Self::NoThread(error) => Some(&**error),
        }
    }
}
impl From<NoWorker> for io::Error {
    fn from(error: NoWorker) -> Self {
        let kind = match &error {
            NoWorker::Full => io::ErrorKind::WouldBlock,
            NoWorker::NoThread(error) => error.kind(),
        };
        Self::new(kind, error)
    }
}
/// A 503 with this as its [`refusal`](Reply::refusal).
impl From<NoWorker> for Reply {
    fn from(error: NoWorker) -> Self {
        Self::refused(error)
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
    let kind = straumr_time::lasting(error.kind());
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
            None => Err(io::ErrorKind::UnexpectedEof.into()),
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
    let (reading, writing) = Reading::new(whose.exchange.clone());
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
async fn launch(
    permit: Permit,
    req: Request,
    whose: Whose,
    job: impl FnOnce(Request) -> Reply + Send + 'static,
) -> Reply {
    let threads = req.threads.clone().unwrap_or_else(Threads::shared);
    let thread = match threads.reserve() {
        Ok(thread) => thread,
        Err(error) => return NoWorker::thread(error).into(),
    };
    let owing = whose.owing();
    let (tx, rx) = async_channel::bounded(1);
    // Async handlers inside a synchronous layer still need their runtime.
    let ambient = Ambient::here();
    thread.run(Box::new(move || {
        ambient.run(|| perform(tx, permit, owing, Phase::Handler, (), |()| job(req)));
    }));
    match rx.recv().await {
        Ok(Ok(reply)) => reply,
        Ok(Err(panic)) => panic.resume(),
        // The thread has ended before the job began.
        Err(_) => {
            let error = "the thread ended before its work began";
            NoWorker::thread(io::Error::other(error)).into()
        }
    }
}

/// The rest of the chain, for a synchronous layer.
pub struct SyncNext(Next);
impl SyncNext {
    /// Everything synchronous in the rest of the chain runs on this thread,
    /// which waits for it in any case, and needs no further worker. Only an
    /// async layer that moves the request to a task or thread of its own
    /// takes it out of here.
    pub fn run(self, req: Request) -> Reply {
        scoped(|leave| {
            let Self(mut next) = self;
            next.leave = leave;
            block_on(next.run(req))
        })
    }
}

/// A synchronous layer runs under the workers of the app that serves the request, as
/// the synchronous routes below do.
pub(super) fn layer<R: Into<Reply>>(
    layer: impl Fn(Request, SyncNext) -> R + Send + Sync + 'static,
) -> Layer {
    let layer = Arc::new(layer);
    Arc::new(move |req, next| {
        let layer = Arc::clone(&layer);
        let (leave, whose) = (next.leave, next.offload.whose.clone());
        let workers = Arc::clone(&next.offload.workers.permits);
        Box::pin(workers.run(req, leave, whose, move |req| {
            layer(req, SyncNext(next)).into()
        }))
    })
}
impl Routes {
    /// See [`App::blocking_route`].
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn blocking_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        let handler = Arc::new(handler);
        self.synchronous(method, path, limit, move |workers, req, leave, whose| {
            let handler = Arc::clone(&handler);
            workers.run(req, leave, whose, move |req| handler(req).into())
        })
    }
    /// See [`App::sync_route`].
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn sync_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        let (parallel, handler) = (parallel.clone(), Arc::new(handler));
        self.synchronous(
            method,
            path,
            limit,
            move |workers, mut req, leave, whose| {
                let (parallel, handler) = (parallel.clone(), Arc::clone(&handler));
                async move {
                    let held = match admitted_with(&parallel, &mut req.body).await {
                        Ok(held) => held,
                        Err(busy) => return busy.into(),
                    };
                    let job = move |req| {
                        let _held = held;
                        handler(req).into()
                    };
                    workers.run(req, leave, whose, job).await
                }
            },
        )
    }
    /// See [`App::collected_route`].
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn collected_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request, Vec<u8>) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        let (parallel, handler) = (parallel.clone(), Arc::new(handler));
        self.synchronous(
            method,
            path,
            limit,
            move |workers, mut req, leave, whose| {
                let (parallel, handler) = (parallel.clone(), Arc::clone(&handler));
                async move {
                    let Some(seat) = parallel.seat() else {
                        return NoPlace::Full.into();
                    };
                    let data = match req.body.receive(leave.holds()).await {
                        Ok(data) => data,
                        Err(error) => return error.into(),
                    };
                    let held = match parallel.turn(Stake::Whole(seat)).await {
                        Ok(held) => held,
                        Err(busy) => return busy.into(),
                    };
                    let job = move |req| {
                        let _held = held;
                        handler(req, data).into()
                    };
                    workers.run(req, leave, whose, job).await
                }
            },
        )
    }
    #[track_caller]
    #[expect(
        clippy::panic,
        reason = "a route that is wrong is found where the app is built, before any peer"
    )]
    fn synchronous<F: Future<Output = Reply> + Send + 'static>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        call: impl Fn(Arc<Permits>, Request, Leave, Whose) -> F + Send + Sync + 'static,
    ) -> &mut Route {
        let handler = Arc::new(move |req, leave, offload: &Offload| -> Task<Reply> {
            let workers = Arc::clone(&offload.workers.permits);
            Box::pin(call(workers, req, leave, offload.whose.clone()))
        });
        let route = Route::new(limit, handler);
        match self.table.try_insert(method, path, route) {
            Ok(route) => route,
            Err(error) => panic!("{error}"),
        }
    }
}

impl App {
    /// A route with a plain, blocking handler. It returns a [`Response`](crate::Response), a
    /// [`Reply`], or a [`Result`] of either with an [`io::Error`] or a
    /// [`BodyError`](crate::BodyError), so `?` works.
    ///
    /// For HTTP/1.1 on [`blocking::Server`](super::blocking::Server) it runs on
    /// the connection's thread, unless a layer has moved the request away from
    /// it. HTTP/2 and the other drivers run it on a worker thread, up to
    /// [`max_workers`](Self::max_workers) at once, and answer 503 beyond that.
    ///
    /// ```
    /// use std::io;
    /// use straumr_server::{BodyLimit, Response, web::{App, Request}};
    ///
    /// fn greet(req: Request) -> io::Result<Response> {
    ///     let name = req.body.blocking().collect(BodyLimit(64))?;
    ///     Ok(Response::new(straumr_server::FinalStatus::OK).body([b"hello ", &name[..]].concat()))
    /// }
    /// let mut app = App::default();
    /// app.blocking_route(straumr_server::Method::POST, "/greet", BodyLimit(64), greet);
    /// ```
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn blocking_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        self.routes.blocking_route(method, path, limit, handler)
    }
    /// A [`blocking_route`](Self::blocking_route) under a [`Concurrency`] limit,
    /// on any driver. Routes given the same one share its places. A call that
    /// gets none is answered with 503. One that waits for its place has no
    /// thread on [`blocking::Server`](super::blocking::Server) and on Tokio,
    /// unless it is behind a [`sync_layer`](Self::sync_layer), which holds its
    /// own.
    ///
    /// The place is taken before the handler starts and given back once it has
    /// returned, even if nobody waits for the reply any more. So it covers the
    /// upload that the handler reads, and a slow client can keep it for as long
    /// as `upload_timeout` and `upload_total` allow. If the handler needs all
    /// of a small upload anyway, [`collected_route`](Self::collected_route) is
    /// the better one. It does not cover the body of a streamed reply, or the
    /// time it takes to send one.
    ///
    /// Over HTTP/2 an upload whose call waits does not count against the window that
    /// all requests of its connection share, so that those that have places get
    /// theirs. It can take up as much memory as the window of its stream
    /// (`stream_window` of [`Http2::limits`](super::Http2::limits)), and there are
    /// never more of these than the limit has places and lets wait.
    ///
    /// Offloaded calls also count against [`max_workers`](Self::max_workers),
    /// for which nobody waits: there can be a 503 for want of a worker after the
    /// wait for the place.
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn sync_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        self.routes
            .sync_route(method, path, limit, parallel, handler)
    }
    /// A [`sync_route`](Self::sync_route) whose upload is received before the
    /// call waits for its place, so no client holds one by being slow. The
    /// handler gets the bytes beside the request, whose body has ended. An upload
    /// that fails is answered as a handler does that passes the
    /// [`BodyError`](crate::BodyError) on, and the handler is not called.
    ///
    /// There are never more such uploads in memory, whole or in part, than the
    /// [`Concurrency`] limit has places and lets wait, whatever the number of
    /// connections and of requests on each. Each has up to `limit` bytes, until the
    /// handler has returned, and longer only if that passes them on. Whoever comes
    /// when there is no room gets the 503 before the upload.
    ///
    /// So an upload under way counts as one that waits, and a slow client keeps that
    /// room for as long as `upload_timeout` and `upload_total` allow. With no queue
    /// at all there are as many uploads as places, and one can still get a 503 at
    /// its end, if others have taken the places meanwhile. The time to wait for a
    /// place, and the order, begin once all of the upload is there.
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Concurrency}};
    ///
    /// // Four at once, for both routes together. Another 64 wait for ten seconds.
    /// let queries = Concurrency::with_queue(4, 64, Duration::from_secs(10));
    /// let mut app = App::default();
    /// for path in ["/query", "/batch"] {
    ///     app.collected_route(Method::POST, path, BodyLimit(1 << 20), &queries, |_, body| {
    ///         Response::new(FinalStatus::OK).body(body)
    ///     });
    /// }
    /// ```
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn collected_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request, Vec<u8>) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        self.routes
            .collected_route(method, path, limit, parallel, handler)
    }
    /// A [`layer`](Self::layer) written as a plain function. Call [`SyncNext::run`] for
    /// the reply of the remaining chain, or return early without it.
    ///
    /// ```
    /// use straumr_server::{Response, web::{App, headers}};
    ///
    /// let mut app = App::default();
    /// app.sync_layer(|req, next| {
    ///     if headers::bearer(&req.head.view()) != Some("secret") {
    ///         return Response::new(straumr_server::FinalStatus::UNAUTHORIZED).into();
    ///     }
    ///     next.run(req)
    /// });
    /// ```
    ///
    /// But for HTTP/1.1 on [`blocking::Server`](super::blocking::Server), the
    /// rest of the request moves to one worker thread, under
    /// [`max_workers`](Self::max_workers). An async layer behind this one that
    /// moves the request on, to a task of its own for one, moves it off that
    /// thread: a synchronous handler then needs a worker of its own.
    pub fn sync_layer<R: Into<Reply>>(
        &mut self,
        layer: impl Fn(Request, SyncNext) -> R + Send + Sync + 'static,
    ) {
        self.routes.sync_layer(layer);
    }
    /// Maximum concurrent offloaded synchronous handlers, layers and body
    /// sources for this app. On HTTP/2 all of them are. For HTTP/1.1 the
    /// blocking server runs them inline, but for requests that a layer
    /// moves to another thread. The default is 256. The body of a reply that was given
    /// [`Workers`] of its own counts there, see [`Reply::with_workers`].
    pub fn max_workers(&mut self, limit: usize) {
        self.workers.limit.store(limit, Ordering::Relaxed);
    }
    /// [`call`](Self::call) without an executor, on this thread. Handlers and
    /// layers that are synchronous run on it too and need no worker, as with
    /// [`SyncNext::run`]. [`Request::build`] makes a request for it, and
    /// [`Reply::write_to`] gets the body of the reply on the same terms.
    pub fn call_blocking(&self, req: Request) -> Reply {
        scoped(|leave| block_on(self.serve(req, leave)))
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
    let two = Reading::new(whose.exchange.clone());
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

#[cfg(all(test, feature = "tokio", feature = "compression"))]
mod tests;
