//! Synchronous handlers, layers and body producers. A thread that may block,
//! the connection's own or a worker, runs them in place. Anything else hands
//! them to a worker, and what is nested in one stays there.
use super::{
    App, Body, Concurrency, ContextInfo, Next, NoPlace, Reader, Reply, Request, Route, Routes,
    Task, Whose,
    blocks::Owed,
    concurrency::{Held, Stake},
    drive::BLOCK,
    filter::{self, BodySink, Chain},
    routes::Layer,
};
use crate::{
    BodyLimit, Phase,
    events::{Owing, WeakSink},
    exchange::{Reading, Writing},
    failure::Shown,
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
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

/// Counts running synchronous calls against a limit, without a queue. The
/// limit is the app's, not a server's: every server sharing the app shares
/// it, so its default is deliberately not derived from any one server's
/// `Admission::max_connections`. Connections the blocking server runs on its
/// threads take no permit (admission bounds them), so an offload never waits
/// on a connection for one.
pub(crate) struct Workers {
    used: AtomicUsize,
    // Work that outlives its call holds this Arc, also while max_workers sets it.
    // Relaxed suffices for the scalar. Only used tracks permits.
    limit: AtomicUsize,
}
impl Default for Workers {
    fn default() -> Self {
        Self::new(256)
    }
}
pub(crate) struct Permit(Arc<Workers>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::Release);
    }
}
impl Workers {
    fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(limit),
        }
    }
    fn permit(self: &Arc<Self>) -> Option<Permit> {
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

/// Run somebody else's code where its panic would hit the wrong one. The panic
/// hook has told of it. What it was thrown with is not dropped: that is the
/// same code, and may panic again.
pub(super) fn contained(call: impl FnOnce()) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(call)) {
        std::mem::forget(payload);
    }
}

pub(crate) type Job = Box<dyn FnOnce() + Send>;

/// The threads a server runs its work on: connections handed over by the
/// blocking server's poller, offloaded synchronous handlers, layers and body
/// producers. It keeps finished threads for reuse, so a job costs no thread
/// spawn and runs where the allocator's thread cache is already warm. It only
/// keeps threads: it never caps them. Connections are bounded by admission,
/// offloads by the [`App`]'s permits, which a server shares with every other
/// server serving the same `App`. The newest idle thread is taken first, and
/// one left idle for the idle timeout ends, as do all of them with the last
/// clone.
///
/// Each server builds its own from its `worker_idle_timeout`. Work that no
/// server drives, such as [`App::call`] from your own code or
/// [`Reply::into_reader`](super::Reply::into_reader) of a reply that never
/// went through one, uses a process-wide default unless the request was given
/// one with [`Request::set_threads`]. Clones share the threads, and a clone
/// stays usable after its server has stopped.
#[derive(Clone)]
pub struct Threads(Arc<Pool>);
struct Pool {
    idle_timeout: Duration,
    /// Threads waiting for work, newest last. One that waits and is not
    /// listed belongs to a [`Reserved`].
    spare: Mutex<Vec<Spare>>,
    ids: AtomicU64,
    /// Those of the server whose threads these are. The process-wide default has none.
    events: WeakSink,
    /// The last thread that was asked for did not start.
    refusing: Mutex<bool>,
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
    /// Idle threads end after ten seconds.
    fn default() -> Self {
        Self::new(crate::DEFAULT_WORKER_IDLE_TIMEOUT)
    }
}
impl Threads {
    pub fn new(idle_timeout: Duration) -> Self {
        Self::of_server(idle_timeout, WeakSink::default())
    }
    /// The server hears if the system gives it no threads.
    pub(crate) fn of_server(idle_timeout: Duration, events: WeakSink) -> Self {
        Self(Arc::new(Pool {
            idle_timeout,
            spare: Mutex::default(),
            ids: AtomicU64::new(0),
            events,
            refusing: Mutex::default(),
            #[cfg(test)]
            barren: false.into(),
        }))
    }
    #[cfg(test)]
    pub(super) fn set_barren(&self, barren: bool) {
        self.0.barren.store(barren, Ordering::Relaxed);
    }
    /// The process-wide default, for work no server drives.
    pub(crate) fn shared() -> Self {
        static SHARED: std::sync::LazyLock<Threads> = std::sync::LazyLock::new(Threads::default);
        SHARED.clone()
    }
    fn spare(&self) -> MutexGuard<'_, Vec<Spare>> {
        self.0.spare.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// List a thread that is idle from now on.
    fn rest(&self, worker: Worker, notify: bool) -> Deadline {
        let mut spare = self.spare();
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
        let mut refusing = self
            .0
            .refusing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let before = std::mem::replace(&mut *refusing, started.is_err());
        if !before && let Err(error) = &started {
            // Under the lock, so that the events are in the order of the streaks.
            self.0.events.no_thread(error.kind());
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
            let next = match until.step(Instant::now()) {
                None => jobs.recv().map_err(Into::into),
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
/// place: under the app's permits, on the serving driver's threads, in the
/// runtime its request was called in.
#[derive(Clone)]
pub(crate) struct Offload {
    pub workers: Arc<Workers>,
    pub threads: Threads,
    pub whose: Whose,
    pub ambient: Ambient,
}
impl Offload {
    /// Reserve the worker before the head is sent, its place under the limit
    /// and its thread. A 200 cannot be taken back once its body turns out to
    /// have nobody to write it.
    pub fn admit(self) -> Result<Admitted, NoWorker> {
        let permit = self.workers.permit().ok_or(NoWorker::Full)?;
        let thread = self.threads.reserve().map_err(NoWorker::thread)?;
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
    /// As many run as [`App::max_workers`] allows.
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
            Self::NoThread(error) => f.debug_tuple("NoThread").field(&Shown(error)).finish(),
        }
    }
}
impl std::fmt::Display for NoWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Full => "every worker of the application is taken",
            Self::NoThread(_) => "no thread could be started for a worker",
        })
    }
}
impl std::error::Error for NoWorker {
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
        resume_unwind(self.payload.take().expect("taken only here"))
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
        contained(|| drop(payload));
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
    if error.get_ref().is_some() {
        io::Error::new(kind, error.into_inner().expect("just seen"))
    } else {
        io::Error::new(kind, error)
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
        let workers = Arc::clone(&next.offload.workers);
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
    fn synchronous<F: Future<Output = Reply> + Send + 'static>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        call: impl Fn(Arc<Workers>, Request, Leave, Whose) -> F + Send + Sync + 'static,
    ) -> &mut Route {
        let handler = Arc::new(move |req, leave, offload: &Offload| -> Task<Reply> {
            let workers = Arc::clone(&offload.workers);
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
    /// moves to another thread. The default is 256.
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

impl ContextInfo {
    /// Whether the server is shutting down.
    pub fn stopping(&self) -> bool {
        #[cfg(feature = "tokio")]
        if self.shutdown.as_ref().is_some_and(|s| *s.borrow()) {
            return true;
        }
        self.stop
            .as_ref()
            .is_some_and(super::super::blocking::listener::StopToken::stopping)
    }
    /// Sleep for `timeout`, or less when the server stops. Returns
    /// [`stopping`](Self::stopping). For synchronous code only. Async code
    /// awaits `shutdown`.
    pub fn wait_stop(&self, timeout: Duration) -> bool {
        #[cfg(feature = "tokio")]
        if let Some(mut shutdown) = self.shutdown.clone() {
            use std::{
                sync::atomic::AtomicBool,
                task::{Wake, Waker},
            };

            /// The thread sleeps on the blocking signal if there is one, so
            /// that a change of either ends the wait.
            struct Waiting {
                thread: std::thread::Thread,
                stop: Option<super::StopToken>,
                woken: AtomicBool,
            }
            impl Wake for Waiting {
                fn wake(self: Arc<Self>) {
                    self.wake_by_ref();
                }
                fn wake_by_ref(self: &Arc<Self>) {
                    self.woken.store(true, Ordering::Release);
                    match &self.stop {
                        Some(stop) => stop.nudge(),
                        None => self.thread.unpark(),
                    }
                }
            }

            let clock = self.clocks.monotonic;
            let end = Deadline::after(clock(), timeout);
            let waiting = Arc::new(Waiting {
                thread: std::thread::current(),
                stop: self.stop.clone(),
                woken: AtomicBool::new(false),
            });
            let waker = Waker::from(Arc::clone(&waiting));
            let mut cx = Context::from_waker(&waker);
            let mut stopped = std::pin::pin!(shutdown.wait_for(|flag| *flag));
            loop {
                let left = end.step(clock()).unwrap_or(crate::time::MAX_WAIT);
                if left.is_zero() || self.stopping() {
                    return self.stopping();
                }
                waiting.woken.store(false, Ordering::Release);
                // What it gives has the channel locked, so it goes at once.
                let change = stopped.as_mut().poll(&mut cx);
                match change.map(|seen| seen.is_ok()) {
                    Poll::Ready(true) => return true,
                    // A closed sender leaves the blocking signal in charge.
                    Poll::Ready(false) => break,
                    Poll::Pending => {}
                }
                match &self.stop {
                    Some(stop) => stop.wait_or(left, &waiting.woken),
                    None => std::thread::park_timeout(left),
                }
            }
            return self.wait_blocking(end);
        }
        if let Some(stop) = &self.stop {
            return stop.wait(timeout);
        }
        let clock = self.clocks.monotonic;
        self.wait_blocking(Deadline::after(clock(), timeout))
    }

    fn wait_blocking(&self, end: Deadline) -> bool {
        let clock = self.clocks.monotonic;
        if let Some(stop) = &self.stop {
            return stop.wait(end.left(clock()));
        }
        loop {
            let left = end.step(clock()).unwrap_or(crate::time::MAX_WAIT);
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left);
        }
        false
    }
}

#[cfg(all(test, feature = "tokio"))]
#[test]
fn watch_wakes_a_synchronous_wait_without_a_runtime() {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let info = ContextInfo {
        shutdown: Some(rx),
        ..ContextInfo::default()
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            tx.send_replace(true);
        });
        assert!(info.wait_stop(Duration::from_secs(5)));
    });
    tx.send_replace(false);
    drop(tx);
    assert!(!info.wait_stop(Duration::from_millis(1)));
}

#[cfg(all(test, feature = "tokio"))]
#[test]
fn web_driver_wait_stop_observes_both_signals() {
    let stop = crate::blocking::ShutdownHandle::detached();
    let (tx, rx) = tokio::sync::watch::channel(false);
    let info = ContextInfo {
        stop: Some(super::StopToken::new(stop.clone())),
        shutdown: Some(rx),
        ..ContextInfo::default()
    };
    assert!(!info.wait_stop(Duration::ZERO));
    tx.send_replace(true);
    assert!(info.stopping() && info.wait_stop(Duration::ZERO));
    tx.send_replace(false);
    stop.shutdown();
    assert!(info.stopping() && info.wait_stop(Duration::ZERO));
}

/// With both signals the thread sleeps until one of them changes.
#[cfg(all(test, feature = "tokio"))]
#[test]
fn either_signal_ends_a_wait_for_both() {
    const LONG: Duration = Duration::from_secs(60);
    for by_channel in [true, false] {
        let stop = crate::blocking::ShutdownHandle::detached();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let info = ContextInfo {
            stop: Some(super::StopToken::new(stop.clone())),
            shutdown: Some(rx),
            ..ContextInfo::default()
        };
        let start = std::time::Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                // One that stops nothing, first.
                tx.send_replace(false);
                if by_channel {
                    tx.send_replace(true);
                } else {
                    stop.shutdown();
                }
            });
            assert!(info.wait_stop(LONG));
        });
        assert!(start.elapsed() < LONG);
    }
}

/// The worker's side of a pipe. One block at most is on its way to the reader:
/// from `free` giving its message until the reader gives that back. `ready`
/// lets the reader take the block, and the lock decides what is in it by then.
struct PipeWriter {
    block: Arc<Mutex<Vec<u8>>>,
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
        let mut block = lock(&self.block);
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
        std::mem::swap(&mut *lock(&self.block), &mut self.buf);
        // The message that there is room outlives the reader that sent it.
        self.ready.try_send(()).map_err(|refused| {
            debug_assert!(refused.is_closed(), "two blocks under way");
            self.writing.error()
        })
    }
}
fn lock(block: &Mutex<Vec<u8>>) -> MutexGuard<'_, Vec<u8>> {
    block.lock().unwrap_or_else(PoisonError::into_inner)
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
    block: Arc<Mutex<Vec<u8>>>,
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
            std::mem::swap(&mut *lock(&self.block), &mut spent);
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
    let block = Arc::<Mutex<_>>::default();
    let (ready_tx, ready_rx) = async_channel::bounded(1);
    let (free_tx, free_rx) = async_channel::bounded(1);
    free_tx.try_send(()).expect("a new channel has room");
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
mod pipe_tests {
    use super::*;
    use crate::{FinalStatus, Response};
    use futures_lite::{AsyncReadExt, future::or};

    const SOON: Duration = Duration::from_secs(5);

    /// The ends of a pipe that nobody runs a job for.
    fn bare(joins: Option<Owed>) -> (PipeWriter, Piped) {
        let (_, end) = async_channel::bounded(1);
        ends(joins, Reading::new(None), end)
    }
    fn next(reader: &mut Piped) -> Vec<u8> {
        let mut out = vec![0; 2 * BLOCK];
        let n = block_on(reader.read(&mut out)).unwrap();
        out.truncate(n);
        out
    }

    /// Those behind the first find it still there. Joined, they would be held
    /// back together with the last byte, or refused together.
    #[test]
    fn pieces_join_short_of_the_end_of_a_body() {
        for (joins, length, joined) in [
            (true, None, true),
            (true, Some(5), true),
            (true, Some(4), false),
            (true, Some(3), false),
            (true, Some(0), false),
            (false, None, false),
        ] {
            let (mut writer, mut reader) = bare(joins.then(|| Owed::new(length)));
            writer.write_all(b"ab").unwrap();
            writer.flush().unwrap();
            writer.write_all(b"cd").unwrap();
            assert_eq!(writer.join(), joined, "{joins} {length:?}");
            if joined {
                assert_eq!(next(&mut reader), b"abcd");
            } else {
                assert_eq!(next(&mut reader), b"ab");
                writer.publish().unwrap();
                assert_eq!(next(&mut reader), b"cd");
            }
        }
        // Those that have joined count as well.
        let (mut writer, mut reader) = bare(Some(Owed::new(Some(3))));
        for (piece, left) in [(b"A", 2), (b"B", 1)] {
            writer.write_all(piece).unwrap();
            writer.flush().unwrap();
            assert_eq!(writer.joins, Some(Owed::new(Some(left))));
        }
        writer.write_all(b"C").unwrap();
        assert!(!writer.join());
        assert_eq!(next(&mut reader), b"AB");
        // Nor does anything join a piece that was too much.
        let (mut writer, mut reader) = bare(Some(Owed::new(Some(3))));
        writer.write_all(b"ABCD").unwrap();
        writer.flush().unwrap();
        writer.write_all(b"E").unwrap();
        assert!(!writer.join());
        assert_eq!(next(&mut reader), b"ABCD");
    }

    /// A worker is ahead by a block and what does not fit into it, and what
    /// has gathered comes at once.
    #[test]
    fn small_pieces_gather_while_nobody_takes_them() {
        const PIECE: usize = 64;
        struct Pieces(mpsc::Sender<()>);
        impl io::Read for Pieces {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let _counted = self.0.send(());
                buf[..PIECE].fill(b'x');
                Ok(PIECE)
            }
        }
        let (tx, asked) = mpsc::channel();
        let reply = Reply::reader(Response::new(FinalStatus::OK), None, Pieces(tx));
        let mut reader = reply.into_reader().unwrap();
        for _ in 0..=BLOCK / PIECE {
            asked.recv_timeout(SOON).unwrap();
        }
        // Nobody has taken it, so there is no room for the last one.
        assert_eq!(
            asked.recv_timeout(Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        let mut out = vec![0; 2 * BLOCK];
        assert_eq!(block_on(reader.read(&mut out)).unwrap(), BLOCK);
    }

    /// Its last block outlives it, and what comes after that is how it ended.
    #[test]
    fn a_worker_that_is_done_waits_for_nobody() {
        for case in 0..3 {
            let (tx, end) = async_channel::bounded(1);
            let (out, mut reader) = ends(None, Reading::new(None), end);
            let permit = Arc::new(Workers::new(1)).permit().unwrap();
            let worker = std::thread::spawn(move || {
                let owing = Whose::default().owing();
                perform(tx, permit, owing, Phase::Response, out, |out| {
                    out.write_all(b"last")?;
                    out.flush()?;
                    match case {
                        0 => Ok(()),
                        1 => Err(io::ErrorKind::InvalidData.into()),
                        _ => std::panic::panic_any("test producer panic"),
                    }
                });
            });
            assert_eq!(worker.join().is_err(), case == 2);
            assert!(reader.free.is_closed());
            assert_eq!(next(&mut reader), b"last");
            let end = catch_unwind(AssertUnwindSafe(|| block_on(reader.read(&mut [0]))));
            match (case, end) {
                (0, Ok(end)) => assert_eq!(end.unwrap(), 0),
                (1, Ok(end)) => assert_eq!(end.unwrap_err().kind(), io::ErrorKind::InvalidData),
                (2, Err(payload)) => {
                    assert_eq!(payload.downcast_ref(), Some(&"test producer panic"));
                }
                (_, end) => panic!("{case}: {:?}", end.is_ok()),
            }
        }
    }

    /// Whether it waits for room by then or only gets there later.
    #[test]
    fn a_worker_that_waits_for_room_hears_that_its_reader_is_gone() {
        for pause in [0, 20] {
            let (mut writer, reader) = bare(None);
            let (tx, ended) = mpsc::channel();
            let (full, seen) = mpsc::channel();
            std::thread::spawn(move || {
                writer.write_all(b"x").unwrap();
                writer.flush().unwrap();
                writer.write_all(b"x").unwrap();
                full.send(()).unwrap();
                tx.send(writer.flush().map_err(|e| e.kind())).unwrap();
            });
            seen.recv().unwrap();
            std::thread::sleep(Duration::from_millis(pause));
            drop(reader);
            let ended = ended.recv_timeout(SOON).unwrap();
            assert_eq!(ended, Err(io::ErrorKind::BrokenPipe));
        }
    }

    /// There is room, in the pipe or in the block that nobody will take.
    #[test]
    fn room_is_no_sign_of_a_reader() {
        for before in [0, 1] {
            let (mut writer, reader) = bare(Some(Owed::new(None)));
            for _ in 0..before {
                writer.write_all(b"x").unwrap();
                writer.flush().unwrap();
            }
            drop(reader);
            writer.write_all(b"x").unwrap();
            let gone = writer.flush().unwrap_err();
            assert_eq!(gone.kind(), io::ErrorKind::BrokenPipe, "{before}");
        }
    }

    /// Whoever comes first at each turn, no byte is lost, doubled or moved.
    #[test]
    fn a_pipe_keeps_every_byte_in_its_place() {
        const LENGTH: usize = 1 << 20;
        struct Count(usize);
        impl io::Read for Count {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                // Of many sizes, up to all there is room for.
                let n = (self.0 % 977 * 31 + 1).min(LENGTH - self.0).min(buf.len());
                for byte in &mut buf[..n] {
                    *byte = u8::try_from(self.0 % 251).map_err(io::Error::other)?;
                    self.0 += 1;
                }
                Ok(n)
            }
        }
        for length in [None, Some(LENGTH as u64)] {
            let reply = Reply::reader(Response::new(FinalStatus::OK), length, Count(0));
            let mut reader = reply.into_reader().unwrap();
            let mut out = Vec::new();
            block_on(or(
                async { reader.read_to_end(&mut out).await.map(drop) },
                async {
                    // A body that hangs is one that failed.
                    let (tx, rx) = async_channel::bounded::<()>(1);
                    std::thread::spawn(move || {
                        std::thread::sleep(2 * SOON);
                        drop(tx);
                    });
                    let _over = rx.recv().await;
                    Err(io::ErrorKind::TimedOut.into())
                },
            ))
            .unwrap();
            assert_eq!(out.len(), LENGTH);
            assert!(
                out.iter()
                    .enumerate()
                    .all(|(i, b)| i % 251 == usize::from(*b))
            );
        }
    }
}

#[cfg(all(test, feature = "tokio", feature = "compression"))]
mod tests {
    use super::*;
    use crate::{FinalStatus, Method, OwnedRequestHead, Response};
    use futures_lite::AsyncReadExt;
    use tokio::runtime::{Builder, Handle, Runtime};

    fn runtime() -> Runtime {
        Builder::new_current_thread().build().unwrap()
    }
    fn head() -> OwnedRequestHead {
        let request = Request::build(Method::GET, "/")
            .header("host", "a")
            .header("accept-encoding", "gzip");
        request.body("").unwrap().head
    }
    type Seen = (std::thread::ThreadId, Option<tokio::runtime::Id>);
    fn seen() -> Seen {
        let runtime = Handle::try_current().ok().map(|h| h.id());
        (std::thread::current().id(), runtime)
    }

    #[test]
    fn a_reused_worker_enters_the_runtime_of_each_request_and_keeps_none() {
        let (tx, rx) = mpsc::channel();
        let mut app = App::default();
        app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
            tx.send(seen()).unwrap();
            Response::new(FinalStatus::OK)
        });
        let threads = Threads::new(Duration::from_secs(60));
        let request = || {
            // The last job has given its thread back.
            while threads.0.ids.load(Ordering::Relaxed) != 0 && threads.spare().is_empty() {
                std::thread::yield_now();
            }
            let mut req = Request::new(head(), Vec::new());
            req.set_threads(threads.clone());
            req
        };
        let (a, b) = (runtime(), runtime());
        let mut workers = Vec::new();
        for rt in [Some(&a), Some(&b), None] {
            match rt {
                Some(rt) => rt.block_on(app.call(request())),
                None => block_on(app.call(request())),
            };
            let (worker, runtime) = rx.recv().unwrap();
            assert_eq!(runtime, rt.map(|rt| rt.handle().id()));
            workers.push(worker);
        }
        workers.dedup();
        assert_eq!(workers.len(), 1);
    }

    /// Also when the reply is compressed and read long after the call, from
    /// inside another runtime.
    #[test]
    fn a_body_runs_where_its_request_was_called() {
        let (tx, rx) = mpsc::channel();
        let mut app = App::default();
        app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
            let tx = tx.clone();
            Reply::writer(Response::new(FinalStatus::OK), None, move |out| {
                tx.send(seen().1).unwrap();
                out.write_all(b"x")
            })
        });
        let (a, b) = (runtime(), runtime());
        for called in [Some(&a), None] {
            for (compress, written) in [(false, false), (true, false), (false, true), (true, true)]
            {
                let call = app.call(Request::new(head(), Vec::new()));
                let reply = match called {
                    Some(rt) => rt.block_on(call),
                    None => block_on(call),
                };
                let reply = if compress {
                    reply.compress(&head().view())
                } else {
                    reply
                };
                assert_eq!(
                    reply.response().header_value("content-encoding").is_some(),
                    compress
                );
                let mut bytes = Vec::new();
                if written {
                    reply.write_to(&mut bytes).unwrap();
                    assert!(Handle::try_current().is_err());
                } else {
                    b.block_on(async {
                        reply.into_reader().unwrap().read_to_end(&mut bytes).await
                    })
                    .unwrap();
                }
                assert!(!bytes.is_empty());
                assert_eq!(rx.recv().unwrap(), called.map(|rt| rt.handle().id()));
            }
        }
    }

    /// Neither of the two may come out of a reader, where they mean to ask
    /// again.
    #[test]
    fn an_empty_body_ends_with_whatever_its_producer_returns() {
        use io::ErrorKind::{InvalidData, Other};
        let run = |result: io::Result<()>| {
            let offload = Offload {
                workers: Arc::default(),
                threads: Threads::default(),
                whose: Whose::default(),
                ambient: Ambient::here(),
            };
            let mut reader = check(offload.admit().unwrap(), |_| result);
            block_on(reader.read(&mut [0]))
        };
        assert_eq!(run(Ok(())).unwrap(), 0);
        for (kind, seen) in [
            (io::ErrorKind::WouldBlock, Other),
            (io::ErrorKind::Interrupted, Other),
            (InvalidData, InvalidData),
        ] {
            assert_eq!(run(Err(kind.into())).unwrap_err().kind(), seen);
        }
    }

    /// A producer that fails for want of a worker says so through every reader
    /// between it and whoever answers.
    #[test]
    fn a_missing_worker_is_recognised_through_a_pipe() {
        for (error, status) in [
            (io::Error::from(NoWorker::Full), 503),
            (io::ErrorKind::WouldBlock.into(), 500),
            (io::Error::new(io::ErrorKind::Interrupted, "x"), 500),
        ] {
            let reply = Reply::writer(Response::new(FinalStatus::OK), None, |out| {
                out.write_all(b"x")?;
                out.flush()?;
                Err(error)
            });
            let mut reader = reply.into_reader().unwrap();
            let mut bytes = Vec::new();
            assert_eq!(block_on(reader.read(&mut [])).unwrap(), 0);
            let error = block_on(reader.read_to_end(&mut bytes)).unwrap_err();
            assert_eq!(bytes, b"x");
            assert_eq!(error.kind(), io::ErrorKind::Other);
            assert_eq!(Reply::from(error).response().status(), status);
            // It is over, but that does not make it a whole body.
            let again = block_on(reader.read(&mut [0])).unwrap_err();
            assert_eq!(again.kind(), io::ErrorKind::UnexpectedEof);
        }
        let reply = Reply::writer(Response::new(FinalStatus::OK), None, |_| Ok(()));
        let mut reader = reply.into_reader().unwrap();
        for _ in 0..2 {
            assert_eq!(block_on(reader.read(&mut [0])).unwrap(), 0);
        }
    }

    /// Whoever reads the body gets the panic itself, as if it had been written
    /// right there, and only once the place is free again.
    #[test]
    fn a_panic_in_a_body_reaches_its_reader() {
        for compress in [false, true] {
            let mut app = App::default();
            app.max_workers(1);
            app.route(Method::GET, "/", BodyLimit(0), |_| async {
                Reply::writer(Response::new(FinalStatus::OK), None, |out| {
                    out.write_all(&[b'x'; 3 * BLOCK])?;
                    out.flush()?;
                    std::panic::panic_any("test producer panic")
                })
            });
            for _ in 0..2 {
                let mut reply = block_on(app.call(Request::new(head(), Vec::new())));
                if compress {
                    reply = reply.compress(&head().view());
                }
                let mut reader = reply.into_reader().unwrap();
                let read = catch_unwind(AssertUnwindSafe(|| {
                    block_on(reader.read_to_end(&mut Vec::new()))
                }));
                let payload = read.expect_err("a panic");
                assert_eq!(payload.downcast_ref(), Some(&"test producer panic"));
            }
        }
    }

    /// Nobody waits for it, so it is not run. What it holds may panic then, and
    /// that is nobody's but the worker's to catch.
    #[test]
    fn a_job_nobody_waits_for_is_dropped_where_its_panic_is_caught() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("test destructor panic");
            }
        }
        let workers = Arc::new(Workers::new(1));
        let (tx, rx) = async_channel::bounded::<Result<(), _>>(1);
        drop(rx);
        let (permit, bomb) = (workers.permit().unwrap(), Bomb);
        let ended = catch_unwind(AssertUnwindSafe(|| {
            let job = move |(): &mut ()| std::mem::forget(bomb);
            perform(
                tx,
                permit,
                Whose::default().owing(),
                Phase::Response,
                (),
                job,
            );
        }));
        // The thread ends with the panic handed on, not the panic itself.
        assert!(ended.unwrap_err().is::<()>());
        assert!(workers.permit().is_some());
    }

    /// A layer can replace the request, but not where the app's work runs,
    /// unless it says so.
    #[test]
    fn a_replaced_request_stays_on_the_threads_of_its_call() {
        for chosen in [None, Some(Threads::default())] {
            let ours = Threads::default();
            let set = chosen.clone();
            let mut app = App::default();
            app.layer(move |_, next| {
                let mut req = Request::new(head(), Vec::new());
                req.threads.clone_from(&set);
                next.run(req)
            });
            app.blocking_route(Method::GET, "/", BodyLimit(0), |_| {
                Reply::writer(Response::new(FinalStatus::OK), None, |_| Ok(()))
            });
            let mut req = Request::new(head(), Vec::new());
            req.set_threads(ours.clone());
            let reply = block_on(app.call(req));
            let crate::web::ReplyBody::Stream(body) = &reply.body else {
                panic!("no stream");
            };
            let runs = body.offload.as_ref().unwrap().threads.clone();
            let started = |threads: &Threads| threads.0.ids.load(Ordering::Relaxed);
            assert_eq!(started(&ours), u64::from(chosen.is_none()));
            let expected = chosen.as_ref().unwrap_or(&ours);
            assert_eq!(started(expected), 1);
            assert!(Arc::ptr_eq(&runs.0, &expected.0));
        }
    }

    /// A runtime may drive its tasks on a thread that once was allowed to
    /// block, but no longer is.
    #[test]
    fn leave_to_block_ends_with_the_call_that_gave_it() {
        let (tx, rx) = mpsc::channel();
        let mut app = App::default();
        app.layer(|req, next| async move {
            drop(tokio::spawn(next.run(req)));
            Response::new(FinalStatus::NO_CONTENT)
        });
        app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| {
            tx.send(seen().0).unwrap();
            Response::new(FinalStatus::OK)
        });
        let ran_on = runtime().block_on(async {
            app.call_blocking(Request::new(head(), Vec::new()));
            loop {
                tokio::task::yield_now().await;
                if let Ok(thread) = rx.try_recv() {
                    break thread;
                }
            }
        });
        assert_ne!(ran_on, std::thread::current().id());
    }

    /// A job that has its thread report, now and when the thread ends.
    fn witness() -> (Job, mpsc::Receiver<&'static str>) {
        struct Last(mpsc::Sender<&'static str>);
        impl Drop for Last {
            fn drop(&mut self) {
                // Nobody listens once the test has failed.
                let _heard = self.0.send("ended");
            }
        }
        thread_local! {
            static LAST: Cell<Option<Last>> = const { Cell::new(None) };
        }
        let (tx, rx) = mpsc::channel();
        let job = Box::new(move || {
            tx.send("ran").unwrap();
            LAST.set(Some(Last(tx)));
        });
        (job, rx)
    }

    /// However long it may be idle, given its reservation back or not.
    #[test]
    fn an_idle_thread_ends_with_its_pool() {
        const SOON: Duration = Duration::from_secs(5);
        for idle in [Duration::MAX, Duration::MAX - Duration::from_nanos(1)] {
            let threads = Threads::new(idle);
            let (job, seen) = witness();
            assert!(threads.submit(job).is_ok());
            assert_eq!(seen.recv_timeout(SOON), Ok("ran"));
            while threads.spare().is_empty() {
                std::thread::yield_now();
            }
            drop(threads.reserve().unwrap());
            assert_eq!(threads.0.ids.load(Ordering::Relaxed), 1);
            assert!(seen.recv_timeout(Duration::from_millis(20)).is_err());
            drop(threads);
            assert_eq!(seen.recv_timeout(SOON), Ok("ended"));
        }
    }

    /// Time spent reserved is not idle time.
    #[test]
    fn a_reservation_given_back_starts_the_idle_time_again() {
        let threads = Threads::new(Duration::from_secs(3600));
        drop(threads.reserve().unwrap());
        let since = threads.spare()[0].until.instant().unwrap();
        let reserved = threads.reserve().unwrap();
        let held = Duration::from_millis(20);
        std::thread::sleep(held);
        drop(reserved);
        assert_eq!(threads.0.ids.load(Ordering::Relaxed), 1);
        assert!(threads.spare()[0].until.instant().unwrap() >= since + held);
    }

    #[test]
    fn a_reserved_thread_outlives_its_idle_time_and_then_ends() {
        let threads = Threads::new(Duration::ZERO);
        let reserved = threads.reserve().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(threads.spare().is_empty());
        let (job, seen) = witness();
        reserved.run(job);
        for expected in ["ran", "ended"] {
            assert_eq!(seen.recv_timeout(Duration::from_secs(5)), Ok(expected));
        }
        assert!(threads.spare().is_empty());
    }

    #[test]
    fn web_driver_zero_idle_time_also_applies_to_unused_reservations() {
        let threads = Threads::new(Duration::ZERO);
        drop(threads.reserve().unwrap());
        threads.set_barren(true);
        assert!(threads.reserve().is_err());
    }

    #[test]
    fn web_driver_an_expired_spare_cannot_be_reassigned() {
        let threads = Threads::new(Duration::from_secs(3600));
        drop(threads.reserve().unwrap());
        // Simulate the worker still waiting to take the pool lock at expiry.
        threads.spare()[0].until = Deadline::at(Instant::now());
        threads.set_barren(true);
        assert!(threads.reserve().is_err());
    }

    #[test]
    fn a_thread_reserved_in_vain_is_free_again_at_once() {
        let threads = Threads::new(Duration::from_secs(60));
        let reserved = threads.reserve().unwrap();
        threads.set_barren(true);
        assert!(threads.reserve().is_err());
        drop(reserved);
        let (tx, rx) = mpsc::channel();
        let again = threads.reserve().expect("the same thread");
        again.run(Box::new(move || tx.send(()).unwrap()));
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    /// Whether a layer passes on the request it got or another like it, the
    /// limit is that of the app that is called.
    #[test]
    fn another_app_is_called_under_its_own_limit() {
        let mut inner = App::default();
        inner.max_workers(0);
        inner.blocking_route(Method::GET, "/", BodyLimit(0), |_| {
            Response::new(FinalStatus::OK)
        });
        inner.route(Method::POST, "/", BodyLimit(0), |_| async {
            Reply::writer(Response::new(FinalStatus::OK), None, |_| {
                panic!("no worker")
            })
        });
        let inner = Arc::new(inner);
        let mut outer = App::default();
        outer.sync_layer(move |req, _| match req.head.view().header("x-lend") {
            Some(_) => inner.call_blocking(req),
            None => block_on(inner.call(req)),
        });
        let ask = |line: &str| {
            let wire = format!("{line} / HTTP/1.1\r\nHost: a\r\n");
            let ask = |more: &str| {
                let out = block_on(outer.exchange(
                    format!("{wire}{more}\r\n").as_bytes(),
                    crate::web::Config::default(),
                ));
                String::from_utf8(out.unwrap()).unwrap()
            };
            (ask(""), ask("X-Lend: 1\r\n"))
        };
        let (counted, lent) = ask("GET");
        assert!(counted.starts_with("HTTP/1.1 503"), "{counted}");
        assert!(lent.starts_with("HTTP/1.1 200"), "{lent}");
        // So is the body of a reply that is passed on.
        let (counted, lent) = ask("POST");
        assert!(counted.starts_with("HTTP/1.1 503"), "{counted}");
        assert!(lent.starts_with("HTTP/1.1 503"), "{lent}");
    }

    #[test]
    fn a_route_slot_is_taken_when_the_handler_is_due() {
        let held = std::sync::atomic::AtomicBool::new(true);
        let mut app = App::default();
        app.layer(move |req, next| {
            let hold = held.swap(false, Ordering::Relaxed);
            async move {
                let rest = next.run(req);
                if hold {
                    futures_lite::future::pending::<()>().await;
                }
                rest.await
            }
        });
        app.sync_route(Method::GET, "/", BodyLimit(0), &Concurrency::new(1), |_| {
            Response::new(FinalStatus::OK)
        });
        let mut held = Box::pin(app.call(Request::new(head(), Vec::new())));
        assert!(block_on(futures_lite::future::poll_once(&mut held)).is_none());
        let reply = app.call_blocking(Request::new(head(), Vec::new()));
        assert_eq!(reply.response().status(), 200);
    }

    #[test]
    fn compression_after_the_call_keeps_the_worker_limit() {
        let mut app = App::default();
        app.max_workers(0);
        app.route(Method::GET, "/", BodyLimit(0), |_| async {
            Reply::writer(Response::new(FinalStatus::OK), None, |_| {
                panic!("no worker")
            })
        });
        let reply = block_on(app.call(Request::new(head(), Vec::new()))).compress(&head().view());
        let error = reply.into_reader().err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }
}
