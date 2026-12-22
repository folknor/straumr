//! Synchronous handlers, layers and body producers. A thread that may block,
//! the connection's own or a worker, runs them in place. Anything else hands
//! them to a worker once per request.
use super::{
    App, ContextInfo, Incoming, Next, Packet, Producer, Reader, Reply, Request, Task, drive::BLOCK,
};
use crate::{BodyLimit, Response};
use futures_lite::{future::block_on, io::Cursor};
use std::{
    io::{self, Write},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

/// Counts running synchronous calls against a limit, without a queue. The
/// limit is the app's, not a server's: every server sharing the app shares
/// it, so its default is deliberately not derived from any one server's
/// `Admission::max_connections`. Connections the blocking server runs on its
/// threads take no permit (admission bounds them), so an offload never waits
/// on a connection for one.
pub(crate) struct Workers {
    used: AtomicUsize,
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
    /// Nested calls stay on the first worker and take no further permit.
    fn run(
        self: &Arc<Self>,
        req: Request,
        job: impl FnOnce(Request) -> Reply + Send + 'static,
    ) -> Task<Reply> {
        if req.inline {
            return Box::pin(async move { job(req) });
        }
        launch(self.permit(), req, job)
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
/// one left idle for the idle timeout ends.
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
    /// Threads waiting for work, each with the way to hand it some, newest
    /// last.
    spare: Mutex<Vec<(u64, mpsc::Sender<Job>)>>,
    ids: AtomicU64,
}
impl Default for Threads {
    /// Idle threads end after ten seconds.
    fn default() -> Self {
        Self::new(Duration::from_secs(10))
    }
}
impl Threads {
    pub fn new(idle_timeout: Duration) -> Self {
        Self(Arc::new(Pool {
            idle_timeout: idle_timeout.min(crate::time::MAX_OS_TIMEOUT),
            spare: Mutex::default(),
            ids: AtomicU64::new(0),
        }))
    }
    /// The process-wide default, for work no server drives.
    pub(crate) fn shared() -> Self {
        static SHARED: std::sync::LazyLock<Threads> = std::sync::LazyLock::new(Threads::default);
        SHARED.clone()
    }
    fn spare(&self) -> MutexGuard<'_, Vec<(u64, mpsc::Sender<Job>)>> {
        self.0.spare.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Hand `job` to an idle thread, or start one. When no thread can be
    /// started the job comes back unstarted with the error.
    pub(crate) fn submit(&self, job: Job) -> Result<(), (Job, io::Error)> {
        let mut job = job;
        {
            // Sending under the lock tells a spare thread that times out
            // whether it was picked.
            let mut spare = self.spare();
            while let Some((_, tx)) = spare.pop() {
                match tx.send(job) {
                    Ok(()) => return Ok(()),
                    Err(mpsc::SendError(back)) => job = back,
                }
            }
        }
        // Handed over this way so that a failed spawn gives it back.
        let first = Arc::new(Mutex::new(Some(job)));
        let handed = Arc::clone(&first);
        let threads = self.clone();
        let spawned = crate::spawn_named("straumr-worker", move || {
            let job = handed.lock().unwrap_or_else(PoisonError::into_inner).take();
            drop(handed);
            if let Some(job) = job {
                threads.work(job);
            }
        });
        match spawned {
            Ok(_) => Ok(()),
            Err(error) => match first.lock().unwrap_or_else(PoisonError::into_inner).take() {
                Some(job) => Err((job, error)),
                // The thread started after all and took it.
                None => Ok(()),
            },
        }
    }
    /// A thread of the pool: run jobs until none comes for a while. A
    /// panicking job ends its thread, which was in no idle list at the time.
    fn work(self, mut job: Job) {
        let id = self.0.ids.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        loop {
            job();
            self.spare().push((id, tx.clone()));
            job = match rx.recv_timeout(self.0.idle_timeout) {
                Ok(job) => job,
                Err(_) => {
                    let mut spare = self.spare();
                    match spare.iter().position(|(i, _)| *i == id) {
                        Some(at) => {
                            spare.remove(at);
                            return;
                        }
                        // Picked just now: the job was sent under the lock.
                        None => match rx.try_recv() {
                            Ok(job) => job,
                            Err(_) => return,
                        },
                    }
                }
            };
        }
    }
}

/// Where a reply's synchronous body runs when the wire cannot run it in
/// place: under the app's permits, on the serving driver's threads.
#[derive(Clone, Default)]
pub(crate) struct Offload {
    pub workers: Arc<Workers>,
    pub threads: Threads,
    pub info: ContextInfo,
}
impl Offload {
    /// Reserve the worker before the head is sent. A 200 cannot be taken back
    /// once its body turns out to have nobody to write it.
    pub fn admit(self) -> Option<Admitted> {
        Some(Admitted {
            permit: self.workers.permit()?,
            threads: self.threads,
            info: self.info,
        })
    }
}
/// An offload with its worker reserved, not started yet.
pub(crate) struct Admitted {
    permit: Permit,
    threads: Threads,
    info: ContextInfo,
}

/// A worker keeps its permit until the call returns, even if nobody waits.
fn launch(
    permit: Option<Permit>,
    mut req: Request,
    job: impl FnOnce(Request) -> Reply + Send + 'static,
) -> Task<Reply> {
    let (tx, rx) = async_channel::bounded(1);
    if let Some(permit) = permit {
        req.inline = true;
        // Async handlers inside a synchronous layer still need their runtime.
        #[cfg(feature = "tokio")]
        let runtime = req.runtime.clone();
        let id = req.info.id;
        let listener = req.info.listener;
        let threads = req.threads.clone().unwrap_or_else(Threads::shared);
        if let Err((_, error)) = threads.submit(Box::new(move || {
            #[cfg(feature = "tokio")]
            let _entered = runtime.as_ref().map(|r| r.enter());
            if !tx.is_closed() {
                let reply = catch_unwind(AssertUnwindSafe(|| job(req)));
                // A keep-alive peer may issue its next request immediately.
                drop(permit);
                let panicked = reply.is_err();
                let sent = tx.try_send(reply);
                if panicked {
                    if sent.is_err() {
                        // The exchange went on without it, after a request
                        // timeout for one, so nobody else can report this.
                        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerPanicked {
                            id,
                            listener,
                            phase: straumr_diagnostics::ServerPhase::Handler,
                        });
                    }
                    // Whatever the handler left in this thread's locals goes
                    // with the thread. The panic itself has been handed on.
                    resume_unwind(Box::new(()));
                }
            }
        })) {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerFailed {
                id,
                listener,
                phase: straumr_diagnostics::ServerPhase::Spawn,
                kind: error.kind(),
            });
        }
    }
    Box::pin(async move {
        match rx.recv().await {
            Ok(Ok(reply)) => reply,
            // As if it had run in place, or been async: the panic belongs to
            // the connection, which reports it and ends.
            Ok(Err(panic)) => resume_unwind(panic),
            // No worker ever ran it.
            Err(_) => Response::new(crate::FinalStatus::SERVICE_UNAVAILABLE).into(),
        }
    })
}

/// The rest of the chain, for a synchronous layer.
pub struct SyncNext(Next);
impl SyncNext {
    pub fn run(self, req: Request) -> Reply {
        block_on(self.0.run(req))
    }
}

impl App {
    /// A route with a plain, blocking handler. It returns a [`Response`], a
    /// [`Reply`], or an [`io::Result`] of either, so `?` works.
    ///
    /// On [`blocking::Server`](super::blocking::Server) it runs on the
    /// connection's thread. Other drivers run it on a worker thread, up to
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
    pub fn blocking_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) {
        let workers = std::sync::Arc::<_>::clone(&self.workers);
        let handler = Arc::new(handler);
        let call = move |req| {
            let handler = Arc::clone(&handler);
            workers.run(req, move |req| handler(req).into())
        };
        self.routes.insert_app(
            method,
            path,
            super::app::RouteEntry {
                limit,
                handler: Arc::new(call),
            },
        );
    }
    /// A [`blocking_route`](Self::blocking_route) with a limit of its own: at
    /// most `parallel` calls at once on any driver, no waiting queue, 503
    /// beyond. Offloaded calls also count against [`max_workers`](Self::max_workers).
    /// An executing handler retains its slot until it returns, even
    /// after shutdown.
    pub fn sync_route(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: usize,
        handler: impl Fn(Request) -> Reply + Send + Sync + 'static,
    ) {
        let slots = Arc::new(Workers::new(parallel));
        let workers = std::sync::Arc::<_>::clone(&self.workers);
        let handler = Arc::new(handler);
        self.route(method, path, limit, move |req| -> Task<Reply> {
            let Some(slot) = slots.permit() else {
                return Box::pin(async {
                    Response::new(crate::FinalStatus::SERVICE_UNAVAILABLE).into()
                });
            };
            let handler = Arc::clone(&handler);
            workers.run(req, move |req| {
                let _slot = slot;
                handler(req)
            })
        });
    }
    /// A layer written as a plain function. Call [`SyncNext::run`] for the
    /// reply of the remaining chain, or return early without it.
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
    /// Outside [`blocking::Server`](super::blocking::Server) the rest of the
    /// request moves to one worker thread, under
    /// [`max_workers`](Self::max_workers).
    pub fn sync_layer<R: Into<Reply>>(
        &mut self,
        layer: impl Fn(Request, SyncNext) -> R + Send + Sync + 'static,
    ) {
        let workers = std::sync::Arc::<_>::clone(&self.workers);
        let layer = Arc::new(layer);
        self.layers.push(Arc::new(move |req, next| {
            let layer = Arc::clone(&layer);
            workers.run(req, move |req| layer(req, SyncNext(next)).into())
        }));
    }
    /// Maximum concurrent offloaded synchronous handlers, layers and body
    /// sources for this app. The blocking server runs synchronous handlers,
    /// layers and uncompressed writers inline. The default is 256.
    pub fn max_workers(&mut self, limit: usize) {
        self.workers.limit.store(limit, Ordering::Relaxed);
    }
    /// [`call`](Self::call) without an executor, on this thread.
    pub fn call_blocking(&self, mut req: Request) -> Reply {
        req.inline = true;
        block_on(self.call(req))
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
        if let Some(stop) = &self.stop {
            return stop.wait(timeout);
        }
        let clock = self.clocks.monotonic;
        let start = clock();
        while !self.stopping() {
            let left = timeout.saturating_sub(clock().saturating_duration_since(start));
            if left.is_zero() {
                return false;
            }
            std::thread::sleep(left.min(Duration::from_millis(50)));
        }
        true
    }
}

struct PipeWriter {
    tx: async_channel::Sender<Packet>,
    /// Blocks the reader has emptied, to be filled again here: a block
    /// goes round between the two sides instead of being freed by the reader.
    back: async_channel::Receiver<Vec<u8>>,
    buf: Vec<u8>,
}
impl Write for PipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len() == BLOCK {
            self.flush()?;
        }
        let n = data.len().min(BLOCK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        // An empty packet would end the body.
        if self.buf.is_empty() {
            return Ok(());
        }
        let next = self
            .back
            .try_recv()
            .unwrap_or_else(|_| Vec::with_capacity(BLOCK));
        self.tx
            .send_blocking(Ok(std::mem::replace(&mut self.buf, next)))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}
/// Run a producer on a pooled thread, one block ahead of the reader.
pub(super) fn pipe(producer: Producer, admitted: Admitted) -> io::Result<Reader> {
    let Admitted {
        permit,
        threads,
        info,
    } = admitted;
    let (tx, rx) = async_channel::bounded(1);
    // Room for every block in flight, so a spent one is never dropped.
    let (back_tx, back) = async_channel::bounded(3);
    let spawned = threads.submit(Box::new(move || {
        let permit = permit;
        let mut out = PipeWriter {
            tx,
            back,
            buf: Vec::with_capacity(BLOCK),
        };
        // Only this last packet makes a clean end. A panic leaves it out.
        let end = producer(&mut out).and_then(|()| out.flush());
        // A keep-alive peer may need the worker again as soon as it sees the
        // end of this body.
        drop(permit);
        drop(out.tx.send_blocking(end.map(|()| Vec::new())));
    }));
    if let Err((_, error)) = spawned {
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerFailed {
            id: info.id,
            listener: info.listener,
            phase: straumr_diagnostics::ServerPhase::Spawn,
            kind: error.kind(),
        });
        return Err(error);
    }
    Ok(Box::new(Incoming {
        back: Some(back_tx),
        pull: false,
        data: Box::pin(rx),
        pending: false,
        ended: false,
        current: Cursor::new(Vec::new()),
    }))
}

pub(super) struct FailedReader(pub(super) io::ErrorKind);

impl futures_lite::io::AsyncRead for FailedReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Err(self.0.into()))
    }
}
