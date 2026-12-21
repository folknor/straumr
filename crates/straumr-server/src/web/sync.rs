//! Synchronous handlers, layers and body producers. A thread that may block,
//! the connection's own or a worker, runs them in place. Anything else hands
//! them to a worker once per request.
use super::{
    App, Body, ContextInfo, Incoming, Next, Packet, Producer, Reader, Reply, Request, Task,
    drive::BLOCK,
};
use crate::Response;
use futures_lite::{future::block_on, io::Cursor};
use std::{
    io::{self, Read, Write},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

/// Counts running synchronous calls against a limit, without a queue.
pub(crate) struct Workers {
    used: AtomicUsize,
    limit: AtomicUsize,
}
impl Default for Workers {
    fn default() -> Self {
        Self::new(256)
    }
}
struct Permit(Arc<Workers>);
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

/// How long a pooled thread waits for its next job before it ends.
const LINGER: Duration = Duration::from_secs(10);
type Job = Box<dyn FnOnce() + Send>;
/// A pooled thread waiting for a job, newest last.
struct Idle {
    id: u64,
    tx: mpsc::SyncSender<Job>,
}
static IDLE: Mutex<Vec<Idle>> = Mutex::new(Vec::new());
static THREADS: AtomicU64 = AtomicU64::new(0);
fn idle() -> MutexGuard<'static, Vec<Idle>> {
    IDLE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run `job` on a pooled thread, starting one only when none is idle. The
/// limits stay with the callers' permits; the pool only keeps threads, so a
/// call costs no thread spawn and runs where the allocator's thread cache is
/// already warm. The newest idle thread is taken first, and one left idle for
/// [`LINGER`] ends.
fn spawn(job: Job) -> io::Result<()> {
    let mut job = job;
    loop {
        let next = idle().pop();
        let Some(next) = next else { break };
        match next.tx.send(job) {
            Ok(()) => return Ok(()),
            Err(mpsc::SendError(back)) => job = back,
        }
    }
    let (tx, rx) = mpsc::sync_channel(1);
    tx.send(job).map_err(|_| io::Error::other("pool channel"))?;
    let id = THREADS.fetch_add(1, Ordering::Relaxed);
    crate::spawn_named("straumr-sync", move || work(id, &tx, &rx)).map(drop)
}
/// A panicking job ends its thread, which was in no idle list at the time.
fn work(id: u64, tx: &mpsc::SyncSender<Job>, rx: &mpsc::Receiver<Job>) {
    let Ok(mut job) = rx.recv() else { return };
    loop {
        job();
        idle().push(Idle { id, tx: tx.clone() });
        job = match rx.recv_timeout(LINGER) {
            Ok(job) => job,
            Err(_) => {
                let mut list = idle();
                if let Some(at) = list.iter().position(|i| i.id == id) {
                    list.swap_remove(at);
                    return;
                }
                drop(list);
                // Taken from the list just now: its job is on the way.
                match rx.recv() {
                    Ok(job) => job,
                    Err(_) => return,
                }
            }
        };
    }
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
        if let Err(error) = spawn(Box::new(move || {
            #[cfg(feature = "tokio")]
            let _entered = runtime.as_ref().map(|r| r.enter());
            if !tx.is_closed() {
                let reply = job(req);
                // A keep-alive peer may issue its next request immediately.
                drop(permit);
                drop(tx.try_send(reply));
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
        rx.recv()
            .await
            .unwrap_or_else(|_| Response::new(503).into())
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
    /// use straumr_server::{Response, web::{App, Request}};
    ///
    /// fn greet(req: Request) -> io::Result<Response> {
    ///     let name = req.body.blocking().collect(64)?;
    ///     Ok(Response::new(200).body([b"hello ", &name[..]].concat()))
    /// }
    /// let mut app = App::default();
    /// app.blocking_route("POST", "/greet", 64, greet);
    /// ```
    pub fn blocking_route<R: Into<Reply>>(
        &mut self,
        method: &str,
        path: &str,
        max_body: u64,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) {
        let workers = std::sync::Arc::<_>::clone(&self.workers);
        let handler = Arc::new(handler);
        let call = move |req| {
            let handler = Arc::clone(&handler);
            workers.run(req, move |req| handler(req).into())
        };
        self.routes
            .insert_app(method, path, (max_body, Arc::new(call)));
    }
    /// A [`blocking_route`](Self::blocking_route) with a limit of its own: at
    /// most `parallel` calls at once on any driver, no waiting queue, 503
    /// beyond. An executing handler retains its slot until it returns, even
    /// after shutdown.
    pub fn sync_route(
        &mut self,
        method: &str,
        path: &str,
        max_body: u64,
        parallel: usize,
        handler: impl Fn(Request) -> Reply + Send + Sync + 'static,
    ) {
        let slots = Arc::new(Workers::new(parallel));
        let handler = Arc::new(handler);
        self.route(method, path, max_body, move |req| {
            let handler = Arc::clone(&handler);
            match slots.permit() {
                Some(permit) if req.inline => Box::pin(async move {
                    let _permit = permit;
                    handler(req)
                }),
                permit => launch(permit, req, move |req| handler(req)),
            }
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
    ///         return Response::new(401).into();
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
    /// sources for this app. The blocking server runs these inline. The
    /// default is 256.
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
        let clock = self.clock.unwrap_or(Instant::now);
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

/// A [`Body`] for synchronous code, from [`Body::blocking`].
pub struct BlockingBody(pub(super) Body);
impl Read for BlockingBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        block_on(futures_lite::AsyncReadExt::read(&mut self.0, buf))
    }
}
impl BlockingBody {
    /// The whole body, up to the route limit and this cap.
    pub fn collect(self, cap: usize) -> io::Result<Vec<u8>> {
        block_on(self.0.collect(cap))
    }
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(self, cap: usize) -> io::Result<T> {
        block_on(self.0.json(cap))
    }
    #[cfg(feature = "form")]
    pub fn form<T: serde::de::DeserializeOwned>(self, cap: usize) -> io::Result<T> {
        block_on(self.0.form(cap))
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
pub(super) fn pipe(producer: Producer, workers: &Arc<Workers>, info: &ContextInfo) -> Reader {
    let Some(permit) = workers.permit() else {
        return Box::new(FailedReader(io::ErrorKind::WouldBlock));
    };
    let (tx, rx) = async_channel::bounded(1);
    // Room for every block in flight, so a spent one is never dropped.
    let (back_tx, back) = async_channel::bounded(3);
    let spawned = spawn(Box::new(move || {
        let _permit = permit;
        let mut out = PipeWriter {
            tx,
            back,
            buf: Vec::with_capacity(BLOCK),
        };
        // Only this last packet makes a clean end. A panic leaves it out.
        let end = producer(&mut out).and_then(|()| out.flush());
        drop(out.tx.send_blocking(end.map(|()| Vec::new())));
    }));
    if let Err(error) = spawned {
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerFailed {
            id: info.id,
            listener: info.listener,
            phase: straumr_diagnostics::ServerPhase::Spawn,
            kind: error.kind(),
        });
        return Box::new(FailedReader(error.kind()));
    }
    Box::new(Incoming {
        back: Some(back_tx),
        pull: false,
        data: Box::pin(rx),
        pending: false,
        ended: false,
        current: Cursor::new(Vec::new()),
    })
}

struct FailedReader(io::ErrorKind);

impl futures_lite::io::AsyncRead for FailedReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Err(self.0.into()))
    }
}
