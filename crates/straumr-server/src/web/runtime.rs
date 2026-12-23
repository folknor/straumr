//! Tokio drivers. Shutdown closes the listeners, wakes idle readers and gives
//! active handlers and upgrades a shared drain budget.
//!
//! Pass an array or vector of listeners to [`Server::tcp`] to share one
//! admission budget. Use [`Server::serve`] for a mix of transports.
//!
//! `Server` bounds connection count, queue length and admission wait. Its
//! `config` controls the HTTP read and write budgets. Add an application
//! deadline with [`App::request_timeout`] where handlers need one. The
//! deadline ends when a handler returns a reply, so event streams can
//! stay open. Producers should send heartbeats within [`Config::silence`]
//! and watch [`ContextInfo::shutdown`] to finish during drain.
//!
//! ```no_run
//! use std::time::Duration;
//! use straumr_server::{BodyLimit, Response, web::{App, runtime::Server}};
//! use tokio::net::TcpListener;
//!
//! async fn serve(listener: TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<()> {
//!     let mut app = App::default();
//!     app.request_timeout(Duration::from_secs(15));
//!     app.route(straumr_server::Method::POST, "/heartbeat", BodyLimit(1 << 20), |req| async move {
//!         let read = req.body.collect(BodyLimit(1 << 20)).await;
//!         read.map(|_| Response::new(straumr_server::FinalStatus::NO_CONTENT))
//!     });
//!     let mut server = Server::new(app);
//!     server.admission.max_connections = 256;
//!     server.admission.admission_timeout = Duration::from_secs(1);
//!     server.tcp(listener, stop).await
//! }
//! ```
use super::{
    App, Config, ContextInfo, Peer, Source, Threads, Upgrade, Upgraded, Whose,
    drive::{self, Wire},
};
use crate::{
    Cancelled, ConnectionError, EventSink, ListenerEvent, Phase,
    admission::{AcceptBackoff, AdmissionQueue, idle_victims},
    failure::{Failed, silent},
    time::{Deadline, MAX_WAIT, expired, left},
};
use futures_lite::FutureExt as _;
use std::{
    collections::HashMap,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
        mpsc::SyncSender,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore, watch},
    task::JoinSet,
    time::timeout,
};

#[derive(Default)]
struct Pressure {
    entries: Mutex<HashMap<u64, IdleEntry>>,
    changed: Notify,
}

struct IdleEntry {
    since: Instant,
    evicted: bool,
    wake: Arc<Notify>,
}

impl Pressure {
    fn evict(&self, wanted: usize) {
        if wanted == 0 {
            return;
        }
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let victims = idle_victims(
            entries
                .iter()
                .map(|(&id, e)| (id, Some(e.since), e.evicted)),
            wanted,
        );
        for id in victims {
            let entry = entries.get_mut(&id).expect("selected under registry lock");
            entry.evicted = true;
            entry.wake.notify_one();
        }
    }
}

struct IdleRegistration {
    pressure: Arc<Pressure>,
    id: u64,
    wake: Arc<Notify>,
}

impl IdleRegistration {
    fn new(pressure: Arc<Pressure>, id: u64) -> Self {
        Self {
            pressure,
            id,
            wake: Arc::default(),
        }
    }

    fn enter(&self, since: Instant) {
        self.pressure
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                self.id,
                IdleEntry {
                    since,
                    evicted: false,
                    wake: Arc::<_>::clone(&self.wake),
                },
            );
        self.pressure.changed.notify_one();
    }

    /// Arbitrate a completed read against an eviction under the same lock.
    fn leave(&self) -> bool {
        let mut entries = self
            .pressure
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if entries.get(&self.id).is_some_and(|entry| entry.evicted) {
            return true;
        }
        entries.remove(&self.id);
        false
    }
}

impl Drop for IdleRegistration {
    fn drop(&mut self) {
        self.pressure
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

struct Socket<'a, S> {
    stream: S,
    cfg: Config,
    total: Deadline,
    stop: watch::Receiver<bool>,
    idle_registration: &'a IdleRegistration,
    can_upgrade: bool,
    idle: bool,
    /// Another peer waits for the place.
    evicted: bool,
    head: bool,
    eof: bool,
    whose: Whose,
    phase: &'a mut Phase,
}
impl<S> Socket<'_, S> {
    fn finish_read(&mut self, result: io::Result<usize>) -> io::Result<usize> {
        if self.idle && self.idle_registration.leave() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerIdleEvicted {
                count: 1
            });
            self.evicted = true;
            return Ok(0);
        }
        result
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> Socket<'_, S> {
    async fn say_goodbye(&mut self, unread: bool) -> io::Result<()> {
        if self.evicted {
            // A goodbye that has to wait for the peer would hold the place.
            drop(futures_lite::future::poll_once(self.stream.shutdown()).await);
            return Ok(());
        }
        let start = (self.cfg.transport.clocks.monotonic)();
        let policy = crate::blocking::transport::Closing::new(
            self.cfg.transport,
            start,
            Deadline::NEVER,
            unread && !self.eof,
        );
        timed(
            self.cfg.transport.clocks.monotonic,
            self.total,
            policy.end,
            |cx| Pin::new(&mut self.stream).poll_shutdown(cx),
        )
        .await?;
        let Some((deadline, mut left)) = policy.discard else {
            return Ok(());
        };
        let mut buf = [0; crate::DISCARD_BLOCK];
        while left > 0 {
            let n = left.min(buf.len());
            match timed(
                self.cfg.transport.clocks.monotonic,
                self.total,
                deadline,
                |cx| input(cx, &mut self.stream, &mut buf[..n], &mut self.eof),
            )
            .await
            {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(error) if crate::time::cancelled(&error).is_some() => return Err(error),
                Err(error) => {
                    self.whose.failure(Phase::Linger, Failed::wire(error));
                    return Ok(());
                }
            }
        }
        self.whose.linger_limit();
        Ok(())
    }
}
/// Run `task` until `end`, None if that came first. Check the configured
/// clock on every poll, including when both the task and timer wake up.
/// Tokio cannot arm a timer for the last instants of the clock, so a
/// distant end is waited for in steps. A timer that covered
/// all the time left is the end, whatever an injected clock says by then.
async fn within<T>(
    clock: fn() -> Instant,
    end: Deadline,
    task: impl Future<Output = T>,
) -> Option<T> {
    if end == Deadline::NEVER {
        return Some(task.await);
    }
    let mut task = std::pin::pin!(task);
    let mut guarded = std::future::poll_fn(|cx| {
        if end.passed(clock()) {
            return std::task::Poll::Ready(None);
        }
        task.as_mut().poll(cx).map(Some)
    });
    loop {
        let left = end.left(clock());
        match timeout(left.min(MAX_WAIT), &mut guarded).await {
            Ok(done) => return done,
            Err(_) if left <= MAX_WAIT => return None,
            Err(_) => {}
        }
    }
}
fn connected(total: Deadline, now: Instant) -> Result<(), Cancelled> {
    if total.passed(now) {
        return Err(Cancelled::ConnectionDeadline);
    }
    Ok(())
}

async fn timed<T>(
    clock: fn() -> Instant,
    total: Deadline,
    d: Deadline,
    mut task: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<T> {
    // One poll of the connection can run the handler and any number
    // of immediately ready operations before the outer timer runs again.
    let now = clock();
    connected(total, now)?;
    left(d, now)?;
    // Retry inside the original wait. Even a stream that is interrupted
    // every time must yield to the timers and the stop signal.
    let work = poll_fn(|cx| match task(cx) {
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        result => result,
    });
    let result = within(clock, d, work).await;
    let now = clock();
    connected(total, now)?;
    let result = result.ok_or_else(expired)??;
    left(d, now)?;
    Ok(result)
}
/// The time a transport may take to become a stream of requests. Only one
/// that shakes hands spends it, so a plain connection cannot run out of it.
struct Handshake {
    clock: fn() -> Instant,
    budget: Duration,
}
impl Handshake {
    /// The opening says whose failure its own is. An error of its that looks
    /// like the end of this budget may be that of another.
    async fn within<T>(
        self,
        opening: impl Future<Output = Result<T, Failed>>,
    ) -> Result<T, Failed> {
        let end = Deadline::after((self.clock)(), self.budget);
        let in_time = || left(end, (self.clock)()).map_err(Failed::wire);
        in_time()?;
        let opened = within(self.clock, end, opening).await;
        let opened = opened.ok_or_else(|| Failed::wire(expired()))??;
        in_time()?;
        Ok(opened)
    }
}
// One outer timer includes queueing, handshake, exchanges and any upgrade.
// A connection timeout aborts the operation even while a handler is pending.
async fn bounded<T>(
    clock: fn() -> Instant,
    end: Deadline,
    task: impl Future<Output = Result<T, Failed>>,
) -> Result<T, Failed> {
    let over = || Failed::from(Cancelled::ConnectionDeadline).at(Phase::Connection);
    let done = within(clock, end, task).await.ok_or_else(over)?;
    match done {
        Err(failed)
            if failed.cause == crate::FailureCause::Cancelled(Cancelled::ConnectionDeadline) =>
        {
            Err(failed.at(Phase::Connection))
        }
        Ok(_) if end.passed(clock()) => Err(over()),
        result => result,
    }
}

/// Wait for a stop. Once the sender is gone there is nobody left to ask for
/// one, and taking that for a stop would end a request that is on its way.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let abandoned = stop.wait_for(|v| *v).await.is_err();
    if abandoned {
        std::future::pending::<()>().await;
    }
}
// Record EOF even if the deadline expires just as the read returns.
// Closing must not ask the stream for more input then.
fn input(
    cx: &mut Context<'_>,
    stream: &mut (impl AsyncRead + Unpin),
    buf: &mut [u8],
    eof: &mut bool,
) -> Poll<io::Result<usize>> {
    let mut read = ReadBuf::new(buf);
    std::task::ready!(Pin::new(stream).poll_read(cx, &mut read))?;
    let n = read.filled().len();
    *eof |= n == 0 && !buf.is_empty();
    Poll::Ready(Ok(n))
}

impl<S: AsyncRead + AsyncWrite + Unpin> Wire for Socket<'_, S> {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        let result = tokio::select! {
            biased;
            _ = stopped(&mut self.stop), if self.head => Ok(0),
            _ = self.idle_registration.wake.notified(), if self.idle => Ok(0),
            r = timed(self.cfg.transport.clocks.monotonic, self.total, d, |cx| input(cx, &mut self.stream, b, &mut self.eof)) => r,
        };
        self.finish_read(result)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        d: Deadline,
        shrink_at: Deadline,
        shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        let clock = self.cfg.transport.clocks.monotonic;
        // Input can win even when the timer is ready. At the next wait,
        // shrink immediately if due. Even a zero Tokio timeout can wait
        // for the next millisecond and lose to yet another empty line.
        let release = async {
            if !shrink_at.passed(clock()) {
                within(clock, shrink_at, std::future::pending::<()>()).await;
            }
        };
        // Preserve the idle registration across the buffer shrink timer.
        let result = tokio::select! {
            biased;
            _ = stopped(&mut self.stop), if self.head => Ok(0),
            _ = self.idle_registration.wake.notified(), if self.idle => Ok(0),
            r = timed(self.cfg.transport.clocks.monotonic, self.total, d, |cx| input(cx, &mut self.stream, b, &mut self.eof)) => r,
            _ = release => {
                shrink();
                return self.read(b, d).await;
            }
        };
        self.finish_read(result)
    }
    async fn write(&mut self, mut b: &[u8], d: Deadline) -> io::Result<()> {
        let clock = self.cfg.transport.clocks.monotonic;
        // A sequence of ready partial writes can span the whole budget
        // without once returning Pending to the timer.
        while !b.is_empty() {
            let part = crate::blocking::endpoint::first(b);
            let n = timed(clock, self.total, d, |cx| {
                Pin::new(&mut self.stream).poll_write(cx, part)
            })
            .await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            b = &b[n..];
        }
        timed(clock, self.total, d, |cx| {
            Pin::new(&mut self.stream).poll_flush(cx)
        })
        .await
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        *self.phase = Phase::Linger;
        let result = self.say_goodbye(unread).await;
        // The server ends it itself then, as on the blocking servers. What
        // goes wrong with that is no failure of the connection's.
        if *self.stop.borrow() {
            return Ok(());
        }
        result
    }
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> Result<usize, Failed> {
        let clock = self.cfg.transport.clocks.monotonic;
        let end = Deadline::after(clock(), self.cfg.silence);
        if end.passed(clock()) {
            return Err(silent());
        }
        let read = within(clock, end, futures_lite::AsyncReadExt::read(r.reader(), b));
        let n = read
            .await
            .ok_or_else(silent)?
            .map_err(Failed::application)?;
        if end.passed(clock()) {
            return Err(silent());
        }
        Ok(n)
    }
    fn alive(&self) -> Result<(), Cancelled> {
        connected(self.total, (self.cfg.transport.clocks.monotonic)())
    }
    fn takes(&self, upgrade: &Upgrade) -> bool {
        self.can_upgrade && matches!(upgrade, Upgrade::State(_))
    }
    fn phase(&mut self, phase: Phase) {
        *self.phase = phase;
    }
    fn stopping(&self) -> bool {
        *self.stop.borrow()
    }
    fn idle(&mut self, since: Option<Instant>) {
        if let Some(since) = since {
            self.idle_registration.enter(since);
        }
        self.idle = since.is_some();
    }
    fn head(&mut self, head: bool) -> bool {
        self.head = head;
        true
    }
}
/// What a connection borrows from whoever accepted it.
struct Host<'a> {
    total: Deadline,
    idle: &'a IdleRegistration,
    can_upgrade: bool,
    threads: &'a Threads,
    phase: &'a mut Phase,
    whose: Whose,
}
async fn connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: Config,
    mut info: ContextInfo,
    host: Host<'_>,
) -> Result<Option<Upgraded<S>>, Failed> {
    let (_hold, rx) = watch::channel(false);
    let mut wire = Socket {
        stream,
        cfg,
        total: host.total,
        stop: info.shutdown.clone().unwrap_or(rx),
        idle_registration: host.idle,
        can_upgrade: host.can_upgrade,
        idle: false,
        evicted: false,
        head: true,
        eof: false,
        whose: host.whose.clone(),
        phase: host.phase,
    };
    let served = drive::drive(&mut wire, app, cfg, &mut info, host.whose, host.threads);
    let result = served.await?;
    Ok(result.map(|(leftover, upgrade)| Upgraded {
        stream: wire.stream,
        leftover,
        state: upgrade.into_state(),
        info,
    }))
}
/// Drive one stream of your own.
///
/// What went wrong and was answered goes to `events`, for the connection that
/// `info` names. What ends the connection is returned, and nowhere else.
pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: Config,
    info: ContextInfo,
    events: EventSink,
) -> Result<Option<Upgraded<S>>, ConnectionError> {
    let idle = IdleRegistration::new(Arc::default(), info.id);
    let whose = Whose {
        events: events.weak(),
        ..info.whose()
    };
    let mut phase = Phase::Setup;
    let clock = cfg.transport.clocks.monotonic;
    let total = Deadline::after(
        clock(),
        cfg.transport.connection_timeout.unwrap_or(Duration::MAX),
    );
    let served = bounded(
        clock,
        total,
        connection(
            stream,
            app,
            cfg,
            info,
            Host {
                total,
                idle: &idle,
                can_upgrade: true,
                threads: &Threads::shared(),
                phase: &mut phase,
                whose,
            },
        ),
    )
    .await;
    served.map_err(|failed| failed.ended(phase))
}

impl App {
    /// Add a deadline for inner middleware, upload and handler work. Register
    /// after logging to let the logger observe a 503 on expiry, which
    /// [`Reply::timed_out`](super::Reply::timed_out) tells from any other. A
    /// returned response stream or upgraded session has its own lifetime. The
    /// filters around an answer to a failed upload run within the budget.
    ///
    /// Requires a Tokio runtime with time enabled, including in-process calls.
    /// Futures must yield. An interim Continue write has its own write deadline
    /// and can delay the timeout response. A running sync handler keeps its
    /// slot until it returns.
    pub fn request_timeout(&mut self, budget: Duration) {
        self.layer(move |req, next| async move {
            let clock = req.info.clocks.monotonic;
            let deadline = Deadline::after(clock(), budget);
            if !deadline.passed(clock())
                && let Some(reply) = within(clock, deadline, next.run(req)).await
                && !deadline.passed(clock())
            {
                return reply;
            }
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerRequestTimeout);
            let mut reply = super::Reply::from(
                crate::Response::new(crate::FinalStatus::SERVICE_UNAVAILABLE).close(),
            );
            reply.trouble().timed_out = true;
            reply
        });
    }
}

/// A connection of the listener. Its task can be dropped in the middle of an
/// exchange, or of an upgrade, and reports that as the blocking servers do.
struct Running {
    whose: Whose,
    phase: Phase,
    /// Why the server drops it. Unset if somebody has dropped the server.
    cut: Arc<OnceLock<Cancelled>>,
    done: bool,
}
impl Drop for Running {
    fn drop(&mut self) {
        // Nothing is lost with one that waits for a request, or is closing.
        let waits = matches!(
            self.phase,
            Phase::Setup | Phase::Handshake | Phase::Head | Phase::Linger
        );
        if !self.done && !waits {
            let reason = self.cut.get().copied().unwrap_or(Cancelled::Forced);
            self.whose.failure(self.phase, reason.into());
        }
    }
}

/// A cancelled listener drops its JoinSet. Synchronous work can outlive
/// those tasks and still needs the same stop signal as on normal shutdown.
struct StopOnDrop<'a>(&'a watch::Sender<bool>);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// Counts what a server has turned away or could not tell. Clones can outlive
/// the server, and do not keep its event channel open.
#[derive(Clone, Default)]
pub struct AdmissionStats {
    rejected: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
}

impl AdmissionStats {
    /// Accepted sockets refused during admission, including queued ones
    /// discarded on shutdown.
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
    /// Events that the channel of [`Server::with_events`] had no room or no
    /// receiver for.
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

mod listener;
use listener::{Accepted, Io, Listen, Setup, next_accept};
pub use listener::{Listener, Listeners};

pub struct Server {
    pub app: Arc<App>,
    pub config: Config,
    pub admission: crate::Admission,
    /// First [`ContextInfo::listener`] number. Listeners are numbered in order.
    pub listener: usize,
    /// How long an idle thread of this server remains available for reuse.
    /// It runs offloaded synchronous handlers, layers and body sources; how
    /// many may run at once is the [`App`]'s
    /// [`max_workers`](App::max_workers), shared with every server of the app.
    pub worker_idle_timeout: Duration,
    admission_stats: AdmissionStats,
    events: EventSink,
}
impl Server {
    pub fn new(app: App) -> Self {
        Self {
            app: Arc::new(app),
            config: Config {
                transport: crate::TransportConfig {
                    tcp: crate::TcpOptions::RUNTIME,
                    ..Default::default()
                },
                ..Config::default()
            },
            admission: crate::Admission::default(),
            listener: 0,
            worker_idle_timeout: Duration::from_secs(10),
            admission_stats: AdmissionStats::default(),
            events: EventSink::default(),
        }
    }
    /// Attach a bounded channel for what goes wrong, as on the blocking
    /// servers. A receiver that is slow or gone loses events, which
    /// [`AdmissionStats::dropped_events`] counts, and holds up nothing. The
    /// channel closes once the server is done, whatever the application still
    /// has of its requests. Only work on another thread that may still have a
    /// panic to report holds it open for longer, see
    /// [`EventSink`].
    #[must_use]
    pub fn with_events(mut self, tx: SyncSender<ListenerEvent>) -> Self {
        self.events = EventSink::counting(tx, Arc::clone(&self.admission_stats.dropped));
        self
    }
    fn reject(&self, id: u64, peer: Peer, listener: usize) {
        let rejected = &self.admission_stats.rejected;
        let total = rejected.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        self.events.emit(ListenerEvent::Rejected {
            id,
            peer,
            listener,
            total,
        });
    }
    /// Obtain a live counter before transferring the server to its driver.
    pub fn admission_stats(&self) -> AdmissionStats {
        self.admission_stats.clone()
    }

    /// Serve any combination of HTTP and HTTPS listeners. Each TLS listener
    /// has its own acceptor. Use [`Self::tcp_with`] for typed upgrades.
    pub async fn serve(
        self,
        listeners: impl IntoIterator<Item = Listener>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            Listeners(listeners.into_iter().collect()),
            shutdown,
            Accepted::open,
            None::<fn(Upgraded<Box<dyn Io>>) -> std::future::Ready<io::Result<()>>>,
        )
        .await
    }

    /// Serve HTTP on one or more TCP sockets with a shared admission queue.
    pub async fn tcp(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            listeners.into(),
            shutdown,
            |s: TcpStream, _| async { Ok(Ready::from(s)) },
            None::<fn(Upgraded<TcpStream>) -> std::future::Ready<io::Result<()>>>,
        )
        .await
    }
    /// The accept hook runs inside admission and may perform a TLS handshake.
    /// It must finish within `handshake_timeout`. An error it returns is
    /// reported as [`Application`](crate::FailureCause::Application), unless its
    /// payload is a [`Cancelled`] or it is directly that of a TLS stream of
    /// straumr-tls. That is taken for the stream it makes of this socket, so
    /// wrap the error of any other.
    /// The upgrade callback owns the socket until it returns or drain expires.
    pub async fn tcp_with<S, H, F, U, G>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        shutdown: impl Future<Output = ()>,
        accept: H,
        upgrade: U,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(TcpStream) -> F + Send + Sync + 'static,
        F: Future<Output = io::Result<S>> + Send,
        U: Fn(Upgraded<S>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        let accept = Arc::new(accept);
        self.run(
            listeners.into(),
            shutdown,
            move |s, handshake: Handshake| {
                let accept = Arc::clone(&accept);
                async move {
                    // What the hook does before its future counts as well.
                    let opening = async { accept(s).await.map_err(hooked) };
                    handshake.within(opening).await.map(Ready::from)
                }
            },
            Some(upgrade),
        )
        .await
    }
    /// Serve HTTPS. Handshakes take an admission slot, never hold up the
    /// accept loop and must finish within `handshake_timeout`. Keep a clone
    /// of the acceptor to swap its certificate later.
    #[cfg(feature = "tls")]
    pub async fn tls(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.encrypted(listeners, acceptor, shutdown, None::<Never>)
            .await
    }
    /// HTTPS with upgrades. The callback owns the TLS stream and ends it with
    /// `AsyncWriteExt::shutdown`, or through its WebSocket.
    #[cfg(feature = "tls")]
    pub async fn tls_with<U, G>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
        upgrade: U,
    ) -> io::Result<()>
    where
        U: Fn(Upgraded<crate::tls::AsyncStream>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        self.encrypted(listeners, acceptor, shutdown, Some(upgrade))
            .await
    }
    #[cfg(feature = "tls")]
    async fn encrypted<U, G>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
        upgrade: Option<U>,
    ) -> io::Result<()>
    where
        U: Fn(Upgraded<crate::tls::AsyncStream>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        self.run(
            listeners.into(),
            shutdown,
            move |s, handshake: Handshake| {
                let acceptor = acceptor.clone();
                async move {
                    let opening = async { acceptor.accept_async(s).await.map_err(Failed::wire) };
                    let (stream, info) = handshake.within(opening).await?;
                    Ok(Ready {
                        stream,
                        tls: Some(info),
                    })
                }
            },
            upgrade,
        )
        .await
    }
    #[cfg(unix)]
    pub async fn unix(
        self,
        listeners: impl Into<Listeners<tokio::net::UnixListener>>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            listeners.into(),
            shutdown,
            |s: tokio::net::UnixStream, _| async { Ok(Ready::from(s)) },
            None::<fn(Upgraded<tokio::net::UnixStream>) -> std::future::Ready<io::Result<()>>>,
        )
        .await
    }
    async fn run<L: Listen, S, H, F, U, G>(
        self,
        listeners: Listeners<L>,
        shutdown: impl Future<Output = ()>,
        accept: H,
        upgrade: Option<U>,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(L::Stream, Handshake) -> F + Send + Sync + 'static,
        F: Future<Output = Result<Ready<S>, Failed>> + Send,
        U: Fn(Upgraded<S>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        use straumr_diagnostics::{Event as Diagnostic, report};
        let Listeners(listeners) = listeners;
        if listeners.is_empty() || self.listener.checked_add(listeners.len() - 1).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid listener range",
            ));
        }
        let mut tasks = JoinSet::new();
        let cut = Arc::new(OnceLock::new());
        let slots = Arc::new(Semaphore::new(
            self.admission.max_connections.min(Semaphore::MAX_PERMITS),
        ));
        let (stop, _) = watch::channel(false);
        let signal = StopOnDrop(&stop);
        let evict = Arc::new(Pressure::default());
        let hooks = Arc::new((accept, upgrade));
        let threads = Threads::new(self.worker_idle_timeout);
        let mut id = 0u64;
        tokio::pin!(shutdown);
        let mut pending =
            AdmissionQueue::new(self.admission, self.config.transport.connection_timeout);
        let mut retries = vec![AcceptBackoff::default(); listeners.len()];
        let mut cursor = 0;
        let clock = self.config.transport.clocks.monotonic;
        let reject = |(_, peer, listener, id, _)| self.reject(id, peer, listener);
        let result = loop {
            let now = pending.expire(clock, reject);
            let wait = pending.next_deadline(now);
            evict.evict(pending.evict_wanted(slots.available_permits()));
            let backoff = retries.iter().filter_map(|r| r.remaining(now)).min();
            let (stream, peer, listener, id, start, permit) = tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if joined.is_some_and(|result| result.is_err()) {
                        report!(Diagnostic::ServerTaskPanicked);
                    }
                    continue;
                },
                _ = tokio::time::sleep(wait.unwrap_or_default()), if wait.is_some() => continue,
                _ = std::future::ready(()), if !pending.is_empty() && slots.available_permits() != 0 => {
                    let Some((stream, peer, listener, id, start)) = pending.admit(slots.available_permits(), clock, reject) else {
                        continue;
                    };
                    (stream, peer, listener, id, start, Arc::clone(&slots).try_acquire_owned().expect("sole admission loop"))
                }
                _ = evict.changed.notified() => continue,
                _ = tokio::time::sleep(backoff.unwrap_or_default()), if backoff.is_some() => continue,
                (index, next) = next_accept(&listeners, &retries, &mut cursor, now) => match next {
                    Ok((stream, peer)) => {
                        retries[index] = AcceptBackoff::default();
                        let listener = self.listener + index;
                        let start = (self.config.transport.clocks.monotonic)();
                        id = id.wrapping_add(1);
                        if pending.is_empty() && let Ok(permit) = Arc::clone(&slots).try_acquire_owned() {
                            (stream, peer, listener, id, start, permit)
                        } else {
                            if pending.push(start, (stream, peer, listener, id, start)).is_err() {
                                self.reject(id, peer, listener);
                            }
                            continue;
                        }
                    }
                    Err(e) if crate::blocking::listener::retryable_accept(&e) => {
                        if retries[index].fail((self.config.transport.clocks.monotonic)(), self.admission.accept_retry) {
                            let listener = self.listener + index;
                            self.events.emit(ListenerEvent::AcceptRetry { listener, error: e });
                        }
                        continue;
                    }
                    Err(e) => break Err(e),
                },
            };
            report!(Diagnostic::ServerAccepted { id, listener });
            let mut rx = stop.subscribe();
            let info = ContextInfo {
                peer,
                id,
                listener,
                shutdown: Some(rx.clone()),
                ..ContextInfo::default()
            };
            let whose = Whose {
                events: self.events.weak(),
                ..info.whose()
            };
            let events = self.events.clone();
            let app = std::sync::Arc::<_>::clone(&self.app);
            let cfg = self.config;
            let handshake = Handshake {
                clock: cfg.transport.clocks.monotonic,
                budget: self.admission.handshake_timeout,
            };
            let evict = std::sync::Arc::<_>::clone(&evict);
            let hooks = std::sync::Arc::<_>::clone(&hooks);
            let threads = Threads::clone(&threads);
            let cut = Arc::clone(&cut);
            let tcp = self.config.transport.tcp;
            tasks.spawn(async move {
                let idle = IdleRegistration::new(evict, id);
                let _permit = permit;
                // For as long as there may be something to report.
                let _events = events;
                let mut running = Running {
                    whose,
                    phase: Phase::Setup,
                    cut,
                    done: false,
                };
                let (phase, whose) = (&mut running.phase, &running.whose);
                let total = Deadline::after(
                    start,
                    cfg.transport.connection_timeout.unwrap_or(Duration::MAX),
                );
                let result = std::panic::AssertUnwindSafe(bounded(clock, total, async {
                    let setup = stream.setup(tcp, cfg.transport.write_timeout);
                    setup.map_err(Failed::wire)?;
                    *phase = Phase::Handshake;
                    let ready = tokio::select! {
                        _ = stopped(&mut rx) => return Ok(()),
                        r = (hooks.0)(stream, handshake) => r?,
                    };
                    // The handshake has a budget of its own, which may outlast
                    // the connection's. No request is served then.
                    connected(total, clock())?;
                    #[cfg(feature = "tls")]
                    let info = ContextInfo {
                        tls: ready.tls,
                        ..info
                    };
                    let host = Host {
                        total,
                        idle: &idle,
                        can_upgrade: hooks.1.is_some(),
                        threads: &threads,
                        phase: &mut *phase,
                        whose: whose.clone(),
                    };
                    if let Some(up) = connection(ready.stream, &app, cfg, info, host).await? {
                        connected(total, clock())?;
                        *phase = Phase::Upgrade;
                        // No handoff is taken without it.
                        if let Some(callback) = &hooks.1 {
                            let done = callback(up).await;
                            done.map_err(|e| Failed::callback(e).during(Phase::Upgrade))?;
                        }
                    }
                    Ok(())
                }))
                .catch_unwind()
                .await;
                running.done = true;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(failed)) => running.whose.failure(running.phase, failed),
                    Err(_) => running.whose.panicked(running.phase),
                }
            });
        };
        // Or the system goes on connecting peers for all of the drain time,
        // whom nobody will ever answer, and a successor cannot have the
        // address.
        drop(listeners);
        for (_, peer, listener, id, _) in pending.drain() {
            self.reject(id, peer, listener);
        }
        drop(signal);
        report!(Diagnostic::ServerStopping { forced: false });
        let drained = Deadline::after(clock(), self.admission.drain_timeout);
        let ended = |result: Result<(), tokio::task::JoinError>| {
            if result.is_err() {
                report!(Diagnostic::ServerTaskPanicked);
            }
        };
        within(clock, drained, async {
            while let Some(result) = tasks.join_next().await {
                ended(result);
            }
        })
        .await;
        // Some may be done that nobody has looked at in time.
        while let Some(result) = tasks.try_join_next() {
            ended(result);
        }
        if !tasks.is_empty() {
            report!(Diagnostic::ServerStopping { forced: true });
            report!(Diagnostic::ServerDrained {
                survivors: tasks.len()
            });
            let _first = cut.set(Cancelled::DrainExpired);
            tasks.shutdown().await;
        } else {
            report!(Diagnostic::ServerDrained { survivors: 0 });
        }
        result
    }
}
/// What an accept hook returned.
fn hooked(error: io::Error) -> Failed {
    #[cfg(feature = "tls")]
    if straumr_tls::tls::Error::of(&error).is_some()
        || straumr_tls::transport_error(&error).is_some()
    {
        return Failed::wire(error);
    }
    Failed::callback(error)
}
/// An accepted stream, after any handshake.
struct Ready<S> {
    stream: S,
    #[cfg(feature = "tls")]
    tls: Option<Arc<crate::tls::Info>>,
}
impl<S> From<S> for Ready<S> {
    fn from(stream: S) -> Self {
        Self {
            stream,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }
}
#[cfg(feature = "tls")]
type Never = fn(Upgraded<crate::tls::AsyncStream>) -> std::future::Ready<io::Result<()>>;
/// A bounded SSE pipe. The producer can select on shutdown and send
/// [`super::sse::HEARTBEAT`] during quiet periods. Writes wait for downstream capacity.
pub fn sse() -> (tokio::io::DuplexStream, super::Reply) {
    use tokio_util::compat::TokioAsyncReadCompatExt;
    let (tx, rx) = tokio::io::duplex(super::drive::BLOCK);
    (tx, super::Reply::sse(rx.compat()))
}

/// A Unix socket removed at shutdown.
/// Use an operator-controlled path. Its parent must be owned by the server
/// user or root and writable only by its owner. It need not be readable.
/// Servers that start and stop at the same moment take turns with a lock
/// file beside the socket, `.NAME.straumr-lock`, which is there only
/// meanwhile. One that gets no lock within a second goes on without.
/// Binding replaces a stale socket file left by a crash. A live listener
/// gives `AddrInUse`, any other file `AlreadyExists`, and a socket this
/// user may not connect to `PermissionDenied`. Shutdown leaves a
/// replacement alone.
#[cfg(unix)]
pub struct Local {
    listener: tokio::net::UnixListener,
    _file: super::local::SocketFile,
}
#[cfg(unix)]
impl Local {
    pub fn bind(path: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let (listener, file) = super::local::bind(path.into())?;
        if let Err(error) = listener.set_nonblocking(true) {
            drop(listener);
            return Err(error);
        }
        Ok(Self {
            listener: tokio::net::UnixListener::from_std(listener)?,
            _file: file,
        })
    }
    pub async fn serve(self, server: Server, stop: impl Future<Output = ()>) -> io::Result<()> {
        // `_file` outlives the listener.
        server.unix(self.listener, stop).await
    }
}

#[cfg(test)]
#[tokio::test]
async fn an_interruption_retries_inside_the_original_wait() {
    thread_local! {
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }
    for expire in [false, true] {
        let mut attempts = 0;
        let until = NOW.get() + Duration::from_secs(1);
        let result = timed(
            || NOW.get(),
            Deadline::NEVER,
            Deadline::at(until),
            |_| {
                attempts += 1;
                if attempts == 1 {
                    if expire {
                        NOW.set(until);
                    }
                    return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
                }
                Poll::Ready(Ok(17))
            },
        )
        .await;
        if expire {
            assert!(crate::time::is_expired(&result.unwrap_err()));
            assert_eq!(attempts, 1);
        } else {
            assert_eq!(result.unwrap(), 17);
            assert_eq!(attempts, 2);
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn lingering_never_reads_past_eof() {
    struct Input(&'static [u8], bool);
    impl AsyncRead for Input {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            assert!(!self.1, "read past EOF");
            self.1 = self.0.is_empty();
            let n = buf.remaining().min(self.0.len());
            buf.put_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }
    let input = Input(b"GET / HTTP/1.1\r\n", false);
    let mut response = Vec::new();
    let upgrade = serve_connection(
        tokio::io::join(input, &mut response),
        &App::default(),
        Config::default(),
        ContextInfo::default(),
        EventSink::default(),
    )
    .await
    .unwrap();
    assert!(upgrade.is_none());
    drop(upgrade);
    assert!(response.starts_with(b"HTTP/1.1 400 "));
}

/// The client is gone before the server closes.
#[cfg(test)]
#[tokio::test]
async fn a_goodbye_that_fails_during_a_stop_is_no_failure() {
    struct Gone;
    impl AsyncRead for Gone {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Gone {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
        }
    }
    for stop in [false, true] {
        let (_sender, shutdown) = watch::channel(stop);
        let info = ContextInfo {
            shutdown: Some(shutdown),
            ..ContextInfo::default()
        };
        let app = App::default();
        let served = serve_connection(Gone, &app, Config::default(), info, EventSink::default());
        let ended = served.await.err().map(|ended| ended.phase);
        assert_eq!(ended, (!stop).then_some(Phase::Linger));
    }
}

/// The caller of `serve_connection` may have dropped its sender long ago. Only
/// a value it has sent is a stop.
#[cfg(test)]
#[tokio::test]
async fn a_shutdown_sender_that_is_gone_is_no_stop() {
    use tokio::io::{AsyncReadExt, duplex};
    const TIME: Duration = Duration::from_secs(5);
    for stop in [false, true] {
        let (sender, shutdown) = watch::channel(stop);
        drop(sender);
        let info = ContextInfo {
            shutdown: Some(shutdown),
            ..ContextInfo::default()
        };
        let (stream, mut peer) = duplex(4096);
        let app = App::default();
        let served = serve_connection(stream, &app, Config::default(), info, EventSink::default());
        let client = async move {
            let mut response = Vec::new();
            if !stop {
                // In two parts, so that the driver waits with half a head.
                peer.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
                tokio::task::yield_now().await;
                peer.write_all(b"Host: a\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            peer.read_to_end(&mut response).await.unwrap();
            response
        };
        let both = async { tokio::join!(served, client) };
        let (served, response) = timeout(TIME, both).await.expect("it goes on");
        assert!(served.unwrap().is_none());
        if stop {
            assert!(response.is_empty());
        } else {
            assert!(response.starts_with(b"HTTP/1.1 404 "));
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn web_driver_expiry_inside_a_handler_prevents_output() {
    use crate::{BodyLimit, FailureCause, FinalStatus, Method, Response};
    thread_local! {
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }
    let mut cfg = Config::default();
    cfg.transport.clocks.monotonic = || NOW.get();
    cfg.transport.connection_timeout = Some(Duration::from_secs(1));
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        NOW.set(NOW.get() + Duration::from_secs(1));
        Response::new(FinalStatus::OK)
    });
    let mut output = Vec::new();
    let stream = tokio::io::join(&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &mut output);
    let failed = serve_connection(
        stream,
        &app,
        cfg,
        ContextInfo::default(),
        EventSink::default(),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(failed.phase, Phase::Connection);
    assert_eq!(
        failed.cause,
        FailureCause::Cancelled(Cancelled::ConnectionDeadline)
    );
    assert!(output.is_empty());
}

#[cfg(test)]
#[tokio::test]
async fn web_driver_expiry_while_pending_prevents_another_poll() {
    thread_local! {
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }
    let end = Deadline::after(NOW.get(), Duration::from_secs(1));
    let task = async {
        NOW.set(NOW.get() + Duration::from_secs(1));
        tokio::task::yield_now().await;
        panic!("continued after deadline");
    };
    assert!(within(|| NOW.get(), end, task).await.is_none());
}

#[cfg(test)]
#[tokio::test]
async fn web_driver_cancelling_the_listener_signals_its_workers() {
    use crate::{BodyLimit, FinalStatus, Method, Response};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let mut app = App::default();
    app.blocking_route(Method::GET, "/", BodyLimit(0), move |req| {
        tx.try_send(req.info).unwrap();
        Response::new(FinalStatus::OK)
    });
    let serving = tokio::spawn(Server::new(app).tcp(listener, std::future::pending()));
    let mut peer = TcpStream::connect(addr).await.unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let info = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!info.stopping());
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    assert!(info.stopping());
}

#[cfg(test)]
#[tokio::test]
async fn web_driver_each_partial_write_spends_the_same_time() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    thread_local! {
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }
    struct Partial(usize);
    impl AsyncWrite for Partial {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0 += 1;
            NOW.set(NOW.get() + Duration::from_secs(1));
            Poll::Ready(Ok(1))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    for total in [true, false] {
        let mut cfg = Config::default();
        cfg.transport.clocks.monotonic = || NOW.get();
        let budget = Duration::from_secs(1);
        if total {
            cfg.transport.connection_timeout = Some(budget);
        } else {
            cfg.transport.write_timeout = budget;
        }
        let mut output = Partial(0);
        let stream = tokio::io::join(&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &mut output);
        let failed = serve_connection(
            stream,
            &App::default(),
            cfg,
            ContextInfo::default(),
            EventSink::default(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(output.0, 1);
        assert_eq!(
            failed.phase,
            if total {
                Phase::Connection
            } else {
                Phase::Response
            }
        );
    }
}
