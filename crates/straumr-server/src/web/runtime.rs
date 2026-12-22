//! Tokio drivers. Shutdown stops admission, wakes idle readers and gives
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
//!         match req.body.collect(BodyLimit(1 << 20)).await {
//!             Ok(_) => Response::new(straumr_server::FinalStatus::NO_CONTENT).into(),
//!             Err(_) => Response::new(straumr_server::FinalStatus::BAD_REQUEST).into(),
//!         }
//!     });
//!     let mut server = Server::new(app);
//!     server.admission.max_connections = 256;
//!     server.admission.admission_timeout = Duration::from_secs(1);
//!     server.tcp(listener, stop).await
//! }
//! ```
use super::{
    App, Config, ContextInfo, Peer, Source, Threads, Upgrade, Upgraded,
    drive::{self, Wire},
};
use crate::{
    admission::{AcceptBackoff, AdmissionQueue, idle_victims},
    blocking::{Cancelled, Phase},
    time::{Deadline, MAX_WAIT, expired, left},
};
use futures_lite::FutureExt as _;
use std::{
    collections::HashMap,
    future::Future,
    io,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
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
    stop: watch::Receiver<bool>,
    idle_registration: &'a IdleRegistration,
    can_upgrade: bool,
    idle: bool,
    /// Another peer waits for the place.
    evicted: bool,
    head: bool,
    id: u64,
    listener: usize,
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
/// Run `task` until `end`, None if that came first. The task gets one turn
/// even if it has passed. Tokio cannot arm a timer for the last instants of
/// the clock, so a distant end is waited for in steps. A timer that covered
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
    loop {
        let left = end.left(clock());
        match timeout(left.min(MAX_WAIT), task.as_mut()).await {
            Ok(done) => return Some(done),
            Err(_) if left <= MAX_WAIT => return None,
            Err(_) => {}
        }
    }
}
async fn timed<T>(
    clock: fn() -> Instant,
    d: Deadline,
    task: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    left(d, clock())?;
    let result = within(clock, d, task).await.ok_or_else(expired)??;
    left(d, clock())?;
    Ok(result)
}
/// The time a transport may take to become a stream of requests. Only one
/// that shakes hands spends it, so a plain connection cannot run out of it.
struct Handshake {
    clock: fn() -> Instant,
    budget: Duration,
}
impl Handshake {
    async fn within<T>(self, opening: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let end = Deadline::after((self.clock)(), self.budget);
        timed(self.clock, end, opening).await
    }
}
// One outer timer includes queueing, handshake, exchanges and any upgrade.
// A connection timeout aborts the operation even while a handler is pending.
// The flag beside an error says that the timeout caused it, which the error
// alone, possibly one of the application's, could not prove.
async fn bounded<T>(
    cfg: crate::TransportConfig,
    start: Instant,
    task: impl Future<Output = io::Result<T>>,
) -> Result<T, (bool, io::Error)> {
    let over = || (true, io::Error::from(Cancelled::ConnectionDeadline));
    let clock = cfg.clocks.monotonic;
    let end = Deadline::after(start, cfg.connection_timeout.unwrap_or(Duration::MAX));
    if end.passed(clock()) {
        return Err(over());
    }
    let done = within(clock, end, task)
        .await
        .ok_or_else(over)?
        .map_err(|e| (false, e))?;
    if end.passed(clock()) {
        return Err(over());
    }
    Ok(done)
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    drop(stop.wait_for(|v| *v).await);
}
impl<S: AsyncRead + AsyncWrite + Unpin> Wire for Socket<'_, S> {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        let result = tokio::select! {
            biased;
            _ = stopped(&mut self.stop), if self.head => Ok(0),
            _ = self.idle_registration.wake.notified(), if self.idle => Ok(0),
            r = timed(self.cfg.transport.clocks.monotonic, d, self.stream.read(b)) => r,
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
            r = timed(self.cfg.transport.clocks.monotonic, d, self.stream.read(b)) => r,
            _ = release => {
                shrink();
                return self.read(b, d).await;
            }
        };
        self.finish_read(result)
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        timed(self.cfg.transport.clocks.monotonic, d, async {
            for part in b.chunks(crate::blocking::endpoint::MOST) {
                self.stream.write_all(part).await?;
            }
            self.stream.flush().await
        })
        .await
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        use straumr_diagnostics::{Event, report};
        *self.phase = Phase::Linger;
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
            unread,
        );
        timed(
            self.cfg.transport.clocks.monotonic,
            policy.end,
            self.stream.shutdown(),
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
                deadline,
                self.stream.read(&mut buf[..n]),
            )
            .await
            {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(error) => {
                    report!(Event::ServerFailed {
                        id: self.id,
                        listener: self.listener,
                        phase: Phase::Linger,
                        kind: error.kind(),
                    });
                    return Ok(());
                }
            }
        }
        report!(Event::ServerLingerLimit { id: self.id });
        Ok(())
    }
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> io::Result<usize> {
        timed(
            self.cfg.transport.clocks.monotonic,
            Deadline::after((self.cfg.transport.clocks.monotonic)(), self.cfg.silence),
            futures_lite::AsyncReadExt::read(r.reader(), b),
        )
        .await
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
    idle: &'a IdleRegistration,
    can_upgrade: bool,
    threads: &'a Threads,
    phase: &'a mut Phase,
}
async fn connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: Config,
    mut info: ContextInfo,
    host: Host<'_>,
) -> io::Result<Option<Upgraded<S>>> {
    let (_hold, rx) = watch::channel(false);
    let mut wire = Socket {
        stream,
        cfg,
        stop: info.shutdown.clone().unwrap_or(rx),
        idle_registration: host.idle,
        can_upgrade: host.can_upgrade,
        idle: false,
        evicted: false,
        head: true,
        id: info.id,
        listener: info.listener,
        phase: host.phase,
    };
    let result = drive::drive(&mut wire, app, cfg, &mut info, host.threads).await?;
    Ok(result.map(|(leftover, upgrade)| Upgraded {
        stream: wire.stream,
        leftover,
        state: upgrade.into_state(),
        info,
    }))
}
pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: Config,
    info: ContextInfo,
) -> io::Result<Option<Upgraded<S>>> {
    let idle = IdleRegistration::new(Arc::default(), info.id);
    bounded(
        cfg.transport,
        (cfg.transport.clocks.monotonic)(),
        connection(
            stream,
            app,
            cfg,
            info,
            Host {
                idle: &idle,
                can_upgrade: true,
                threads: &Threads::shared(),
                phase: &mut Phase::Setup,
            },
        ),
    )
    .await
    .map_err(|(_, error)| error)
}

impl App {
    /// Add a deadline for inner middleware, upload and handler work. Register
    /// after logging to let the logger observe a 503 on expiry. A returned
    /// response stream or upgraded session has its own lifetime.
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
            reply.failure = Some(super::RequestFailure::RequestTimeout);
            reply
        });
    }
}

/// Counts accepted sockets refused during admission, including queued sockets
/// discarded on shutdown. Clones can outlive the server.
#[derive(Clone, Default)]
pub struct AdmissionStats(Arc<AtomicU64>);

impl AdmissionStats {
    pub fn rejected(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn reject(&self, id: u64) {
        self.0.fetch_add(1, Ordering::Relaxed);
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerRejected { id });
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
        }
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
    /// It must finish within `handshake_timeout`.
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
                    let opened = handshake.within(async { accept(s).await }).await;
                    opened.map(Ready::from)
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
                    let (stream, info) = handshake.within(acceptor.accept_async(s)).await?;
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
        F: Future<Output = io::Result<Ready<S>>> + Send,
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
        let slots = Arc::new(Semaphore::new(
            self.admission.max_connections.min(Semaphore::MAX_PERMITS),
        ));
        let (stop, _) = watch::channel(false);
        let evict = Arc::new(Pressure::default());
        let hooks = Arc::new((accept, upgrade));
        let threads = Threads::new(self.worker_idle_timeout);
        let mut id = 0u64;
        tokio::pin!(shutdown);
        let mut pending =
            AdmissionQueue::new(self.admission, self.config.transport.connection_timeout);
        let mut retries = vec![AcceptBackoff::default(); listeners.len()];
        let mut cursor = 0;
        let result = loop {
            let now = (self.config.transport.clocks.monotonic)();
            for (_, _, _, id, _) in pending.expire(now) {
                self.admission_stats.reject(id);
            }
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
                    for (_, _, _, id, _) in pending.expire((self.config.transport.clocks.monotonic)()) {
                        self.admission_stats.reject(id);
                    }
                    let Some((stream, peer, listener, id, start)) = pending.admit(slots.available_permits()) else {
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
                                self.admission_stats.reject(id);
                            }
                            continue;
                        }
                    }
                    Err(e) if crate::blocking::listener::retryable_accept(&e) => {
                        if retries[index].fail((self.config.transport.clocks.monotonic)(), self.admission.accept_retry) {
                            report!(Diagnostic::ServerAcceptRetry { kind: e.kind() });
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
            let app = std::sync::Arc::<_>::clone(&self.app);
            let cfg = self.config;
            let handshake = Handshake {
                clock: cfg.transport.clocks.monotonic,
                budget: self.admission.handshake_timeout,
            };
            let evict = std::sync::Arc::<_>::clone(&evict);
            let hooks = std::sync::Arc::<_>::clone(&hooks);
            let threads = Threads::clone(&threads);
            let tcp = self.config.transport.tcp;
            tasks.spawn(async move {
                let idle = IdleRegistration::new(evict, id);
                let _permit = permit;
                let mut phase = Phase::Setup;
                let result = std::panic::AssertUnwindSafe(bounded(cfg.transport, start, async {
                    stream.setup(tcp, cfg.transport.write_timeout)?;
                    phase = Phase::Handshake;
                    let ready = tokio::select! {
                        _ = stopped(&mut rx) => return Ok(()),
                        r = (hooks.0)(stream, handshake) => r?,
                    };
                    // The handshake has a budget of its own, which may outlast
                    // the connection's. No request is served then.
                    let total = cfg.transport.connection_timeout.unwrap_or(Duration::MAX);
                    if Deadline::after(start, total).passed((cfg.transport.clocks.monotonic)()) {
                        phase = Phase::Connection;
                        return Err(Cancelled::ConnectionDeadline.into());
                    }
                    #[cfg(feature = "tls")]
                    let info = ContextInfo {
                        tls: ready.tls,
                        ..info
                    };
                    let host = Host {
                        idle: &idle,
                        can_upgrade: hooks.1.is_some(),
                        threads: &threads,
                        phase: &mut phase,
                    };
                    if let Some(up) = connection(ready.stream, &app, cfg, info, host).await? {
                        phase = Phase::Upgrade;
                        let callback = hooks.1.as_ref().ok_or(io::ErrorKind::Unsupported)?;
                        callback(up).await?;
                    }
                    Ok::<(), io::Error>(())
                }))
                .catch_unwind()
                .await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err((expired, error))) => report!(Diagnostic::ServerFailed {
                        id,
                        listener,
                        phase: if expired { Phase::Connection } else { phase },
                        kind: error.kind(),
                    }),
                    Err(_) => report!(Diagnostic::ServerPanicked {
                        id,
                        listener,
                        phase
                    }),
                }
            });
        };
        for (_, _, _, id, _) in pending.drain() {
            self.admission_stats.reject(id);
        }
        stop.send_replace(true);
        report!(Diagnostic::ServerStopping { forced: false });
        let clock = self.config.transport.clocks.monotonic;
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
            tasks.shutdown().await;
        } else {
            report!(Diagnostic::ServerDrained { survivors: 0 });
        }
        result
    }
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

/// Bound Unix socket in an operator-controlled path. The parent must be
/// owned by the server user or root and permit writes only by its owner.
/// At bind a socket
/// file no listener serves (left by a crash) is replaced; a live listener's
/// path is `AddrInUse` and any other file `AlreadyExists`. A replacement is
/// never unlinked at shutdown.
#[cfg(unix)]
pub struct Local {
    listener: tokio::net::UnixListener,
    _file: super::local::SocketFile,
}
#[cfg(unix)]
impl Local {
    pub fn bind(path: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let (listener, file) = super::local::bind(path.into())?;
        listener.set_nonblocking(true)?;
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
