//! Tokio drivers. Shutdown stops admission, wakes idle readers and gives
//! active handlers and upgrades a shared drain budget.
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
//! use straumr_server::{Response, web::{App, runtime::Server}};
//! use tokio::net::TcpListener;
//!
//! async fn serve(listener: TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<()> {
//!     let mut app = App::default();
//!     app.request_timeout(Duration::from_secs(15));
//!     app.route("POST", "/heartbeat", 1 << 20, |req| async move {
//!         match req.body.collect(1 << 20).await {
//!             Ok(_) => Response::new(204).into(),
//!             Err(_) => Response::new(400).into(),
//!         }
//!     });
//!     let mut server = Server::new(app);
//!     server.max_connections = 256;
//!     server.admission_timeout = Duration::from_secs(1);
//!     server.tcp(listener, stop).await
//! }
//! ```
use super::{
    App, Config, ContextInfo, Peer, Source, Upgraded,
    drive::{self, Wire},
};
use crate::blocking::Deadline;
use futures_lite::FutureExt as _;
use std::{
    collections::VecDeque,
    future::Future,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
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
    full: AtomicBool,
    idle: Notify,
}
impl Pressure {
    async fn evicted(&self) {
        loop {
            self.idle.notified().await;
            if self.full.load(Ordering::Acquire) {
                return;
            }
        }
    }
}
struct Socket<S> {
    stream: S,
    cfg: Config,
    stop: watch::Receiver<bool>,
    evict: Arc<Pressure>,
    idle: bool,
    head: bool,
    id: u64,
    listener: usize,
}
async fn timed<T>(
    clock: fn() -> Instant,
    d: Deadline,
    task: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let result = timeout(d.left(clock())?, task)
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    d.left(clock())?;
    Ok(result)
}
async fn stopped(stop: &mut watch::Receiver<bool>) {
    drop(stop.wait_for(|v| *v).await);
}
impl<S: AsyncRead + AsyncWrite + Unpin> Wire for Socket<S> {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        tokio::select! {
            biased;
            _ = stopped(&mut self.stop), if self.head => Ok(0),
            r = timed(self.cfg.clock, d,self.stream.read(b)) => r,
            _ = self.evict.evicted(), if self.idle => Ok(0),
        }
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        d: Deadline,
        shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        // Each branch but the timer is cancel-safe: a read dropped by it
        // has taken no bytes.
        tokio::select! {
            biased;
            _ = stopped(&mut self.stop), if self.head => return Ok(0),
            r = timed(self.cfg.clock, d, self.stream.read(b)) => return r,
            _ = self.evict.evicted(), if self.idle => return Ok(0),
            () = tokio::time::sleep(super::drive::IDLE_SHRINK) => {}
        }
        shrink();
        self.read(b, d).await
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        timed(self.cfg.clock, d, async {
            self.stream.write_all(b).await?;
            self.stream.flush().await
        })
        .await
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        use straumr_diagnostics::{Event, ServerPhase, report};
        let start = (self.cfg.clock)();
        let linger = self.cfg.linger_timeout;
        let write = if linger.is_zero() {
            self.cfg.write_timeout
        } else {
            self.cfg.write_timeout.min(linger)
        };
        timed(
            self.cfg.clock,
            Deadline::new(start, write),
            self.stream.shutdown(),
        )
        .await?;
        if !unread || linger.is_zero() {
            return Ok(());
        }
        let deadline = Deadline::new(start, linger);
        let mut left = self.cfg.linger_bytes;
        let mut buf = [0; crate::DISCARD_BLOCK];
        while left > 0 {
            let n = left.min(buf.len());
            match timed(self.cfg.clock, deadline, self.stream.read(&mut buf[..n])).await {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(error) => {
                    report!(Event::ServerFailed {
                        id: self.id,
                        listener: self.listener,
                        phase: ServerPhase::Linger,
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
            self.cfg.clock,
            Deadline::new((self.cfg.clock)(), self.cfg.silence),
            futures_lite::AsyncReadExt::read(r.reader(), b),
        )
        .await
    }
    fn stopping(&self) -> bool {
        *self.stop.borrow()
    }
    fn idle(&mut self, idle: bool) {
        self.idle = idle;
    }
    fn head(&mut self, head: bool) -> bool {
        self.head = head;
        true
    }
}
async fn connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: Config,
    mut info: ContextInfo,
    evict: Arc<Pressure>,
    upgrade: bool,
) -> io::Result<Option<Upgraded<S>>> {
    info.clock = Some(cfg.clock);
    let (_hold, rx) = watch::channel(false);
    let mut wire = Socket {
        stream,
        cfg,
        stop: info.shutdown.clone().unwrap_or(rx),
        evict,
        idle: false,
        head: true,
        id: info.id,
        listener: info.listener,
    };
    let result = drive::drive(&mut wire, app, cfg, info.clone(), upgrade).await?;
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
    connection(stream, app, cfg, info, Arc::default(), true).await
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
            let clock = req.info.clock.unwrap_or(Instant::now);
            let deadline = Deadline::new(clock(), budget);
            if let Ok(left) = deadline.left(clock())
                && let Ok(reply) = timeout(left, next.run(req)).await
                && deadline.left(clock()).is_ok()
            {
                return reply;
            }
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerRequestTimeout);
            crate::Response::new(503).close().into()
        });
    }
}

pub struct Server {
    pub app: Arc<App>,
    pub config: Config,
    /// Concurrent connections including handshakes and upgrades. Zero rejects new connections.
    pub max_connections: usize,
    /// Additional accepted sockets waiting for a slot. Zero disables queueing.
    /// Further arrivals are closed immediately.
    pub max_pending: usize,
    /// Maximum time in the admission queue. Under pressure, idle keep-alive
    /// peers yield their slots. New peers retain their first head timeout.
    pub admission_timeout: Duration,
    pub handshake_timeout: Duration,
    pub drain_timeout: Duration,
    /// Reported as [`ContextInfo::listener`], to tell apart several servers
    /// that share an `App`, one per listener.
    pub listener: usize,
}
impl Server {
    pub fn new(app: App) -> Self {
        Self {
            app: Arc::new(app),
            config: Config::default(),
            max_connections: 1024,
            max_pending: crate::clock::DEFAULT_MAX_PENDING,
            admission_timeout: crate::clock::DEFAULT_ADMISSION_TIMEOUT,
            handshake_timeout: crate::clock::DEFAULT_HANDSHAKE_TIMEOUT,
            drain_timeout: crate::clock::DEFAULT_DRAIN_TIMEOUT,
            listener: 0,
        }
    }
    pub async fn tcp(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            || async { listener.accept().await.map(|(s, p)| (s, Peer::Tcp(p))) },
            shutdown,
            |s: TcpStream| async { Ok(Ready::from(s)) },
            None::<fn(Upgraded<TcpStream>) -> std::future::Ready<io::Result<()>>>,
        )
        .await
    }
    /// The accept hook runs inside admission and may perform a TLS handshake.
    /// The upgrade callback owns the socket until it returns or drain expires.
    pub async fn tcp_with<S, H, F, U, G>(
        self,
        listener: TcpListener,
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
        self.run(
            || async { listener.accept().await.map(|(s, p)| (s, Peer::Tcp(p))) },
            shutdown,
            move |s| {
                let ready = accept(s);
                async move { ready.await.map(Ready::from) }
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
        listener: TcpListener,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.encrypted(listener, acceptor, shutdown, None::<Never>)
            .await
    }
    /// HTTPS with upgrades. The callback owns the TLS stream and ends it with
    /// `AsyncWriteExt::shutdown`, or through its WebSocket.
    #[cfg(feature = "tls")]
    pub async fn tls_with<U, G>(
        self,
        listener: TcpListener,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
        upgrade: U,
    ) -> io::Result<()>
    where
        U: Fn(Upgraded<crate::tls::AsyncStream>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        self.encrypted(listener, acceptor, shutdown, Some(upgrade))
            .await
    }
    #[cfg(feature = "tls")]
    async fn encrypted<U, G>(
        self,
        listener: TcpListener,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
        upgrade: Option<U>,
    ) -> io::Result<()>
    where
        U: Fn(Upgraded<crate::tls::AsyncStream>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        self.run(
            || async { listener.accept().await.map(|(s, p)| (s, Peer::Tcp(p))) },
            shutdown,
            move |s| {
                let acceptor = acceptor.clone();
                async move {
                    let (stream, info) = acceptor.accept_async(s).await?;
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
        listener: tokio::net::UnixListener,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            || async { listener.accept().await.map(|(s, _)| (s, Peer::Unix)) },
            shutdown,
            |s: tokio::net::UnixStream| async { Ok(Ready::from(s)) },
            None::<fn(Upgraded<tokio::net::UnixStream>) -> std::future::Ready<io::Result<()>>>,
        )
        .await
    }
    async fn run<
        T: Setup + Send + 'static,
        A: Future<Output = io::Result<(T, Peer)>>,
        S,
        H,
        F,
        U,
        G,
    >(
        self,
        listen: impl Fn() -> A,
        shutdown: impl Future<Output = ()>,
        accept: H,
        upgrade: Option<U>,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(T) -> F + Send + Sync + 'static,
        F: Future<Output = io::Result<Ready<S>>> + Send,
        U: Fn(Upgraded<S>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        use straumr_diagnostics::{Event as Diagnostic, ServerPhase, report};
        let mut tasks = JoinSet::new();
        let slots = Arc::new(Semaphore::new(
            self.max_connections.min(Semaphore::MAX_PERMITS),
        ));
        let (stop, _) = watch::channel(false);
        let evict = Arc::new(Pressure::default());
        let hooks = Arc::new((accept, upgrade));
        let mut id = 0u64;
        tokio::pin!(shutdown);
        let mut pending: VecDeque<(T, Peer, Instant, u64)> = VecDeque::new();
        let mut retry = None::<Instant>;
        let mut retry_reported = false;
        let result = loop {
            // Arrival order is also expiry order. Keep accepting under pressure
            // so waiters share elapsed time instead of waiting one budget each.
            while pending.front().is_some_and(|(_, _, start, _)| {
                (self.config.clock)().saturating_duration_since(*start) >= self.admission_timeout
            }) {
                if let Some((_, _, _, id)) = pending.pop_front() {
                    report!(Diagnostic::ServerRejected { id });
                }
            }
            evict.full.store(!pending.is_empty(), Ordering::Release);
            let wait = pending.front().map(|(_, _, start, _)| {
                self.admission_timeout
                    .saturating_sub((self.config.clock)().saturating_duration_since(*start))
            });
            let backoff = retry.map(|start| {
                crate::clock::ACCEPT_RETRY
                    .saturating_sub((self.config.clock)().saturating_duration_since(start))
            });
            let (stream, peer, connection_id, permit) = tokio::select! {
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
                    let (stream, peer, start, id) = pending.pop_front().unwrap();
                    if (self.config.clock)().saturating_duration_since(start) >= self.admission_timeout {
                        report!(Diagnostic::ServerRejected { id });
                        continue;
                    }
                    evict.full.store(!pending.is_empty(), Ordering::Release);
                    if !pending.is_empty() {
                        evict.idle.notify_one();
                    }
                    (stream, peer, id, Arc::clone(&slots).try_acquire_owned().expect("sole admission loop"))
                }
                _ = tokio::time::sleep(backoff.unwrap_or_default()), if retry.is_some() => {
                    retry = None;
                    continue;
                }
                next = listen(), if retry.is_none() => match next {
                    Ok((stream, peer)) => {
                        retry_reported = false;
                        id = id.wrapping_add(1);
                        if pending.is_empty() && let Ok(permit) = Arc::clone(&slots).try_acquire_owned() {
                            (stream, peer, id, permit)
                        } else {
                            if self.max_connections != 0 && pending.len() < self.max_pending && !self.admission_timeout.is_zero() {
                                pending.push_back((stream, peer, (self.config.clock)(), id));
                                evict.full.store(true, Ordering::Release);
                                evict.idle.notify_one();
                            } else {
                                report!(Diagnostic::ServerRejected { id });
                            }
                            continue;
                        }
                    }
                    Err(e) if crate::blocking::listener::retryable_accept(&e) => {
                        if !retry_reported {
                            report!(Diagnostic::ServerAcceptRetry { kind: e.kind() });
                            retry_reported = true;
                        }
                        retry = Some((self.config.clock)());
                        continue;
                    }
                    Err(e) => break Err(e),
                },
            };
            let id = connection_id;
            report!(Diagnostic::ServerAccepted {
                id,
                listener: self.listener
            });
            let mut rx = stop.subscribe();
            let info = ContextInfo {
                peer,
                id,
                listener: self.listener,
                shutdown: Some(rx.clone()),
                ..ContextInfo::default()
            };
            let app = std::sync::Arc::<_>::clone(&self.app);
            let cfg = self.config;
            let handshake = self.handshake_timeout;
            let evict = std::sync::Arc::<_>::clone(&evict);
            let hooks = std::sync::Arc::<_>::clone(&hooks);
            let listener = self.listener;
            tasks.spawn(async move {
                let _permit = permit;
                let mut phase = ServerPhase::Setup;
                let result = std::panic::AssertUnwindSafe(async {
                    stream.setup(cfg.write_timeout)?;
                    phase = ServerPhase::Handshake;
                    let ready = tokio::select! {
                        _ = stopped(&mut rx) => return Ok(()),
                        r = timed(cfg.clock, Deadline::new((cfg.clock)(), handshake), (hooks.0)(stream)) => r?,
                    };
                    #[cfg(feature = "tls")]
                    let info = ContextInfo {
                        tls: ready.tls,
                        ..info
                    };
                    phase = ServerPhase::Connection;
                    if let Some(up) =
                        connection(ready.stream, &app, cfg, info, evict, hooks.1.is_some()).await?
                    {
                        phase = ServerPhase::Upgrade;
                        let callback = hooks.1.as_ref().ok_or(io::ErrorKind::Unsupported)?;
                        callback(up).await?;
                    }
                    Ok::<(), io::Error>(())
                })
                .catch_unwind()
                .await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => report!(Diagnostic::ServerFailed {
                        id,
                        listener,
                        phase,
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
        for (_, _, _, id) in pending {
            report!(Diagnostic::ServerRejected { id });
        }
        evict.full.store(false, Ordering::Release);
        stop.send_replace(true);
        report!(Diagnostic::ServerStopping { forced: false });
        if timeout(self.drain_timeout, async {
            while let Some(result) = tasks.join_next().await {
                if result.is_err() {
                    report!(Diagnostic::ServerTaskPanicked);
                }
            }
        })
        .await
        .is_err()
        {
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
trait Setup {
    fn setup(&self, write: Duration) -> io::Result<()>;
}
impl Setup for TcpStream {
    fn setup(&self, _write: Duration) -> io::Result<()> {
        self.set_nodelay(true)?;
        let socket = socket2::SockRef::from(self);
        socket.set_tcp_keepalive(
            &socket2::TcpKeepalive::new().with_time(straumr_http_core::DEFAULT_TCP_KEEPALIVE),
        )?;
        #[cfg(target_os = "linux")]
        socket.set_tcp_user_timeout(Some(_write.max(Duration::from_secs(90))))?;
        Ok(())
    }
}
#[cfg(unix)]
impl Setup for tokio::net::UnixStream {
    fn setup(&self, _: Duration) -> io::Result<()> {
        Ok(())
    }
}

/// A bounded SSE pipe. The producer can select on shutdown and send
/// HEARTBEAT during quiet periods. Writes wait for downstream capacity.
pub fn sse() -> (tokio::io::DuplexStream, super::Reply) {
    use tokio_util::compat::TokioAsyncReadCompatExt;
    let (tx, rx) = tokio::io::duplex(super::drive::BLOCK);
    (tx, super::Reply::sse(rx.compat()))
}

/// Bound Unix socket in an operator-controlled directory. At bind a socket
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
