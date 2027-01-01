//! Tokio drivers. Shutdown closes the listeners, wakes idle readers and gives
//! active handlers and upgraded sessions a shared drain budget. If the last
//! listener fails, the returned error carries a [`ServeFailure`] with the
//! listener error and the drain report.
//!
//! Pass an array or vector of listeners to [`Server::tcp`] to share one
//! admission budget. Use [`Server::serve`] for a mix of transports.
//!
//! `Server` bounds connection count, queue length and admission wait. Its
//! `config` controls the HTTP read and write budgets. Add an application
//! deadline with [`App::request_timeout`] where handlers need one. The
//! deadline ends when a handler returns a reply, so event streams can
//! stay open. The server sends a heartbeat in a quiet one every
//! [`Config::heartbeat`](super::Config::heartbeat). Producers should watch [`ContextInfo::stop`](super::ContextInfo::stop) to
//! finish during drain.
//! [`Config::on_disconnect`](super::Config::on_disconnect) drops one, or a handler, whose client has left.
//!
//! ```no_run
//! use std::time::Duration;
//! use straumr_server::{BodyLimit, Response, web::{App, runtime::Server}};
//! use tokio::net::TcpListener;
//!
//! async fn serve(listener: TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<straumr_server::DrainReport> {
//!     let mut app = App::default();
//!     app.request_timeout(straumr_server::Timeout::After(Duration::from_secs(15)));
//!     app.routes.add(straumr_server::Method::POST, "/heartbeat", BodyLimit(1 << 20), straumr_server::web::Handler::future(|req| async move {
//!         let read = req.body().collect(BodyLimit(1 << 20)).await;
//!         read.map(|_| Response::new(straumr_server::FinalStatus::NO_CONTENT))
//!     }));
//!     let mut server = Server::new(app);
//!     server.admission.max_connections = 256;
//!     server.admission.admission_timeout = straumr_server::Timeout::After(Duration::from_secs(1));
//!     server.tcp(listener, stop).await
//! }
//! ```
pub use crate::streaming::runtime::{
    Listener, Listeners, Opened, Opening, ServeFailure, Stream, sse,
};
#[cfg(unix)]
pub use crate::streaming::runtime::{Local, UnixStream};

use super::{App, Config, ContextInfo, Handoff, Resources};
use crate::{
    EventSink, InvalidSetting, ListenerEvent, Security, ServerStats,
    events::Counts,
    streaming::runtime::{Accepted, Engine, Handshake},
};
use std::{
    io,
    sync::{Arc, mpsc::SyncSender},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
};

/// Serves an [`App`] on listeners. A reply made with
/// [`Reply::takeover_tokio`](super::Reply::takeover_tokio) can take the connection over on
/// every one of them.
pub struct Server {
    pub app: Arc<App>,
    pub config: Config,
    pub admission: crate::Admission,
    /// First listener number, as in [`ContextInfo::connection`]. Listeners are numbered in order.
    pub listener: crate::ListenerId,
    /// How long an idle thread of this server remains available for reuse.
    /// It runs offloaded synchronous handlers, layers and body sources; how
    /// many may run at once is the [`App`]'s
    /// [`max_workers`](App::max_workers), shared with every server of the app.
    pub worker_idle_timeout: straumr_base::time::Timeout,
    counts: Arc<Counts>,
    events: EventSink,
}
impl Server {
    pub fn new(app: App) -> Self {
        let counts = Arc::new(Counts::of_server());
        Self {
            app: Arc::new(app),
            config: Config::default(),
            admission: crate::Admission::default(),
            listener: crate::ListenerId::default(),
            worker_idle_timeout: straumr_base::time::Timeout::After(
                crate::tuning::streaming::DEFAULT_WORKER_IDLE_TIMEOUT,
            ),
            events: EventSink::counting(Arc::clone(&counts)),
            counts,
        }
    }
    /// Check admission and the range of listener numbers for this many
    /// listeners. Zero workers can deliberately exclude synchronous work.
    /// A zero timeout expires immediately.
    pub fn validate(&self, count: usize) -> Result<(), InvalidSetting> {
        self.admission.validate_listeners(self.listener, count)?;
        crate::streaming::Service::check(self.app.as_ref(), crate::streaming::Entry::TokioServer)
    }

    /// Attach a bounded channel for what goes wrong and for the end of the server, as on
    /// the blocking servers. A receiver that is slow or gone loses events, which
    /// [`ServerStats::dropped_events`] counts, and holds up nothing. The
    /// channel closes once the server is done, whatever the application still
    /// has of its requests. Only work on another thread that may still have a
    /// panic to report holds it open for longer, see
    /// [`EventSink`]. Give each server a channel of its own: an event that is not about a
    /// connection does not say whose it is.
    #[must_use]
    pub fn with_events(mut self, tx: SyncSender<ListenerEvent>) -> Self {
        self.events = self.events.with_channel(tx);
        self
    }
    /// How many connections the server has, and what it has turned away or could not tell. Take
    /// this before serving.
    pub fn stats(&self) -> ServerStats {
        ServerStats::new(Arc::clone(&self.counts))
    }

    /// Serve any combination of HTTP and HTTPS listeners. Each TLS listener
    /// has its own acceptor.
    pub async fn serve(
        self,
        listeners: impl IntoIterator<Item = Listener>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<crate::DrainReport> {
        self.engine()
            .run(
                Listeners::<Listener>::from(Vec::from_iter(listeners)),
                Security::Plain,
                shutdown,
                Accepted::open,
            )
            .await
    }

    /// Serve HTTP on one or more TCP sockets with a shared admission queue.
    pub async fn tcp(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<crate::DrainReport> {
        self.engine()
            .run(
                listeners.into(),
                Security::Plain,
                shutdown,
                |s: TcpStream, handshake| async { Ok(handshake.cleartext(s)) },
            )
            .await
    }
    /// Serve HTTP over what `accept` makes of each TCP connection. It gets the [`Opening`] of that
    /// connection, and returns what this has made of the stream. A plain one is
    /// `Ok(opening.cleartext(socket))`. That of another connection is
    /// [`OpeningError::Elsewhere`](super::OpeningError::Elsewhere).
    ///
    /// The accept hook runs inside admission and may perform a TLS handshake.
    /// It must finish within `handshake_timeout`, and once `head_grace` is over
    /// its future can be dropped to make room for another peer. An error it returns is
    /// reported as [`Application`](crate::FailureCause::Application), unless it is a fault of this
    /// server's in `Opening::accept_tls` or
    /// comes directly from a TLS stream of
    /// straumr-tls. That is taken for the stream it makes of this socket, so
    /// wrap the error of any other. Return a Unix socket as a `runtime::UnixStream`.
    ///
    /// On Linux and Android a reply can change `TCP_USER_TIMEOUT`, see
    /// [`TcpOptions::user_timeout_floor`](crate::TcpOptions::user_timeout_floor). In a
    /// `TcpStream` or a `tls::AsyncStream` the server finds the socket. For a stream of any other
    /// type it keeps a second descriptor of each connection, so half as many fit under the limit
    /// of the process.
    pub async fn tcp_with<S, H, F>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        shutdown: impl Future<Output = ()>,
        accept: H,
    ) -> io::Result<crate::DrainReport>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(TcpStream, Opening) -> F + Send + Sync + 'static,
        F: Future<Output = io::Result<Opened<S>>> + Send,
    {
        let accept = Arc::new(accept);
        self.engine()
            .run(
                listeners.into(),
                Security::Hook,
                shutdown,
                move |s, handshake: Handshake| {
                    let accept = Arc::clone(&accept);
                    // What the hook does before its future counts as well.
                    async move {
                        handshake
                            .hook(async |opening| accept(s, opening).await)
                            .await
                    }
                },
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
    ) -> io::Result<crate::DrainReport> {
        self.engine()
            .run(
                listeners.into(),
                Security::Tls,
                shutdown,
                move |s, handshake: Handshake| handshake.open_tls(s, acceptor.clone()),
            )
            .await
    }
    #[cfg(unix)]
    pub async fn unix(
        self,
        listeners: impl Into<Listeners<tokio::net::UnixListener>>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<crate::DrainReport> {
        self.engine()
            .run(
                listeners.into(),
                Security::Plain,
                shutdown,
                |s: UnixStream, handshake| async { Ok(handshake.cleartext(s)) },
            )
            .await
    }
    fn engine(self) -> Engine {
        Engine {
            app: self.app,
            config: self.config,
            admission: self.admission,
            listener: self.listener,
            worker_idle_timeout: self.worker_idle_timeout,
            counts: self.counts,
            events: self.events,
        }
    }
}

/// Drive one stream of your own, with the settings of the [`Opening`] that it comes from. On TLS of
/// this crate and on any other this speaks what the handshake has settled, HTTP/2 included.
/// `ContextInfo::tls` is that of `Opening::accept_tls`, and `None` for any other opening, whatever
/// `info` has there.
///
/// Give it a Unix socket as a `runtime::UnixStream`, which finds
/// out if the client takes no more output and never will.
///
/// If the application has answered with [`Reply::upgrade`](super::Reply::upgrade), the
/// connection comes back once that is sent, with the state that the reply had.
///
/// A stop of [`ContextInfo::stop`] ends the wait for a request, also with half a head, and the
/// connection says goodbye. On HTTP/2 the goodbye begins once the connection sees the stop, and a
/// request that comes in just before can still be served. One that is served goes on, for as long
/// as `connection_timeout` lets it.
///
/// What went wrong and was answered goes to [`Resources::events`], for the connection that
/// `info` names. What ends the connection is returned, and nowhere else. A client that is
/// gone by the time the connection is closed has not failed, as with
/// [`blocking::serve_connection`](crate::blocking::serve_connection). Only a streamed
/// reply without a length to an HTTP/1.0 client needs that end, and has failed then in
/// [`crate::Phase::Response`].
pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    opened: Opened<S>,
    app: &App,
    info: ContextInfo,
    resources: Resources,
) -> Result<Option<Handoff<S>>, crate::ConnectionError> {
    crate::streaming::runtime::serve_connection(opened, app, info, resources).await
}

#[cfg(unix)]
impl Local {
    pub async fn serve(
        self,
        server: Server,
        stop: impl Future<Output = ()>,
    ) -> std::io::Result<crate::DrainReport> {
        // Dropping the listener releases the path owner as the drain begins.
        server.serve([Listener::Local(self)], stop).await
    }
}

/// Every field is named, so that a new one does not compile until somebody has decided whether
/// `docs/timeouts-and-errors.md` lists it. `tuning::guide::guide_server` compares the numbers there.
#[test]
fn every_setting_of_the_server_is_known() {
    let Server {
        app: _,
        config: _,
        admission: _,
        listener,
        worker_idle_timeout,
        counts: _,
        events: _,
    } = Server::new(App::default());
    assert_eq!(listener, crate::ListenerId(0));
    assert_eq!(
        worker_idle_timeout,
        straumr_base::time::Timeout::After(std::time::Duration::from_secs(10))
    );
}
