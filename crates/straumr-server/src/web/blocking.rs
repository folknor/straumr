//! An [`App`] on plain threads and `std` sockets, without an async runtime.
//!
//! A connection has a thread while it has work: a request, its upload, its
//! streamed reply, a session taken over. Synchronous handlers
//! ([`super::Handler::blocking`]) may block as they like. Async ones work too, as
//! long as they need no particular runtime. One that waits, for a
//! [`Concurrency`](super::Concurrency) limit, a channel or a timer of its own,
//! has no thread meanwhile, and goes on with any thread of the server. It takes
//! what has arrived of its upload itself, and while it waits for more a thread does that. An async handler or layer
//! that still waits when the connection is over, by `connection_timeout`, the
//! end of `drain_timeout` or an abort, is dropped, and with
//! [`EndRequest`](super::OnDisconnect::EndRequest) also once its client has left.
//! Behind a synchronous layer it keeps that one's thread, and cannot be ended.
//! Between requests, and before the first, a connection waits on a readiness poller (epoll, kqueue, or
//! `poll` where neither exists) and costs its socket and its parked state.
//! So does a [`Reply::session`](super::Reply::session) between its events and
//! while its peer is slow to take what it sent, which suits many mostly idle
//! WebSockets. Finished threads wait a while for
//! the next connection that has work before they end.
//! Async response sources have a per-read [`Config::silence`](super::Config::silence) budget, and an
//! event stream has heartbeats within that, see [`Config::heartbeat`](super::Config::heartbeat).
//! [`Config::on_disconnect`](super::Config::on_disconnect) ends a source whose client has left. A
//! synchronous one runs on the connection's thread, also behind filters or
//! compressed, and holds it for as long as it takes.
//!
//! A connection of HTTP/2 has many requests at a time and at most one thread, which
//! its async handlers and sources take turns on. Synchronous ones each run on
//! another thread there, under [`App::max_workers`], and beyond that the answer is
//! 503.
//!
//! ```no_run
//! use std::{fs, io, net::TcpListener, sync::atomic::{AtomicU64, Ordering}, time::Duration};
//! use straumr_server::{BodyLimit, Response, web::{App, Request, blocking::Server}};
//!
//! fn store(req: Request) -> io::Result<Response> {
//!     // Each has a name of its own until it is whole, so one that breaks off replaces nothing.
//!     static NEXT: AtomicU64 = AtomicU64::new(0);
//!     let part = format!("upload.{}.part", NEXT.fetch_add(1, Ordering::Relaxed));
//!     let received = fs::File::create(&part)
//!         .and_then(|mut file| io::copy(&mut req.body().blocking(), &mut file))
//!         .and_then(|_size| fs::rename(&part, "upload"));
//!     if received.is_err() {
//!         let _ = fs::remove_file(&part);
//!     }
//!     received?;
//!     Ok(Response::new(straumr_server::FinalStatus::NO_CONTENT))
//! }
//!
//! fn main() -> io::Result<()> {
//!     let mut app = App::default();
//!     app.permissive_cors();
//!     app.routes.add(straumr_server::Method::PUT, "/file", BodyLimit(1 << 30), straumr_server::web::Handler::blocking(store));
//!     app.routes.add(straumr_server::Method::GET, "/hello/:name", BodyLimit(0), straumr_server::web::Handler::blocking(|req| {
//!         Response::text(straumr_server::FinalStatus::OK, req.param("name").unwrap().as_str())
//!     }));
//!     let mut server = Server::new(app)
//!         .tcp(TcpListener::bind("127.0.0.1:8080")?)
//!         .tcp(TcpListener::bind("[::1]:8080")?);
//!     server.admission.max_connections = 128;
//!     server.admission.drain_timeout = straumr_server::Timeout::After(Duration::from_secs(5));
//!     let stop = server.shutdown_handle();
//!     std::thread::spawn(move || {
//!         let _ = io::stdin().read_line(&mut String::new());
//!         stop.shutdown();
//!     });
//!     server.serve()?;
//!     Ok(())
//! }
//! ```
//!
//! A stop closes idle connections and lets requests in progress finish within
//! `drain_timeout`. Long replies and upgraded sessions see it through
//! [`ContextInfo::stop`](super::ContextInfo::stop) and [`ContextInfo::wait_stop`](super::ContextInfo::wait_stop). What is left then
//! has its socket shut. Running code cannot be interrupted otherwise.
pub use crate::streaming::blocking::{Event, Next, Notify, ServeFailure, Session, Stream};

use super::{App, Config};
use crate::{
    InvalidSetting, ListenerEvent,
    blocking::{
        ShutdownHandle,
        listener::{Events, Startup},
        outbox::Outbox,
        source::Source,
    },
    streaming::{Service as _, blocking::Engine},
};
use std::{
    io,
    net::TcpListener,
    sync::{Arc, mpsc::SyncSender},
};
#[cfg(unix)]
use {crate::streaming::blocking::Paths, std::os::unix::net::UnixListener};

/// Serves an [`App`] on any number of listeners, which share its limits and
/// its shutdown.
pub struct Server {
    startup: Startup,
    pub app: Arc<App>,
    pub config: Config,
    pub admission: crate::Admission,
    pub retries: crate::blocking::HostRetries,
    /// First listener number, as in [`ContextInfo::connection`](super::ContextInfo::connection). Listeners are numbered in the order they were
    /// added.
    pub listener: crate::ListenerId,
    /// How long an idle thread of this server remains available for reuse.
    /// One setting for every thread the server runs work on: connections the
    /// poller hands over and offloaded synchronous work alike.
    pub worker_idle_timeout: straumr_base::time::Timeout,
    /// Delay before retrying poll failures or deferred worker dispatch, and
    /// between two looks at a connection the poller cannot watch. A deferred
    /// dispatch is tried sooner if a time of the connection's own comes first.
    /// A day at most.
    pub poll_retry: crate::NonZeroDuration,
    /// How much a parked session can leave to the server to send, in bytes on
    /// the wire. A peer that takes nothing costs a buffer for that and no
    /// thread. A session that sends more in one call waits on its thread for
    /// room, as a handler does. One write over TLS can go past it, and less
    /// than [`crate::BLOCK`] bytes counts as that. The default is 32 MiB, as much as a
    /// WebSocket queues for its peer by default.
    pub session_output: usize,
    sources: Vec<Source>,
    #[cfg(unix)]
    paths: Paths,
    events: Events,
}

impl Server {
    pub fn new(app: App) -> Self {
        let events = Events::default();
        Self {
            startup: events.startup(),
            app: Arc::new(app),
            config: Config::default(),
            admission: crate::Admission::default(),
            retries: Default::default(),
            listener: crate::ListenerId::default(),
            worker_idle_timeout: straumr_base::time::Timeout::After(
                crate::tuning::streaming::DEFAULT_WORKER_IDLE_TIMEOUT,
            ),
            poll_retry: const {
                crate::NonZeroDuration::new(crate::tuning::streaming::DEFAULT_POLL_RETRY).unwrap()
            },
            session_output: crate::tuning::streaming::DEFAULT_SESSION_OUTPUT,
            sources: Vec::new(),
            #[cfg(unix)]
            paths: Paths::default(),
            events,
        }
    }

    /// Also serve HTTP on this listener.
    #[must_use]
    pub fn tcp(mut self, listener: TcpListener) -> Self {
        self.sources.push(Source::Tcp(listener));
        self
    }

    /// Also serve HTTPS on this listener. Handshakes take an admission slot
    /// and run on the connection's thread within `handshake_timeout`. Keep a
    /// clone of the acceptor to swap its certificate later.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls(mut self, listener: TcpListener, acceptor: crate::tls::Acceptor) -> Self {
        self.sources.push(Source::Tls(listener, acceptor));
        self
    }

    /// Also serve HTTP on this Unix socket. Its path is left alone.
    #[cfg(unix)]
    #[must_use]
    pub fn unix(mut self, listener: UnixListener) -> Self {
        self.sources.push(Source::Unix(listener));
        self
    }

    /// Diagnostic numbers in the order of successful calls to `bind_unix`.
    #[cfg(unix)]
    pub fn unix_bindings(&self) -> impl Iterator<Item = straumr_base::ids::BindingId> + '_ {
        self.paths.bindings()
    }

    /// Bind a Unix socket. Relative paths resolve once at bind time. Keep
    /// all ancestors stable and operator-controlled through shutdown. The
    /// parent must be owned by the server user or root and writable only by
    /// its owner. It need not be readable.
    ///
    /// Reserve the persistent empty file `.NAME.straumr-lock` beside the
    /// socket for all binders. Never replace or remove it while in use.
    /// Under this lock, binding replaces a stale socket and shutdown removes
    /// our socket, leaving a replacement alone. A live socket gives
    /// `AddrInUse`, other files `AlreadyExists`. Inconclusive probes return
    /// the system error. If locking fails or takes over a second, only a
    /// free name can be bound. Cleanup without the lock leaves the socket
    /// for the operator and emits a diagnostic.
    #[cfg(unix)]
    pub fn bind_unix(mut self, path: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let listener = self.paths.bind(path.into())?;
        Ok(self.unix(listener))
    }

    /// Attach a bounded channel for diagnostics. A slow consumer loses events
    /// and blocks nothing. Give each server a channel of its own: an event that is not about a
    /// connection does not say whose it is.
    #[must_use]
    pub fn with_events(mut self, tx: SyncSender<ListenerEvent>) -> Self {
        self.events = self.events.with_channel(tx);
        self
    }

    /// Take this before serving, to stop the server from another thread.
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.events.stop.clone()
    }

    /// Check this application, listener set and admission policy before serving.
    /// Zero workers can deliberately exclude synchronous work. Zero timeouts
    /// expire immediately, even when only one kind of reply needs the budget.
    pub fn validate(&self) -> Result<(), InvalidSetting> {
        self.config.transport.clocks.check_blocking()?;
        self.app.check(crate::streaming::Entry::Threads)?;
        self.admission
            .validate_listeners(self.listener, self.sources.len())
    }

    /// Bytes a parked session can leave to the server, including the minimum
    /// needed to accept one block.
    pub fn effective_session_output(&self) -> usize {
        Outbox::capacity(self.session_output)
    }

    /// Serve until stopped, then drain. Returns the number of connections that
    /// were still registered when the server stopped waiting for them: none
    /// are left, the drain time has ended, or it was aborted. One counts from
    /// its handshake on until it is closed, with a request in progress or as
    /// an upgraded session. After startup, an error carries a [`ServeFailure`]
    /// with the drain report.
    pub fn serve(self) -> io::Result<crate::DrainReport> {
        self.validate()?;
        Engine {
            startup: self.startup,
            app: self.app,
            config: self.config,
            admission: self.admission,
            retries: self.retries,
            listener: self.listener,
            worker_idle_timeout: self.worker_idle_timeout,
            poll_retry: self.poll_retry,
            session_output: self.session_output,
            sources: self.sources,
            #[cfg(unix)]
            paths: self.paths,
            events: self.events,
        }
        .serve()
    }
}

/// Every field is named, so that a new one does not compile until somebody has decided whether
/// `docs/timeouts-and-errors.md` lists it. `tuning::guide::guide_server` compares the numbers there.
#[test]
fn every_setting_of_the_server_is_known() {
    let Server {
        startup: _,
        app: _,
        config: _,
        admission: _,
        retries: _,
        listener,
        worker_idle_timeout,
        poll_retry,
        session_output,
        sources: _,
        #[cfg(unix)]
            paths: _,
        events: _,
    } = Server::new(App::default());
    assert_eq!(listener, crate::ListenerId(0));
    assert_eq!(
        worker_idle_timeout,
        straumr_base::time::Timeout::After(std::time::Duration::from_secs(10))
    );
    assert_eq!(poll_retry.get(), std::time::Duration::from_millis(25));
    assert_eq!(session_output, 32 << 20);
}
