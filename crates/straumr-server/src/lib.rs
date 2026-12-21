//! HTTP/1.1 server with a sans-IO engine and optional streaming handlers.
//!
//! Feed bytes to [`straumr_http_core::ServerConn`] to drive HTTP without transport I/O. With
//! [`blocking::Server`], the handler receives each validated head and decides
//! whether to respond or allow the driver to collect the body.
//!
//! ```no_run
//! use straumr_server::{Response, blocking::{BodyError, Config, Decision, Server}};
//!
//! let server = Server::bind("127.0.0.1:8080", Config::default())?;
//! server.serve(|head| {
//!     if head.path() != "/echo" {
//!         return Decision::Respond(Response::new(404));
//!     }
//!     if head.method_str() != "POST" {
//!         return Decision::Respond(Response::new(405).header("allow", "POST"));
//!     }
//!     if head.content_length().is_none() {
//!         return Decision::Respond(Response::new(411));
//!     }
//!     Decision::ReadBody(|body| match body {
//!         Ok(bytes) => Response::new(200).body(bytes),
//!         Err(BodyError::Timeout) => Response::new(408),
//!         Err(_) => Response::new(400),
//!     })
//! })?;
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! Enable `web` for streaming routes, middleware, uploads, event streams and
//! upgrades on `web::blocking::Server`, which runs on plain threads.
//! Add `tokio` for async listeners. The `files`,
//! `compression`, `multipart`, `json` and `form` features extend the application
//! layer independently. With `tls`, every listener serves HTTPS. The loopback test server requires only `stub`.
// Denied rather than forbidden for kqueue alone, whose `kevent` binding is
// unsafe; nothing else may use it.
#![deny(unsafe_code)]
extern crate alloc;

// The HTTP/1.1 message layer, grammar, and sans-IO engine are
// straumr-http-core's, shared with the client; this crate adds the drivers.
pub use clock::Clocks;
use std::time::Duration;
pub use straumr_http_core::{
    BodyFraming, HttpError, Limits, Method, OwnedRequestHead, RequestHead, Response, Version,
};
use straumr_http_core::{BodyPlan, HttpDate, MethodSet, Progress, ServerConn, ServerEvent};
#[cfg(feature = "web")]
use straumr_http_core::{BodyToken, OutgoingBody};
pub use time::NonZeroDuration;

pub mod blocking;
mod exchange;
pub use exchange::{BodyLimit, HeadErrors};
pub mod router;

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "tokio", feature = "tls"))]
#[doc = include_str!("../README.md")]
struct Readme;

/// Drivers move these between threads.
#[cfg(test)]
const _: () = {
    const fn assert<T: Send + Sync>() {}
    assert::<blocking::Server>();
    assert::<blocking::Config>();
    assert::<blocking::ShutdownHandle>();
    assert::<blocking::StopToken>();
};

#[cfg(feature = "stub")]
pub mod stub;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "web")]
pub mod web;

const ACCEPT_RETRY: Duration = Duration::from_millis(25);

const DEFAULT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_LINGER_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_LINGER_BYTES: usize = 1024 * 1024;

/// Admission and shutdown policy shared by the blocking and Tokio listeners.
#[derive(Clone, Copy, Debug)]
pub struct Admission {
    /// Concurrent connections including handshakes and upgrades.
    /// Zero rejects all new connections.
    pub max_connections: usize,
    /// Accepted peers that may wait for a connection slot. Zero disables queuing.
    pub max_pending: usize,
    /// Time an accepted peer may wait for a slot.
    pub admission_timeout: Duration,
    /// Time from acceptance to complete the TLS handshake.
    pub handshake_timeout: Duration,
    /// Backoff after a recoverable accept failure.
    pub accept_retry: Duration,
    /// Time between accept attempts on drivers without a readiness poller.
    pub accept_poll_interval: NonZeroDuration,
    /// Time for admitted exchanges to finish after the listener stops.
    pub drain_timeout: Duration,
}
impl Default for Admission {
    fn default() -> Self {
        Self {
            max_connections: 256,
            max_pending: 16,
            admission_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(10),
            accept_retry: ACCEPT_RETRY,
            accept_poll_interval: NonZeroDuration::new(Duration::from_millis(5)).unwrap(),
            drain_timeout: Duration::from_secs(30),
        }
    }
}

/// Read budgets for the first request and for requests on a reused connection.
#[derive(Clone, Copy, Debug)]
pub struct HeadTimeouts {
    /// Budget to receive the first complete head, and each later head
    /// once reading it begins.
    pub head: Duration,
    /// Separate budget for the first byte between requests. With `None`,
    /// the head budget also covers the wait for that byte.
    pub idle: Option<Duration>,
}
impl Default for HeadTimeouts {
    fn default() -> Self {
        Self {
            head: Duration::from_secs(10),
            idle: None,
        }
    }
}

/// Kernel TCP timers for accepted connections. Unix sockets ignore these options.
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpOptions {
    /// Enable keepalive after this much idle time. `None` keeps the socket default.
    pub keepalive: Option<Duration>,
    /// On Linux, bound unacknowledged data using the larger of this floor
    /// and the HTTP write timeout. `None` keeps the kernel default.
    pub user_timeout_floor: Option<Duration>,
}
impl TcpOptions {
    fn apply(self, socket: &socket2::SockRef<'_>, write_timeout: Duration) -> std::io::Result<()> {
        socket.set_tcp_nodelay(true)?;
        if let Some(idle) = self.keepalive {
            socket.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(idle))?;
        }
        #[cfg(target_os = "linux")]
        if let Some(floor) = self.user_timeout_floor {
            socket.set_tcp_user_timeout(Some(floor.max(write_timeout)))?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = write_timeout;
        Ok(())
    }
}

mod admission;
mod clock;
mod time;

fn spawn_named<T: Send + 'static>(
    name: &str,
    run: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<T>> {
    std::thread::Builder::new().name(name.into()).spawn(run)
}

fn invalid_response() -> Response {
    Response::text(500, "Invalid response").close()
}

/// Socket reads one disconnect probe may spend on a peer that keeps sending.
const PROBE_READS: usize = 16;
const DISCARD_BLOCK: usize = 4096;

/// The transport peer of a server request.
#[derive(Clone, Copy, Debug, Default)]
pub enum Peer {
    Tcp(std::net::SocketAddr),
    Unix,
    #[default]
    InProcess,
}
