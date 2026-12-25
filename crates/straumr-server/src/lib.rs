//! HTTP server with a sans-IO engine and optional streaming handlers. The callback
//! server speaks HTTP/1.1, and those of the web layer HTTP/2 as well.
//!
//! Feed bytes to [`straumr_http_core::ServerConn`] to drive HTTP without transport I/O. With
//! [`blocking::Server`], the handler receives each validated head and decides
//! whether to respond or allow the driver to collect the body.
//!
//! ```no_run
//! use straumr_server::{BodyError, Response, blocking::{Config, Decision, Server}};
//!
//! let server = Server::bind("127.0.0.1:8080", Config::default())?;
//! server.serve(|head| {
//!     if head.path() != "/echo" {
//!         return Decision::Respond(Response::new(straumr_server::FinalStatus::NOT_FOUND));
//!     }
//!     if head.method_str() != "POST" {
//!         return Decision::Respond(Response::new(straumr_server::FinalStatus::METHOD_NOT_ALLOWED).header("allow", "POST"));
//!     }
//!     if head.content_length().is_none() {
//!         return Decision::Respond(Response::new(straumr_server::FinalStatus::LENGTH_REQUIRED));
//!     }
//!     Decision::ReadBody(|body: Result<Vec<u8>, BodyError>| match body {
//!         Ok(bytes) => Response::new(straumr_server::FinalStatus::OK).body(bytes),
//!         Err(error) => Response::new(error.status()),
//!     })
//! })?;
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! Enable `web` for streaming routes, middleware, uploads, event streams and
//! upgrades on `web::blocking::Server`, which runs on plain threads.
//! Add `tokio` for async listeners. The `files`,
//! `compression`, `multipart`, `json` and `form` features extend the application
//! layer independently. With `tls`, each listener that is given a `tls::Acceptor`
//! serves HTTPS, and the others stay plain. The loopback test server requires only `stub`.
// Denied rather than forbidden for kqueue alone, whose `kevent` binding is
// unsafe; nothing else may use it.
#![deny(unsafe_code)]
extern crate alloc;

// The HTTP/1.1 message layer, grammar, and sans-IO engine are
// straumr-http-core's, shared with the client; this crate adds the drivers.
pub use clock::Clocks;
use std::time::Duration;
pub use straumr_http_core::{
    BodyFraming, BodyLimit, FinalStatus, Limits, Method, OwnedRequestHead, PeerError, RequestHead,
    Response, UsageError, Version,
};
use straumr_http_core::{
    BodyPlan, HttpDate, MethodSet, PreparedResponse, Progress, ServerConn, ServerEvent,
};
#[cfg(feature = "web")]
use straumr_http_core::{BodyToken, OutgoingBody};
pub use straumr_time::{Deadline, NonZeroDuration};

#[cfg(not(any(unix, windows)))]
compile_error!("straumr-server requires Unix or Windows sockets");

pub mod blocking;
mod events;
mod exchange;
mod failure;
pub use events::{EventSink, ListenerEvent};
pub use exchange::{BLOCK, HandoffRefused, HeadErrors};
#[cfg(feature = "web")]
pub use failure::Http2Error;
pub use failure::{
    BodyError, Cancelled, ConnectionError, ContentError, FailureCause, Format, ListenerError,
    Phase, UploadLimit,
};
/// The HTTP/2 engine, for the limits of [`web::Http2`] and the reasons in an
/// [`Http2Error`].
#[cfg(feature = "web")]
pub use straumr_http_core::h2;
pub mod router;

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "web", feature = "tokio", feature = "tls"))]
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

    // An error goes to whoever reports it, on whatever thread.
    const fn error<T: std::error::Error + Send + Sync + 'static>() {}
    error::<BodyError>();
    error::<Cancelled>();
    error::<ConnectionError>();
    error::<ContentError>();
    error::<HandoffRefused>();
    error::<ListenerError>();
    error::<blocking::BufferedFinalRequired>();
    error::<router::RouteError>();
    assert::<ListenerEvent>();
    assert::<EventSink>();
    #[cfg(feature = "web")]
    {
        assert::<web::Concurrency>();
        assert::<web::Place>();
        error::<Http2Error>();
        error::<web::NoPlace>();
        error::<web::NoWorker>();
        error::<web::forwarded::WalkError>();
    }
    #[cfg(feature = "tls")]
    error::<tls::IdentityError>();
};

#[cfg(feature = "stub")]
pub mod stub;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "web")]
pub mod web;

#[cfg(all(test, feature = "web"))]
#[test]
fn server_timeouts_and_retries() {
    let blocking = blocking::Config::default();
    assert_eq!(blocking.body_timeout, Duration::from_secs(30));
    assert_eq!(blocking.admission.accept_retry, Duration::from_millis(25));
    assert_eq!(
        web::Config::default().upload_timeout,
        Duration::from_secs(30)
    );
    assert_eq!(BLOCK, 16 * 1024);
}

const ACCEPT_RETRY: Duration = Duration::from_millis(25);

#[cfg(feature = "web")]
const DEFAULT_POLL_RETRY: Duration = Duration::from_millis(25);
#[cfg(feature = "web")]
const DEFAULT_WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "web")]
const DEFAULT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_LINGER_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_LINGER_BYTES: usize = 1024 * 1024;

/// Connection budgets shared by all transports. A zero linger time
/// disables discarding, while finishing writes retains its write budget.
///
/// Here and in every other configuration of this crate, a timeout of
/// [`Duration::MAX`] is off. A pause before another try, such as
/// [`Admission::accept_retry`], always ends, after a day at most.
#[derive(Clone, Copy, Debug)]
pub struct TransportConfig {
    pub clocks: Clocks,
    /// Time for everything a connection does, from its acceptance on: waiting
    /// for a slot, a TLS handshake, every exchange and an upgrade. The only
    /// budget that also covers the time the server itself takes to get to the
    /// peer. It ends every wait for the peer, in the admission queue as well
    /// as in a parked session. On the Tokio listeners it also cuts off async
    /// handlers and upgrades. Application code on a thread cannot be
    /// interrupted. It finds out when it next uses the connection. If that is
    /// the connection's own thread, the slot stays taken until it returns.
    pub connection_timeout: Option<Duration>,
    /// Time between cancellation checks on interruptible blocking reads,
    /// capped at one day. A TLS read may also have to send a record.
    /// Cutting that write short at a slice boundary would lose the stream,
    /// so it keeps the full time left for the operation.
    pub read_slice: NonZeroDuration,
    /// The blocking server and the stub allow this for a whole final
    /// response, an interim one included in the time to collect the body. The
    /// web servers, whose bodies have no bounded size, allow it for the head
    /// and again for each [`BLOCK`] bytes. The odd bytes of a buffered body go
    /// out with the head if both fit in one block, and share its time.
    ///
    /// On HTTP/2 each block of a connection's output has it, for as long as the
    /// client takes none of what waits for it. A reply that waits for its own
    /// window alone has it by itself, and is reset after that. The others go on.
    pub write_timeout: Duration,
    pub linger_timeout: Duration,
    pub linger_bytes: usize,
    pub tcp: TcpOptions,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            clocks: Clocks::default(),
            connection_timeout: None,
            read_slice: NonZeroDuration::new(Duration::from_millis(100)).unwrap(),
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            linger_timeout: DEFAULT_LINGER_TIMEOUT,
            linger_bytes: DEFAULT_LINGER_BYTES,
            tcp: TcpOptions::default(),
        }
    }
}

/// HTTP policy. The default serves a single bounded request.
#[derive(Clone, Copy, Debug)]
pub struct ExchangeConfig {
    pub limits: Limits,
    pub head_errors: HeadErrors,
    pub head_timeouts: HeadTimeouts,
    pub keep_alive: bool,
    /// Let the handler see unknown expectations instead of sending 417.
    pub route_unknown_expectations: bool,
}
impl Default for ExchangeConfig {
    fn default() -> Self {
        Self {
            limits: Limits::new(),
            head_errors: HeadErrors::Detailed,
            head_timeouts: HeadTimeouts::default(),
            keep_alive: false,
            route_unknown_expectations: false,
        }
    }
}
impl ExchangeConfig {
    /// Persistent connections with route-specific upload limits.
    pub fn streaming() -> Self {
        Self {
            limits: Limits::new().with_max_body(BodyLimit(u64::MAX)),
            head_timeouts: HeadTimeouts {
                head: Duration::from_secs(30),
                idle: Some(Duration::from_secs(60)),
            },
            keep_alive: true,
            ..Self::default()
        }
    }
}

/// Admission and shutdown policy shared by the blocking and Tokio listeners.
#[derive(Clone, Copy, Debug)]
pub struct Admission {
    /// Concurrent connections including handshakes and upgrades.
    /// Zero rejects all new connections.
    pub max_connections: usize,
    /// Accepted peers that may wait for a connection slot. Zero disables
    /// queuing, and with it that others make room, see
    /// [`head_grace`](Self::head_grace).
    pub max_pending: usize,
    /// Time an accepted peer may wait for a slot, if `connection_timeout` is
    /// not shorter.
    pub admission_timeout: Duration,
    /// Time to complete the TLS handshake, or the accept hook of the Tokio
    /// listeners. It starts once the connection has its slot and is taken up
    /// there, so waiting for one costs nothing of it. Plain connections have
    /// no handshake and ignore it.
    pub handshake_timeout: Duration,
    /// How long a peer may take for a request head before it can lose its
    /// place to one that waits. For the first head it starts once the
    /// connection has its slot, a handshake included, and for a later one with
    /// its first byte. A connection between two requests makes room at once,
    /// and before any of these. One that has to go gets no answer, and none
    /// goes whose request the application has.
    ///
    /// Without a queue ([`max_pending`](Self::max_pending) or
    /// [`admission_timeout`](Self::admission_timeout) of zero) nobody waits,
    /// and so nobody makes room. `Duration::MAX` lets only idle connections go.
    pub head_grace: Duration,
    /// Backoff after a recoverable accept failure.
    pub accept_retry: Duration,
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
            head_grace: Duration::from_secs(2),
            accept_retry: ACCEPT_RETRY,
            drain_timeout: Duration::from_secs(30),
        }
    }
}

/// Read budgets for the first request and for requests on a reused connection.
#[derive(Clone, Copy, Debug)]
pub struct HeadTimeouts {
    /// Budget to receive a complete head. For the first it starts when the
    /// server is ready to read it, on every driver: the connection has its
    /// slot and any handshake is done. Neither counts against the peer here,
    /// see [`Admission`]. For each later head it starts once reading begins.
    pub head: Duration,
    /// Separate budget for the first byte between requests. With `None`,
    /// the head budget also covers the wait for that byte. An empty line, as
    /// old clients send after a request, is not one and extends nothing.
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
    /// Enable keepalive after this much idle time. `None` and
    /// [`Duration::MAX`] keep the socket default. Rounded up to a positive
    /// whole second on Unix or millisecond on Windows, and down to 32767
    /// seconds, a little over nine hours, since Linux takes no more. The
    /// interval between probes is the system default on Unix and one second
    /// on Windows.
    pub keepalive: Option<Duration>,
    /// On Linux and Android, bound unacknowledged data using the larger of this floor
    /// and the HTTP write timeout, or 24 days, the longest the kernel takes,
    /// if that is longer or there is none. `None` and [`Duration::MAX`] keep
    /// the kernel default, which gives up after a quarter of an hour or so.
    /// A configured bound rounds up to at least one millisecond.
    pub user_timeout_floor: Option<Duration>,
}
impl TcpOptions {
    /// The defaults of `web::Config`, for both of its servers. A client that is
    /// gone without a word could else hold an upgraded session for as long as
    /// nothing is sent. `TransportConfig` alone, which the callback server
    /// goes by, leaves both to the system.
    #[cfg(feature = "web")]
    pub(crate) const WEB: Self = Self {
        keepalive: Some(Duration::from_secs(60)),
        user_timeout_floor: Some(Duration::from_secs(90)),
    };

    /// What is capped or ignored here is no diagnostic. The floor is on by default
    /// in the web servers and only Linux knows it, so every start elsewhere would
    /// warn of nothing anybody can change. The caps are hours or weeks long and
    /// harmless, and the options say so themselves.
    ///
    /// A connection that is over takes no option on macOS, see [`refused_as_over`]. There
    /// it goes on without them, and the next call on it says what has become of it,
    /// as on the other systems.
    fn apply(self, socket: &socket2::SockRef<'_>, write_timeout: Duration) -> std::io::Result<()> {
        match self.set(socket, write_timeout) {
            Err(error)
                if refused_as_over(&error)
                    // From TCP itself, which has let go of the connection.
                    || cfg!(target_vendor = "apple")
                        && error.kind() == std::io::ErrorKind::ConnectionReset =>
            {
                Ok(())
            }
            result => result,
        }
    }

    /// macOS takes every value that can be set here.
    fn set(self, socket: &socket2::SockRef<'_>, write_timeout: Duration) -> std::io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = "`apply` knows what a refusal means"
        )]
        socket.set_tcp_nodelay(true)?;
        if let Some(idle) = self.keepalive.and_then(straumr_time::limit) {
            // socket2 truncates to the platform unit. Zero is not a
            // usable idle time on Linux.
            let tick = if cfg!(windows) {
                Duration::from_millis(1)
            } else {
                Duration::from_secs(1)
            };
            // Linux refuses more, and then every connection would fail over a
            // setting. A probe that comes sooner does no harm.
            const LONGEST: Duration = Duration::from_secs(32_767);
            let idle = socket_timer(idle, tick).min(LONGEST);
            let keepalive = socket2::TcpKeepalive::new().with_time(idle);
            // Windows takes the time and the interval between probes together,
            // and socket2 gives zero for one that is not named. Without a pause
            // between the probes a distant peer's answer to the first can come
            // too late to save the connection. One second is the system's
            // default. Unix keeps its own.
            #[cfg(windows)]
            let keepalive = keepalive.with_interval(Duration::from_secs(1));
            #[expect(
                clippy::disallowed_methods,
                reason = "`apply` knows what a refusal means"
            )]
            socket.set_tcp_keepalive(&keepalive)?;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(floor) = self.user_timeout_floor.and_then(straumr_time::limit) {
            // A signed count of milliseconds, where zero is the default.
            const LONGEST: Duration = Duration::from_millis(i32::MAX as u64);
            let bound = socket_timer(floor.max(write_timeout), Duration::from_millis(1));
            #[expect(
                clippy::disallowed_methods,
                reason = "Linux takes it whatever the peer has done"
            )]
            socket.set_tcp_user_timeout(Some(bound.min(LONGEST)))?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = write_timeout;
        Ok(())
    }
}

/// Whether a valid socket option was refused because the connection is over. macOS
/// says `EINVAL` to every option of a socket that is shut in both directions, which
/// a reset by the peer does too. Input that came before that can still be read. It is
/// taken for granted that no filter of the network says the same to a valid one.
fn refused_as_over(error: &std::io::Error) -> bool {
    cfg!(target_vendor = "apple") && error.kind() == std::io::ErrorKind::InvalidInput
}

/// Bias the value so socket2's truncation to whole ticks rounds up.
/// Zero gets the shortest explicit timer, never the kernel default.
fn socket_timer(time: Duration, tick: Duration) -> Duration {
    time.max(Duration::from_nanos(1))
        .saturating_add(tick - Duration::from_nanos(1))
}

mod admission;
mod clock;
mod time;

/// The kernel counts milliseconds in a signed integer, and zero is its own
/// default.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[test]
fn tcp_timers_take_every_budget() {
    let ms = Duration::from_millis;
    let longest = ms(i32::MAX as u64);
    for (floor, write, set) in [
        (None, ms(5), None),
        (Some(Duration::MAX), ms(5), None),
        (Some(ms(9)), ms(5), Some(ms(9))),
        (Some(ms(5)), ms(9), Some(ms(9))),
        (Some(ms(5)), Duration::from_micros(9100), Some(ms(10))),
        (Some(Duration::ZERO), Duration::ZERO, Some(ms(1))),
        (Some(Duration::ZERO), Duration::from_nanos(1), Some(ms(1))),
        (Some(ms(5)), longest + ms(1), Some(longest)),
        (Some(ms(5)), Duration::MAX, Some(longest)),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = socket2::SockRef::from(&socket);
        let options = TcpOptions {
            keepalive: Some(Duration::MAX),
            user_timeout_floor: floor,
        };
        options.apply(&socket, write).unwrap();
        assert_eq!(
            socket.tcp_user_timeout().unwrap(),
            set,
            "{floor:?} {write:?}"
        );
        assert!(!socket.keepalive().unwrap());
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[test]
fn tcp_keepalive_rounds_up_to_what_the_kernel_takes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let socket = socket2::SockRef::from(&stream);
    for (millis, seconds) in [
        (0, 1),
        (1, 1),
        (1000, 1),
        (1001, 2),
        (32_766_001, 32_767),
        (32_767_000, 32_767),
        (32_767_001, 32_767),
        (u64::MAX, 32_767),
    ] {
        TcpOptions {
            keepalive: Some(Duration::from_millis(millis)),
            ..TcpOptions::default()
        }
        .apply(&socket, DEFAULT_WRITE_TIMEOUT)
        .unwrap();
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(seconds)
        );
    }
}

fn spawn_named<T: Send + 'static>(
    name: &str,
    run: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<T>> {
    std::thread::Builder::new().name(name.into()).spawn(run)
}

fn invalid_response() -> Response {
    Response::text(
        crate::FinalStatus::INTERNAL_SERVER_ERROR,
        "Invalid response",
    )
    .close()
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
