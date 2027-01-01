//! HTTP server with a sans-IO engine and optional streaming handlers. The callback
//! server speaks HTTP/1.1, and those of the web layer HTTP/2 as well with the `h2` feature.
//!
//! Feed bytes to [`straumr_http_core::h1::ServerConn`] to drive HTTP without transport I/O. With
//! [`blocking::Server`], the handler receives each validated head and decides
//! whether to respond or allow the driver to collect the body.
//!
//! ```no_run
//! use straumr_server::{ReceiveError, Response, blocking::{Config, Decision, Server}};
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
//!     Decision::ReadBody(|body: Result<Vec<u8>, ReceiveError>| match body {
//!         Ok(bytes) => Response::new(straumr_server::FinalStatus::OK).body(bytes),
//!         Err(error) => error.response(),
//!     })
//! })?;
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! Enable `web` for streaming routes, middleware, uploads, event streams and
//! upgrades on `web::blocking::Server`, which runs on plain threads.
//! Add `tokio` for async listeners. The `files`,
//! `compression`, `multipart`, `json` and `form` features extend the application
//! layer independently, and `extract` gives handlers typed arguments. With `tls`, each listener that is given a `tls::Acceptor`
//! serves HTTPS, and the others stay plain. The loopback test server requires only `stub`.
// Denied rather than forbidden for kqueue alone, whose `kevent` binding is
// unsafe; nothing else may use it.
#![deny(unsafe_code)]
extern crate alloc;

// The HTTP/1.1 message layer, grammar, and sans-IO engine are
// straumr-http-core's, shared with the client; this crate adds the drivers.
pub use clock::Clocks;
pub use straumr_base::time::{
    Clock, Deadline, NonZeroDuration, Reading, Remaining, TimeBase, TimeSource, Timeout, WallClock,
};
pub use straumr_base::{OperatorError, WithCauses};
pub use straumr_host::SystemClock;
pub use straumr_host::socket::UserTimeout;
pub use straumr_http_core::{
    AnswerHead, BodyLimit, Bytes, FinalStatus, Handoff, Head, HttpProtocol, HttpRule, InvalidLimit,
    LimitKind, Limits, Method, OverLimit, OwnedRequestHead, RefusalStatus, RequestMessage,
    Response, Setting, UsageError,
    h1::{BodyFraming, RequestHead, Version},
};
use straumr_http_core::{
    HttpDate,
    h1::{BodyPlan, PreparedResponse, Progress, ServerConn, ServerEvent},
};
#[cfg(feature = "web")]
use straumr_http_core::{OutgoingBody, h1::BodyToken};

#[cfg(not(any(unix, windows)))]
compile_error!("straumr-server requires Unix or Windows sockets");

pub mod blocking;
mod config;
pub use config::{
    Admission, ExchangeConfig, HeadTimeouts, TcpOptions, TransportConfig, UnknownExpectations,
};
mod connection;
pub use connection::{ConnectionInfo, ConnectionKey, Peer};
#[cfg(test)]
use connection::{test_id, test_key};
#[cfg(feature = "web")]
mod content;
mod events;
mod exchange;
mod failure;
#[cfg(feature = "web")]
mod issues;
#[cfg(any(feature = "json", feature = "extract"))]
pub use content::ContentProblem;
#[cfg(feature = "web")]
pub use content::FieldError;
#[cfg(feature = "json")]
pub use content::JsonPosition;
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
pub use content::{BodyFormat, DeclarationError};
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
pub use content::{ContentError, Format};
#[cfg(feature = "multipart")]
pub use content::{MultipartLimit, MultipartProblem};
mod goodbye;
mod life;
mod locks;
#[cfg(any(feature = "web", feature = "stub"))]
mod methods;
mod pace;
pub use crate::model::ListenerId;
pub use crate::model::{DrainReason, DrainReport, StopKind};
pub use events::{
    Connections, EventSink, ListenerEvent, ListenerTransport, ListensOn, Reported, Security,
    ServerStats, Streak, WaitsFor,
};
pub use exchange::{BLOCK, HandoffRefused, HeadErrors};
pub use failure::DriverFault;
#[cfg(feature = "h2")]
pub use failure::Http2Error;
#[cfg(feature = "web")]
pub use failure::{BodyError, Silent};
pub use failure::{
    Cancelled, ConnectionError, FailureCause, ListenerError, ListenerOperation, Phase,
    ReceiveError, UploadLimit,
};
pub use tuning::PROGRESS_BYTES;
#[cfg(all(unix, feature = "web"))]
mod local;
#[cfg(all(unix, feature = "web"))]
pub use local::UnixBindError;
pub use straumr_base::StreamId;
pub use straumr_base::ids::ConnectionId;
mod setting;
pub use setting::InvalidSetting;
#[cfg(feature = "web")]
pub use setting::{UpgradeKind, Upgrades};
mod stop;
pub use stop::{StopSource, StopToken, Stopped};
/// The HTTP/2 engine, for the limits of [`web::Http2`] and the reasons in an
/// [`Http2Error`].
#[cfg(feature = "h2")]
pub use straumr_http_core::h2;
#[cfg(feature = "web")]
mod reports;
#[cfg(feature = "web")]
pub mod router;
mod threads;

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
    assert::<StopSource>();
    assert::<StopToken>();
    assert::<Stopped>();
    assert::<ListenerEvent>();
    assert::<EventSink>();
    assert::<ServerStats>();
    #[cfg(feature = "web")]
    {
        assert::<web::Concurrency>();
        assert::<web::Place>();
    }
    #[cfg(feature = "tls")]
    {
        assert::<tls::Snapshot>();
    }
};

#[cfg(feature = "web")]
mod streaming;
#[cfg(feature = "stub")]
pub mod stub;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "web")]
pub mod web;

mod admission;
mod clock;
mod time;
mod tuning;

pub mod telemetry;

pub mod model;
