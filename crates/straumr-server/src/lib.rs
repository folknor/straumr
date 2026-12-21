//! HTTP/1.1 server with a sans-IO engine and optional streaming handlers.
//!
//! Feed bytes to [`ServerConn`] to drive HTTP without transport I/O. With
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
pub use straumr_http_core::{
    BodyFraming, BodyPlan, ChunkStep, ChunkedDecoder, DateCache, FieldSpan, HeadFacts,
    HeaderValues, Headers, HttpDate, HttpError, Limits, ListElements, Method, MethodSet,
    OutgoingBody, Output, OwnedRequestHead, Parsed, ParsedRequest, Progress, RawHead, RequestHead,
    Response, ResponseHeadRef, ServerConn, ServerEvent, Span, StatusClass, TargetForm, Version,
    is_h2_preface, is_hop_by_hop, parse_request_head, reason_phrase, status, status_allows_body,
    status_class,
};

pub mod blocking;
pub mod router;

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "tokio", feature = "tls"))]
#[doc = include_str!("../README.md")]
struct Readme;

/// Drivers move these between threads.
#[cfg(test)]
const _: () = {
    const fn assert<T: Send + Sync>() {}
    assert::<ServerConn>();
    assert::<ServerEvent<'_>>();
    assert::<Response>();
    assert::<RequestHead<'_>>();
    assert::<OwnedRequestHead>();
    assert::<Headers<'_>>();
    assert::<HeaderValues<'_, '_>>();
    assert::<ChunkedDecoder>();
    assert::<HttpError>();
    assert::<Limits>();
    assert::<Method>();
    assert::<MethodSet>();
    assert::<Version>();
    assert::<BodyFraming>();
    assert::<TargetForm>();
    assert::<StatusClass>();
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

mod clock;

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
