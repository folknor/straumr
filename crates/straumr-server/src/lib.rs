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
//! Enable `web` for streaming routes, middleware and in-process dispatch.
//! Add `tokio` for async listeners and graceful shutdown. The `files`,
//! `compression`, `multipart`, `json` and `form` features extend the application
//! layer independently. With `tls`, both listeners serve HTTPS. The loopback test server requires only `stub`.
#![forbid(unsafe_code)]
extern crate alloc;

mod body;
mod buffer;
mod chunked;
mod class;
mod date;
mod error;
mod forward;
mod head;
mod limits;
mod message;
mod method;
mod preface;
mod raw;
mod redact;
mod scan;
mod server;
pub mod status;
mod write;

pub use chunked::{ChunkStep, ChunkedDecoder};
pub use date::{DateCache, HttpDate};
pub use error::HttpError;
pub use forward::is_hop_by_hop;
pub use head::{
    BodyFraming, FieldSpan, HeaderValues, Headers, ListElements, RequestHead, Span, TargetForm,
    Version,
};
pub use limits::Limits;
pub use message::Response;
pub use method::{Method, MethodSet};
pub use preface::is_h2_preface;
pub use raw::{HeadFacts, OwnedRequestHead, Parsed, ParsedRequest, RawHead, parse_request_head};
pub use server::{Progress, ServerConn, ServerEvent};
pub use status::{StatusClass, reason_phrase, status_allows_body, status_class};
pub use write::{BodyPlan, OutgoingBody, Output, ResponseHeadRef};

pub mod blocking;
pub mod router;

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
};

#[cfg(feature = "stub")]
pub mod stub;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "web")]
pub mod web;
