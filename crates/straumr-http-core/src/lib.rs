//! The HTTP/1.1 message layer straumr's server and client share, without
//! I/O: the RFC 9110 field grammar, methods, status codes, versions, header
//! and limit types, head parsing and framing (RFC 9112), chunked bodies,
//! dates, and the sans-IO connection state machines.
//!
//! [`ServerConn`] is the server side of one connection. With the `client`
//! feature, `ClientConn` is the client side, built on the same scanner,
//! framing rules, and body decoder, so a request smuggled past one is
//! refused by the other for the same reason.
//!
//! ```
//! use straumr_http_core::{Response, ServerConn, ServerEvent};
//!
//! let mut conn = ServerConn::new();
//! let _ = conn.feed(b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n");
//! let mut out = Vec::new();
//! loop {
//!     match conn.poll()? {
//!         ServerEvent::Request(head) => assert_eq!(head.path(), "/hello"),
//!         ServerEvent::RequestEnd => {
//!             conn.respond(&Response::text(200, "hi"), &mut out)?;
//!         }
//!         ServerEvent::NeedInput => break,
//!         other => panic!("{other:?}"),
//!     }
//! }
//! assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
//! # Ok::<(), straumr_http_core::HttpError>(())
//! ```
#![forbid(unsafe_code)]
extern crate alloc;

/// Default TCP keepalive idle interval used by HTTP-family drivers.
pub const DEFAULT_TCP_KEEPALIVE: core::time::Duration = core::time::Duration::from_secs(60);

mod body;
mod buffer;
mod chunked;
#[cfg(feature = "client")]
mod client;
mod date;
mod error;
pub mod fields;
mod forward;
pub mod grammar;
mod headers;
mod limits;
mod memchr;
mod method;
mod out;
mod parse;
mod preface;
mod raw;
mod redact;
mod server;
pub mod status;
mod wire;
mod write;

pub use body::{BodyLength, BodyToken};
pub use chunked::{ChunkStep, ChunkedDecoder};
#[cfg(feature = "client")]
pub use client::{ClientConn, ClientEvent, ClientLeniency};
pub use date::{DateCache, HttpDate};
pub use error::HttpError;
pub use forward::is_hop_by_hop;
pub use headers::{HeaderValues, Headers, ListElements};
pub use limits::{InvalidLimit, Limits};
pub use method::{Method, MethodSet};
#[cfg(feature = "client")]
pub use out::request::Request;
pub use out::response::Response;
#[cfg(feature = "client")]
pub use parse::response::{ParsedResponse, ResponseHead, parse_response_head};
pub use parse::{
    BodyFraming, CloseReason, Persistence, TargetForm, Version,
    parts::HeadBuffer,
    request::RequestHead,
    scanner::{FieldSpan, Span, UpgradeHeadScan},
};
pub use preface::{H2_PREFACE, is_h2_preface};
pub use raw::{HeadFacts, OwnedRequestHead, Parsed, ParsedRequest, RawHead, parse_request_head};
pub use server::{Progress, ServerConn, ServerEvent};
pub use status::{
    HandOff, StatusClass, is_tunnel, reason_phrase, status_allows_body, status_class,
};
pub use write::{BodyPlan, OutgoingBody, Output, ResponseHeadRef};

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
};

#[cfg(all(test, feature = "client"))]
const _: () = {
    const fn assert<T: Send + Sync>() {}
    assert::<ClientConn>();
    assert::<ClientLeniency>();
    assert::<ClientEvent<'_>>();
    assert::<Request>();
    assert::<ResponseHead<'_>>();
};
