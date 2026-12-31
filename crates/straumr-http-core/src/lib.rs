//! HTTP/2 framing, HPACK and connection engines require the `h2` feature.
//!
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
//! Nothing here is reported to `straumr-diagnostics`. An engine or a check returns
//! its error and cannot know what that means: the same rules hold for what a peer
//! sent and for what the application is about to send. Whoever drives an engine
//! knows, and decides what to report. An error has its cause in `source()`:
//! [`WithCauses`] prints both, as it does for any error.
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
//!             conn.respond(&Response::text(straumr_http_core::FinalStatus::OK, "hi"), &mut out)?;
//!         }
//!         ServerEvent::NeedInput => break,
//!         other => panic!("{other:?}"),
//!     }
//! }
//! assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
//! # Ok::<(), std::io::Error>(())
//! ```
#![forbid(unsafe_code)]

#[cfg(feature = "h2")]
pub mod h2;

/// Compiles the examples of the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

mod body;
mod buffer;
mod chunked;
mod coding;
mod entity_tag;
pub use coding::ContentCoding;
pub use entity_tag::{EntityTag, StrongTag};
#[cfg(feature = "client")]
mod client;
mod date;
mod error;
pub mod fields;
mod forward;
pub mod grammar;
mod headers;
mod http_types;
pub use http_types::{HeaderInput, HeaderMapError};
mod limits;
mod memchr;
mod message;
pub use message::ContinueState;
mod method;
pub use message::{BodySize, FIELD_OVERHEAD, HeaderField, OutgoingBody, ResponseMessage};
mod out;
mod parse;
mod preface;
mod protocol;
pub use protocol::HttpProtocol;
mod raw;
mod redact;
pub use redact::Hidden;
mod server;
pub mod status;
mod tuning;
pub use tuning::RefusalDrain;
pub mod wire;
mod write;

/// Bytes that several owners share, see [`Response::body`].
pub use bytes::Bytes;
pub use straumr_base::WithCauses;

pub use body::{BodyLength, BodyToken};
pub use chunked::{ChunkStep, ChunkedDecoder};
#[cfg(feature = "client")]
pub use client::{ClientConn, ClientEvent, ClientLeniency};
pub use date::{DateCache, HttpDate, RetryAfter};
#[doc(hidden)]
pub use error::known;
pub use error::{
    FieldFailure, FieldPosition, FieldRule, FieldSection, HttpRule, InterimRefusal, InvalidState,
    ParseError, UpgradeRefusal, UsageError,
};
pub use grammar::{Authority, OriginForm};
mod scheme;
pub use forward::HopByHop;
pub use headers::{HeaderValues, Headers, ListElements};
pub use limits::{BodyLimit, InvalidLimit, LimitKind, Limits, OverLimit, Setting};
pub use method::{Method, MethodSet, fallback_method};
#[cfg(feature = "client")]
pub use out::request::{Request, Submission};
pub use out::response::{AnswerHead, Handoff, Head, Payload, Response, Whole, Wire};
#[cfg(feature = "client")]
pub use parse::response::{ParsedResponse, ResponseContext, ResponseHead, parse_response_head};
pub use parse::{
    BodyFraming, CloseReason, Persistence, TargetForm, Version,
    request::{RequestHead, RequestMessage},
    scanner::{FieldSpan, Span},
};
pub use preface::{H2_PREFACE, PrefaceMatch, h2_preface};
#[cfg(feature = "client")]
pub use raw::OwnedResponseHead;
pub use raw::{
    HeadStorage, OwnedRequestHead, Parsed, ParsedRequest, RawHead, StartLine, UpgradeHeadScan,
    parse_request_head,
};
pub use scheme::{Scheme, Transport, WebScheme};
pub use server::{PreparedResponse, Progress, ResponseSource, ServerConn, ServerEvent};
pub use status::{
    AnswerStatus, FinalStatus, HandOff, InterimStatus, RefusalStatus, Status, StatusClass,
};
pub use write::{BodyPlan, Output, ResponseHeadRef};

/// Drivers move these between threads.
#[cfg(test)]
const _: () = {
    const fn assert<T: Send + Sync>() {}
    assert::<ServerConn>();
    assert::<ServerEvent<'_>>();
    assert::<PreparedResponse<'_>>();
    assert::<Response>();
    assert::<RequestHead<'_>>();
    assert::<OwnedRequestHead>();
    assert::<Headers<'_>>();
    assert::<HeaderValues<'_, '_>>();
    assert::<ChunkedDecoder>();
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
    assert::<OwnedResponseHead>();
};
