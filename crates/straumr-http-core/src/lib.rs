//! The HTTP messages that straumr's servers and clients share, without I/O.
//!
//! The root has what HTTP/1.1 and HTTP/2 have in common: the field grammar of RFC 9110,
//! methods, status codes, header and limit types, dates, and the messages themselves.
//! [`h1`] has the text, the framing and the connections of HTTP/1.1, and `h2`, with the
//! feature of that name, has the frames, HPACK and the connections of HTTP/2.
//!
//! Each of these layers uses only those before it: the shared message code, `h1`,
//! [`OwnedRequestHead`] and `h2`. An owned head is above `h1` because it reads and edits the
//! text of a request by the rules there, and below `h2` because that hands its requests over
//! as one. The one place in `h2` that knows of `h1` translates a request for a proxy.
//!
//! Nothing here is reported to `straumr-diagnostics`. An engine or a check returns
//! its error and cannot know what that means: the same rules hold for what a peer
//! sent and for what the application is about to send. Whoever drives an engine
//! knows, and decides what to report. An error has its cause in `source()`:
//! [`WithCauses`] prints both, as it does for any error, and [`OperatorError`] is for a log.
//!
//! ```
//! use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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

pub mod h1;
#[cfg(feature = "h2")]
pub mod h2;

/// Compiles the examples of the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

mod coding;
mod date;
mod entity_tag;
mod error;
mod facts;
mod field_line;
pub mod fields;
mod forward;
pub mod grammar;
mod headers;
mod http_types;
mod limits;
mod memchr;
mod message;
mod method;
mod out;
mod output;
mod owned_head;
mod preface;
mod protocol;
pub mod range;
mod redact;
mod request;
mod scheme;
mod span;
pub mod status;
mod target;
mod tuning;

/// Bytes that several owners share, see [`Response::body`].
pub use bytes::Bytes;
pub use straumr_base::{OperatorError, WithCauses};

pub use coding::ContentCoding;
pub use date::{DateCache, HttpDate, RetryAfter};
pub use entity_tag::{EntityTag, StrongTag};
pub use error::{
    FieldFailure, FieldPosition, FieldRule, FieldSection, HttpRule, InterimRefusal, InvalidState,
    UpgradeRefusal, UsageError,
};
pub use forward::HopByHop;
pub use grammar::{Authority, OriginForm};
pub use headers::{HeaderValues, Headers, ListElements};
pub use http_types::{HeaderInput, HeaderMapError};
pub use limits::{
    BodyLimit, ByteCount, FieldCount, InterimCount, InvalidLimit, LimitKind, Limits, OverLimit,
    Setting,
};
pub use message::{
    BodyLength, BodySize, ContinueState, FIELD_OVERHEAD, HeaderField, OutgoingBody, ResponseMessage,
};
pub use method::{Method, Retrieval};
pub use out::response::{AnswerHead, Handoff, Head, Payload, Response, Whole, Wire};
pub use output::Output;
pub use owned_head::{HeadStorage, OwnedRequestHead};
pub use preface::{H2_PREFACE, PrefaceMatch, h2_preface};
pub use protocol::HttpProtocol;
pub use redact::{Hidden, header_names};
pub use request::RequestMessage;
pub use scheme::{Scheme, Transport, WebScheme};
pub use span::{FieldSpan, Span};
pub use status::{
    AnswerStatus, FinalStatus, HandOff, InterimStatus, RefusalStatus, Status, StatusClass,
};
pub use target::TargetForm;

/// Drivers move these between threads.
#[cfg(test)]
const _: () = {
    use h1::{
        BodyFraming, ChunkedDecoder, ClientConn, ClientEvent, OwnedResponseHead, PreparedResponse,
        Request, RequestHead, ResponseHead, ServerConn, ServerEvent, Version,
    };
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
    assert::<Version>();
    assert::<BodyFraming>();
    assert::<TargetForm>();
    assert::<StatusClass>();
    assert::<ClientConn>();
    assert::<ClientEvent<'_>>();
    assert::<Request>();
    assert::<ResponseHead<'_>>();
    assert::<OwnedResponseHead>();
};
