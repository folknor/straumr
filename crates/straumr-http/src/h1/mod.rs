//! Sans-IO http-net engine.

mod body;
mod buffer;
mod chunked;
mod client;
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
pub use client::{ClientConn, ClientEvent, ClientLeniency};
pub use date::{DateCache, HttpDate};
pub use error::HttpError;
pub use forward::is_hop_by_hop;
pub use head::{
    BodyFraming, FieldSpan, HeaderValues, Headers, ListElements, RequestHead, ResponseHead, Span,
    TargetForm, Version,
};
pub use limits::Limits;
pub use message::{Request, Response};
pub use method::{Method, MethodSet};
pub use preface::is_h2_preface;
pub use raw::{
    HeadFacts, OwnedRequestHead, Parsed, ParsedRequest, ParsedResponse, RawHead,
    parse_request_head, parse_response_head,
};
pub use server::{Progress, ServerConn, ServerEvent};
pub use status::{StatusClass, reason_phrase, status_allows_body, status_class};
pub use write::{BodyPlan, OutgoingBody, Output, ResponseHeadRef};

/// The crate version, as published (`CARGO_PKG_VERSION`).
///
/// # Examples
///
/// ```
/// assert_eq!(straumr_http::h1::VERSION.split('.').count(), 3);
/// ```
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn test_public_types_are_send_and_sync() {
        fn assert<T: Send + Sync>() {}
        assert::<crate::h1::ServerConn>();
        assert::<crate::h1::ServerEvent<'_>>();
        assert::<crate::h1::ClientConn>();
        assert::<crate::h1::ClientLeniency>();
        assert::<crate::h1::ClientEvent<'_>>();
        assert::<crate::h1::Response>();
        assert::<crate::h1::Request>();
        assert::<crate::h1::RequestHead<'_>>();
        assert::<crate::h1::ResponseHead<'_>>();
        assert::<crate::h1::Headers<'_>>();
        assert::<crate::h1::HeaderValues<'_, '_>>();
        assert::<crate::h1::HttpError>();
        assert::<crate::h1::Limits>();
        assert::<crate::h1::Method>();
        assert::<crate::h1::MethodSet>();
        assert::<crate::h1::Version>();
        assert::<crate::h1::BodyFraming>();
        assert::<crate::h1::TargetForm>();
        assert::<crate::h1::StatusClass>();
    }

    #[test]
    fn test_version_matches_the_manifest() {
        assert_eq!(crate::h1::VERSION, env!("CARGO_PKG_VERSION"));
    }
}
