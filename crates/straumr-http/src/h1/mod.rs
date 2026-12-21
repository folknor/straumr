//! The sans-IO HTTP/1.1 engine: straumr-http-core, with its client side.

pub use straumr_http_core::{
    BodyFraming, BodyPlan, BodyToken, ChunkStep, ChunkedDecoder, ClientConn, ClientEvent,
    ClientLeniency, DateCache, FieldSpan, H2_PREFACE, HeadFacts, HeaderValues, Headers, HttpDate,
    HttpError, Limits, ListElements, Method, MethodSet, OutgoingBody, Output, OwnedRequestHead,
    Parsed, ParsedRequest, ParsedResponse, Progress, RawHead, Request, RequestHead, Response,
    ResponseHead, ResponseHeadRef, ServerConn, ServerEvent, Span, StatusClass, TargetForm, Version,
    grammar, is_h2_preface, is_hop_by_hop, is_tunnel, parse_request_head, parse_response_head,
    reason_phrase, status, status_allows_body, status_class,
};

/// The published `straumr-http` crate version. This module-level alias is
/// retained for callers that already report it in diagnostics.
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
