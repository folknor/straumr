//! The permissive CORS policy for preflights and actual responses.
use super::headers::{invalid, unique};
use crate::{RequestHead, Response};
use std::io;
use straumr_http_core::grammar::is_token;

pub(super) fn preflight(h: &RequestHead<'_>) -> Option<Response> {
    if h.method_str() != "OPTIONS"
        || h.header("origin").is_none()
        || h.header("access-control-request-method").is_none()
    {
        return None;
    }
    fn build(h: &RequestHead<'_>) -> io::Result<Response> {
        let method = unique(h, "access-control-request-method")?.ok_or_else(invalid)?;
        let headers = unique(h, "access-control-request-headers")?;
        if !is_token(method.as_bytes())
            || unique(h, "origin")?.is_none_or(str::is_empty)
            || headers.is_some_and(|v| !v.split(',').all(|v| is_token(v.trim_ascii().as_bytes())))
        {
            return Err(invalid());
        }
        let mut r = Response::new(204)
            .header("access-control-allow-origin", "*")
            .header("access-control-allow-methods", method)
            .header(
                "vary",
                "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
            );
        if let Some(v) = headers {
            r = r.header("access-control-allow-headers", v);
        }
        Ok(r)
    }
    Some(build(h).unwrap_or_else(|_| Response::new(400)))
}

/// `response` open to every origin. A proxied reply may already carry its
/// own policy, and browsers refuse a final response that names more than one
/// origin, so that policy is replaced rather than added to.
pub(super) fn permissive_origin(response: Response) -> Response {
    response
        .without_header("access-control-allow-origin")
        .without_header("access-control-expose-headers")
        .without_header("access-control-allow-credentials")
        .header("access-control-allow-origin", "*")
        .header("access-control-expose-headers", "*")
}
