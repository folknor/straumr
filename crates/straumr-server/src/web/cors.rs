//! The permissive CORS policy for preflights and actual responses.
use super::field::unique;
use crate::FieldError;
use crate::{RequestMessage, Response};

use straumr_http_core::grammar::{is_token, list_members};

// A fixed origin works even for server answers to malformed heads. A
// reflecting policy would require a checked Origin at those sites too.
#[derive(Clone, Copy)]
pub(super) struct Cors {
    origin: &'static str,
}
impl Cors {
    pub(super) const PERMISSIVE: Self = Self { origin: "*" };
    pub(super) fn preflight(self, h: &RequestMessage<'_>) -> Option<super::Reply> {
        if h.method() != crate::Method::OPTIONS
            || h.header("origin").is_none()
            || h.header("access-control-request-method").is_none()
        {
            return None;
        }
        fn build(origin: &str, h: &RequestMessage<'_>) -> Result<Response, FieldError> {
            let method =
                unique(h, "access-control-request-method")?.ok_or(FieldError::Malformed)?;
            let headers = unique(h, "access-control-request-headers")?;
            if !is_token(method.as_bytes())
                || unique(h, "origin")?.is_none_or(str::is_empty)
                || headers.is_some_and(|v| !list_members(v.as_bytes()).all(is_token))
            {
                return Err(FieldError::Malformed);
            }
            let mut r = Response::new(crate::FinalStatus::NO_CONTENT)
                .header("access-control-allow-origin", origin)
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
        Some(match build(self.origin, h) {
            Ok(response) => response.into(),
            Err(error) => super::Reply::failed(
                Response::new(crate::FinalStatus::BAD_REQUEST),
                std::io::Error::new(std::io::ErrorKind::InvalidData, error),
            ),
        })
    }

    /// `response` open to every origin. A proxied reply may already carry its
    /// own policy, and browsers refuse a final response that names more than one
    /// origin, so that policy is replaced rather than added to.
    pub(super) fn actual(self, response: crate::AnswerHead) -> crate::AnswerHead {
        response
            .without_header("access-control-allow-origin")
            .without_header("access-control-expose-headers")
            .without_header("access-control-allow-credentials")
            .header("access-control-allow-origin", self.origin)
            .header("access-control-expose-headers", "*")
    }
}
