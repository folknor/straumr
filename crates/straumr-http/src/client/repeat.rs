//! When a lost request or a redirect can be sent again, and what can go with it.
use super::*;
use straumr_http_core::status::RedirectKind;

/// Whether a request that got `kind` for an answer, on a connection from the pool, is
/// made again under [`Replay::StaleConnection`].
///
/// [`ErrorKind::ConnectionClosed`] is about a request that had not gone out at all, so
/// it does not matter here what ended the connection for the others.
pub(super) fn repeats(kind: ErrorKind, loss: session::Loss, method: &Method) -> bool {
    let gone = matches!(
        kind,
        ErrorKind::ConnectionClosed
            | ErrorKind::Transport
            | ErrorKind::Truncated
            | ErrorKind::GoAway(_)
            | ErrorKind::PingTimeout
    );
    gone && loss.silent() && (loss.unprocessed() || method.is_idempotent())
}

pub(super) fn can_forward_cross_origin(name: &HeaderName, value: &HeaderValue) -> bool {
    [ACCEPT, ACCEPT_LANGUAGE, ACCEPT_ENCODING, USER_AGENT].contains(name) && !value.is_sensitive()
}

pub(super) enum Transition {
    Get,
    Preserve(Body),
}

pub(super) fn redirect(
    kind: RedirectKind,
    cross_origin: bool,
    head: &session::Prepared,
    retry: &mut Option<Body>,
) -> std::result::Result<Transition, RedirectRefusal> {
    let rewrite = match kind {
        RedirectKind::MayRewritePost => head.method == Method::POST,
        RedirectKind::SeeOther => head.method != Method::HEAD,
        RedirectKind::Preserve => false,
    };
    if rewrite {
        return Ok(Transition::Get);
    }
    if cross_origin {
        if !retry.as_ref().is_some_and(Body::is_empty) {
            return Err(RedirectRefusal::CrossOriginBody);
        }
        // Idempotence permits retrying a DELETE at its original destination.
        // It says nothing about a different destination, where stripping even
        // an application-specific field could make the action unconditional.
        if !head.method.is_safe() {
            let conditional = head.headers.keys().any(|name| {
                matches!(
                    name.as_str(),
                    "if-match"
                        | "if-none-match"
                        | "if-modified-since"
                        | "if-unmodified-since"
                        | "if-range"
                        | "idempotency-key"
                )
            });
            return Err(if conditional {
                RedirectRefusal::CrossOriginPrecondition
            } else {
                RedirectRefusal::CrossOriginMethod
            });
        }
    }
    retry
        .take()
        .map(Transition::Preserve)
        .ok_or(RedirectRefusal::UnreplayableBody)
}

impl Transition {
    pub(super) fn apply(
        self,
        head: &session::Prepared,
        cross_origin: bool,
    ) -> (Method, Body, bool, HeaderMap) {
        let mut headers = head.headers.clone();
        if cross_origin {
            // A list such as Accept can be split over several field lines.
            // Keep their order and apply the policy to each value.
            headers.retain(|name, value| can_forward_cross_origin(name, value));
        }
        let (method, body, expect_continue) = match self {
            Transition::Preserve(body) => (
                head.method.clone(),
                body,
                head.upload
                    .is_some_and(|plan| plan.expect == straumr_http_core::ContinueState::Waiting),
            ),
            Transition::Get => {
                // The GET has no upload. Its fields must not describe or
                // authenticate the bytes of the original request.
                for name in [
                    CONTENT_TYPE,
                    CONTENT_DISPOSITION,
                    CONTENT_ENCODING,
                    CONTENT_RANGE,
                    CONTENT_LANGUAGE,
                    CONTENT_LOCATION,
                    HeaderName::from_static("content-digest"),
                    HeaderName::from_static("repr-digest"),
                    HeaderName::from_static("content-md5"),
                    HeaderName::from_static("digest"),
                ] {
                    headers.remove(name);
                }
                (Method::GET, Body::empty(), false)
            }
        };
        (method, body, expect_continue, headers)
    }
}
