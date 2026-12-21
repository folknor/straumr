//! The `Request` a client sends.
//!
//! As with [`Response`](crate::Response), the builder validates as it goes
//! and remembers the first problem instead of failing each call, so a
//! request can be built in one chained expression; the problem surfaces as
//! an error when the connection writes it.

use alloc::{borrow::Cow, string::String, vec::Vec};
use core::fmt;

use crate::{
    error::HttpError,
    fields::is_h1_managed_field,
    head::{BodyFraming, RequestHead, check_target, is_h2c},
    message::{OutBody, body_debug, field_value, push_field},
    method::Method,
    redact::{SerializedFields, Target, serialized_fields},
    scan::{is_protocol, is_token},
};

/// A request for a [`ClientConn`](crate::ClientConn) to send.
///
/// HTTP/1.1 requires a `Host` field; the connection refuses to send a
/// request without one. The request line always says HTTP/1.1.
///
/// # Examples
///
/// ```
/// use straumr_http_core::Request;
///
/// let get = Request::get("/index.html").header("host", "example.com");
/// let post = Request::post("/api")
///     .header("host", "example.com")
///     .header("content-type", "application/json")
///     .body(br#"{"ok":true}"#.to_vec());
/// assert_eq!(get.method(), "GET");
/// assert_eq!(post.target(), "/api");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    method: Cow<'static, str>,
    pub(crate) method_kind: Method,
    target: String,
    fields: Vec<u8>,
    pub(crate) body: OutBody,
    pub(crate) close: bool,
    pub(crate) upgrade: bool,
    pub(crate) has_host: bool,
    pub(crate) expect_continue: bool,
    error: Option<HttpError>,
}

impl Request {
    /// A request with `method` and `target`, validated when it is sent:
    /// the method must be a token and the target must be in a form the
    /// method allows (`/path?query`, an absolute URI, `host:port` for
    /// `CONNECT`, or `*` for `OPTIONS`).
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Request::new("PURGE", "/cache/a");
    /// assert_eq!(r.method(), "PURGE");
    /// ```
    #[must_use]
    pub fn new(method: &str, target: &str) -> Self {
        let method_kind = Method::from_bytes(method.as_bytes());
        let mut error = None;
        if !is_token(method.as_bytes()) {
            error = Some(HttpError::InvalidMethod);
        } else if let Err(e) = check_target(method_kind, target.as_bytes()) {
            error = Some(e);
        }
        Self {
            method: match method_kind.as_str() {
                Some(s) => Cow::Borrowed(s),
                None => Cow::Owned(method.into()),
            },
            method_kind,
            target: target.into(),
            fields: Vec::new(),
            body: OutBody::Full(Cow::Borrowed(&[])),
            close: false,
            upgrade: false,
            has_host: false,
            expect_continue: false,
            error,
        }
    }

    /// A `GET` request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::get("/").method(), "GET");
    /// ```
    #[must_use]
    pub fn get(target: &str) -> Self {
        Self::new("GET", target)
    }

    /// A `POST` request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::post("/").method(), "POST");
    /// ```
    #[must_use]
    pub fn post(target: &str) -> Self {
        Self::new("POST", target)
    }

    /// A `HEAD` request: its response carries headers and no body.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::head("/").method(), "HEAD");
    /// ```
    #[must_use]
    pub fn head(target: &str) -> Self {
        Self::new("HEAD", target)
    }

    /// A `PUT` request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::put("/files/a").method(), "PUT");
    /// ```
    #[must_use]
    pub fn put(target: &str) -> Self {
        Self::new("PUT", target)
    }

    /// A `DELETE` request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::delete("/files/a").method(), "DELETE");
    /// ```
    #[must_use]
    pub fn delete(target: &str) -> Self {
        Self::new("DELETE", target)
    }

    /// An `OPTIONS` request; `*` asks about the server as a whole.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::options("*").target(), "*");
    /// ```
    #[must_use]
    pub fn options(target: &str) -> Self {
        Self::new("OPTIONS", target)
    }

    /// A request for an upstream server built from a received head, for a
    /// proxy: the same method and target, every field except the hop-by-hop
    /// ones (RFC 9110 section 7.6.1: `connection`, `keep-alive`,
    /// `proxy-connection`, `te`, `transfer-encoding`, `upgrade`, `trailer`,
    /// and any name the head's `Connection` lists; see
    /// [`is_hop_by_hop`](crate::is_hop_by_hop)) in their original order,
    /// except `content-length`, which the connection derives again from
    /// the body mode of the head's framing: a chunked body stays
    /// chunked, a length stays that length (stream it with
    /// [`ClientConn::send_body`](crate::ClientConn::send_body)). The
    /// connection writes its own framing and connection fields.
    ///
    /// The target is copied as received: an absolute-form target (a request
    /// to a proxy) stays absolute, which an origin server also accepts (RFC
    /// 9112 section 3.2.2); rewrite it with [`Request::new`] if the upstream
    /// wants origin form. `host` is not copied: it is written from
    /// [`RequestHead::host`](crate::RequestHead::host), the authority this
    /// proxy read (the absolute-form target's, else the `Host` field's), as
    /// RFC 9112 section 3.2.2 requires, so the next hop sees the authority
    /// that was checked. Add `via` and forwarding fields with
    /// [`header`](Self::header); requests are re-serialized, never passed
    /// through as raw bytes.
    ///
    /// `proxy-authorization` is dropped: it is this proxy's credential (RFC
    /// 9110 section 11.7.2). A proxy chain that relays it on purpose adds it
    /// back with [`header`](Self::header).
    ///
    /// Every name the client lists in `Connection` is dropped, as RFC 9110
    /// section 7.6.1 requires, including end-to-end names such as
    /// `authorization` or `x-forwarded-for`: a client can strip fields a
    /// proxy relies on this way. Check
    /// [`connection_options`](crate::RequestHead::connection_options)
    /// first if the next hop must see one of them. The options are read
    /// once ([`RequestHead::end_to_end_headers`](crate::RequestHead::end_to_end_headers)),
    /// so the copy is linear in the head.
    ///
    /// # Errors
    ///
    /// Recorded and returned by
    /// [`ClientConn::send_request`](crate::ClientConn::send_request):
    /// [`HttpError::InvalidState`] for an upgrade request (the upgrade is
    /// hop-by-hop; a proxy tunnels it instead), and the builder errors of
    /// [`Request::new`] and [`Request::header`] (for example a missing or
    /// second `host` surfaces at send).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, Request, ServerConn, ServerEvent};
    ///
    /// let mut downstream = ServerConn::new();
    /// let _ = downstream.feed(b"POST /api HTTP/1.1\r\nHost: app\r\nConnection: X-Hop\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\nAccept: */*\r\nContent-Length: 2\r\n\r\nhi");
    /// let ServerEvent::Request(head) = downstream.poll()? else { unreachable!() };
    /// let upstream_req = Request::forward_from(&head).header("via", "1.1 proxy");
    ///
    /// let mut upstream = ClientConn::new();
    /// let mut out = Vec::new();
    /// let token = upstream.send_request(&upstream_req, &mut out)?.unwrap();
    /// assert_eq!(out, b"POST /api HTTP/1.1\r\nhost: app\r\nAccept: */*\r\nvia: 1.1 proxy\r\ncontent-length: 2\r\n\r\n");
    /// let ServerEvent::Body(bytes) = downstream.poll()? else { unreachable!() };
    /// upstream.send_body(token, bytes, &mut out)?;
    /// upstream.end_body(token, &mut out)?;
    /// assert!(out.ends_with(b"\r\n\r\nhi"));
    /// # Ok::<(), straumr_http_core::HttpError>(())
    /// ```
    #[must_use]
    pub fn forward_from(head: &RequestHead<'_>) -> Self {
        let mut request = Self::new(head.method_str(), head.target());
        if head.is_upgrade() {
            if request.error.is_none() {
                request.error = Some(HttpError::InvalidState(
                    "an upgrade request is hop-by-hop; tunnel it instead of forwarding it",
                ));
            }
            return request;
        }
        if let Some(host) = head.host() {
            request = request.header("host", host);
        }
        for (name, value) in head.end_to_end_headers() {
            // `content-length` is end-to-end, but the connection derives it
            // from the body mode below; `host` was written above from the
            // authority; `proxy-authorization` was meant for this proxy.
            if !["content-length", "host", "proxy-authorization"]
                .iter()
                .any(|n| n.eq_ignore_ascii_case(name))
            {
                request = request.header(name, value);
            }
        }
        match head.framing() {
            BodyFraming::Chunked => request.chunked(),
            BodyFraming::Length(n) => request.content_length(n),
            _ => request,
        }
    }

    /// Adds a header field, validated as for [`Response::header`], except
    /// that `te` is allowed on a request. A second `host`, or a `host` value
    /// that is not `host[:port]`, is refused with [`HttpError::InvalidHost`].
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Request::get("/").header("host", "a").header("accept", "*/*");
    /// assert_eq!(r.header_value("accept"), Some(&b"*/*"[..]));
    /// ```
    #[must_use]
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        if self.error.is_none() {
            let value = value.as_ref();
            let is_host = name.eq_ignore_ascii_case("host");
            if is_host && (self.has_host || !crate::scan::is_host_value(value)) {
                self.error = Some(HttpError::InvalidHost);
            } else if let Err(e) = push_field(
                &mut self.fields,
                name,
                value,
                is_h1_managed_field(name) && !name.eq_ignore_ascii_case("te"),
            ) {
                self.error = Some(e);
            } else {
                self.has_host |= is_host;
            }
        }
        self
    }

    /// Sets the whole body, sent with `content-length`.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Request::post("/").body(&b"x=1"[..]);
    /// assert_eq!(r.body_bytes(), Some(&b"x=1"[..]));
    /// ```
    #[must_use]
    pub fn body(mut self, body: impl Into<Cow<'static, [u8]>>) -> Self {
        self.body = OutBody::Full(body.into());
        self
    }

    /// Streams the body with chunked encoding through
    /// [`ClientConn::send_body`](crate::ClientConn::send_body) and
    /// [`ClientConn::end_body`](crate::ClientConn::end_body).
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::post("/").chunked().body_bytes(), None);
    /// ```
    #[must_use]
    pub fn chunked(mut self) -> Self {
        self.body = OutBody::Chunked;
        self
    }

    /// Streams a body of exactly `len` bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::post("/").content_length(4).body_bytes(), None);
    /// ```
    #[must_use]
    pub fn content_length(mut self, len: u64) -> Self {
        self.body = OutBody::Length(len);
        self
    }

    /// Asks the server to close the connection after its response.
    ///
    /// # Examples
    ///
    /// ```
    /// let _ = straumr_http_core::Request::get("/").header("host", "a").close();
    /// ```
    #[must_use]
    pub fn close(mut self) -> Self {
        self.close = true;
        self
    }

    /// Sends `expect: 100-continue` and holds the body back until the
    /// server agrees (RFC 9110 section 10.1.1): for large uploads the
    /// server may refuse from the head alone. The body must be streamed
    /// ([`content_length`](Self::content_length) or
    /// [`chunked`](Self::chunked)); send it with
    /// [`ClientConn::send_body`](crate::ClientConn::send_body) after
    /// [`ClientEvent::Continue`](crate::ClientEvent::Continue), or after a
    /// wait of your choosing. A final status instead means the server does
    /// not want the body: it must not be sent, and the connection closes
    /// after the response.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, HttpError, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// let upload = Request::put("/f").header("host", "a").content_length(9).expect_continue();
    /// let token = conn.send_request(&upload, &mut out)?.unwrap();
    /// assert!(out.ends_with(b"expect: 100-continue\r\ncontent-length: 9\r\n\r\n"));
    /// let _ = conn.feed(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
    /// assert!(matches!(conn.poll()?, ClientEvent::Response(r) if r.status() == 413));
    /// assert!(matches!(conn.send_body(token, b"too large", &mut out), Err(HttpError::InvalidState(_))));
    /// assert!(matches!(conn.poll()?, ClientEvent::ResponseEnd));
    /// assert!(matches!(conn.poll()?, ClientEvent::Closed));
    /// # Ok::<(), straumr_http_core::HttpError>(())
    /// ```
    #[must_use]
    pub fn expect_continue(mut self) -> Self {
        if self.error.is_none() && !self.expect_continue {
            self.expect_continue = true;
            self.fields.extend_from_slice(b"expect: 100-continue\r\n");
        }
        self
    }

    /// Asks to switch the connection to `protocol` (writes
    /// `connection: upgrade` and `upgrade: <protocol>`). A `101` answer
    /// hands the connection over; see
    /// [`ClientEvent::Upgraded`](crate::ClientEvent::Upgraded).
    ///
    /// `protocol` is a token or a `name/version` product token; anything
    /// else is refused with [`HttpError::InvalidHeaderValue`]. `h2c` is
    /// refused with [`HttpError::UpgradeNotOffered`]: RFC 9113 section 3.1
    /// deprecates the HTTP/2 upgrade.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, HttpError, Request};
    ///
    /// let r = Request::get("/rpc").header("host", "a").upgrade("websocket");
    /// assert_eq!(r.header_value("upgrade"), Some(&b"websocket"[..]));
    ///
    /// let h2c = Request::get("/").header("host", "a").upgrade("h2c");
    /// assert_eq!(
    ///     ClientConn::new().send_request(&h2c, &mut Vec::new()),
    ///     Err(HttpError::UpgradeNotOffered)
    /// );
    /// ```
    #[must_use]
    pub fn upgrade(mut self, protocol: &str) -> Self {
        if self.error.is_none() {
            if is_h2c(protocol.as_bytes()) {
                self.error = Some(HttpError::UpgradeNotOffered);
            } else if is_protocol(protocol.as_bytes()) {
                self.upgrade = true;
                self.fields
                    .extend_from_slice(b"connection: upgrade\r\nupgrade: ");
                self.fields.extend_from_slice(protocol.as_bytes());
                self.fields.extend_from_slice(b"\r\n");
            } else {
                self.error = Some(HttpError::InvalidHeaderValue);
            }
        }
        self
    }

    /// The method text.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::new("OPTIONS", "*").method(), "OPTIONS");
    /// ```
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// The request target.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::get("/a?b").target(), "/a?b");
    /// ```
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The full body, or `None` for a streamed one.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Request::get("/").body_bytes(), Some(&[][..]));
    /// ```
    #[must_use]
    pub fn body_bytes(&self) -> Option<&[u8]> {
        match &self.body {
            OutBody::Full(b) => Some(b),
            _ => None,
        }
    }

    /// The value of the first header named `name` added to this request.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Request::get("/").header("host", "a");
    /// assert_eq!(r.header_value("HOST"), Some(&b"a"[..]));
    /// ```
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&[u8]> {
        field_value(&self.fields, name)
    }

    pub(crate) fn error(&self) -> Option<HttpError> {
        self.error
    }

    pub(crate) fn fields(&self) -> &[u8] {
        &self.fields
    }

    /// The values of the `upgrade` fields [`upgrade`](Self::upgrade) added
    /// (`header` refuses the name, so these are the only ones).
    pub(crate) fn upgrade_offers(&self) -> impl Iterator<Item = &[u8]> {
        serialized_fields(&self.fields)
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"upgrade"))
            .map(|(_, v)| v)
    }
}

/// Shows method, target, fields, and body size; the query and the values
/// of credential fields are replaced by `<redacted N bytes>`.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("target", &Target(&self.target))
            .field("fields", &SerializedFields(&self.fields))
            .field("body", &body_debug(&self.body))
            .field("error", &self.error)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_validates_method_target_and_host() {
        assert_eq!(
            Request::new("G T", "/").error(),
            Some(HttpError::InvalidMethod)
        );
        assert_eq!(
            Request::get("no-slash").error(),
            Some(HttpError::InvalidTarget)
        );
        assert_eq!(
            Request::get("/")
                .header("host", "a")
                .header("Host", "b")
                .error(),
            Some(HttpError::InvalidHost)
        );
        assert_eq!(
            Request::get("/").header("host", "a b").error(),
            Some(HttpError::InvalidHost)
        );
        assert!(Request::get("/").header("host", "a").has_host);
        assert_eq!(
            Request::get("/").upgrade("a b").error(),
            Some(HttpError::InvalidHeaderValue)
        );
    }

    #[test]
    fn test_request_shortcuts_set_the_method() {
        for (r, m) in [
            (Request::head("/"), "HEAD"),
            (Request::put("/"), "PUT"),
            (Request::delete("/"), "DELETE"),
            (Request::options("*"), "OPTIONS"),
        ] {
            assert_eq!(r.method(), m);
            assert_eq!(r.error(), None);
        }
        assert_eq!(Request::put("*").error(), Some(HttpError::InvalidTarget));
        assert_eq!(Request::head("/").method_kind, Method::Head);
    }

    #[test]
    fn test_upgrade_refuses_h2c_and_takes_product_tokens() {
        assert_eq!(
            Request::get("/").upgrade("h2c").error(),
            Some(HttpError::UpgradeNotOffered)
        );
        assert!(Request::get("/").upgrade("websocket/13").upgrade);
    }

    /// Threat T-35: credential values never reach `Debug` output.
    #[test]
    fn test_debug_redacts_credential_fields() {
        let q = Request::get("/")
            .header("host", "a")
            .header("Authorization", "Bearer t0k3n")
            .header("PROXY-AUTHORIZATION", "Basic cDpx")
            .header("cookie", "a=b");
        let shown = alloc::format!("{q:?}");
        for secret in ["t0k3n", "cDpx", "a=b"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(shown.contains("\"host\", \"a\""), "{shown}");
    }
}
