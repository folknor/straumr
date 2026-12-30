//! Outgoing HTTP responses. The builder validates fields and remembers the first error.
//! A response can be built in one chained expression. A builder error
//! surfaces when the connection writes
//! the message. Framing headers (`content-length`, `transfer-encoding`,
//! `connection`, `upgrade`) are owned by the connection, which derives them
//! from the body and the exchange; setting them by hand is refused, which
//! makes conflicting framing on the way out impossible.

use super::{Framing, OutBody};
use crate::{
    HeaderValues, ListElements, OutgoingBody, PeerError, UsageError,
    fields::{check_advertised_protocols, check_response_field, check_upgrade_protocol},
    headers::FieldLines,
};
use bytes::Bytes;
use std::fmt;

/// A response for a [`ServerConn`](crate::ServerConn) to send.
///
/// The status line, `content-length` / `transfer-encoding`, and
/// `connection` are written by the connection, which knows the request's
/// method and version: a `HEAD` request gets the headers without the body,
/// an HTTP/1.0 client never gets chunked encoding, and `connection: close`
/// is added whenever the connection will close.
///
/// # Examples
///
/// ```
/// use straumr_http_core::Response;
///
/// let ok = Response::text(straumr_http_core::FinalStatus::OK, "hello");
/// assert_eq!(ok.status(), 200);
///
/// let asset = Response::new(straumr_http_core::FinalStatus::OK)
///     .header("content-type", "text/css")
///     .header("cache-control", "max-age=31536000, immutable")
///     .body(&b"body { margin: 0 }"[..]);
/// assert_eq!(asset.header_value("content-type"), Some(&b"text/css"[..]));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Response<S = crate::FinalStatus> {
    status: S,
    fields: FieldLines,
    pub(crate) body: OutBody,
    pub(crate) close: bool,
    /// Boxed, since few have one and responses are moved around.
    error: Option<Box<UsageError>>,
}

impl Response {
    /// A response with this status, no extra headers, and no body.
    ///
    /// The client is told `content-length: 0`, but not in answer to `HEAD`:
    /// nothing was said here of what `GET` would be sent, and a wrong length
    /// is worse than none (RFC 9110 section 8.6). A handler for `HEAD` that
    /// knows it says so with [`content_length`](Self::content_length), and so
    /// does an empty [`body`](Self::body) for a length of zero. A `205` is
    /// always empty, and says that to `HEAD` too.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::new(straumr_http_core::FinalStatus::NO_CONTENT);
    /// assert_eq!(r.status(), 204);
    /// ```
    #[must_use]
    pub fn new(status: crate::FinalStatus) -> Self {
        Self::empty(status)
    }

    /// A fields-only interim response.
    ///
    /// ```compile_fail
    /// use straumr_http_core::{Response,InterimStatus};
    /// Response::informational(InterimStatus::EARLY_HINTS).body("x");
    /// ```
    /// ```compile_fail
    /// use straumr_http_core::{Response,InterimStatus};
    /// Response::informational(InterimStatus::EARLY_HINTS).chunked();
    /// ```
    /// ```compile_fail
    /// use straumr_http_core::{Response,InterimStatus};
    /// Response::informational(InterimStatus::EARLY_HINTS).close();
    /// ```
    pub fn informational(status: crate::InterimStatus) -> Response<crate::InterimStatus> {
        Response::empty(status)
    }
}

/// [`Response::new`], so that a bare status can be the answer.
impl From<crate::FinalStatus> for Response {
    fn from(status: crate::FinalStatus) -> Self {
        Self::new(status)
    }
}
/// [`Response::new`], so that a bare status can be the answer.
impl From<crate::RefusalStatus> for Response {
    fn from(status: crate::RefusalStatus) -> Self {
        Self::new(status.into())
    }
}

impl<S: Copy> Response<S> {
    fn empty(status: S) -> Self {
        Self {
            status,
            fields: FieldLines::default(),
            body: OutBody::Unbuffered(Framing::Empty),
            close: false,
            error: None,
        }
    }
}

impl Response {
    /// A `text/plain; charset=utf-8` response with `text` as its body.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::text(straumr_http_core::FinalStatus::NOT_FOUND, "no such page");
    /// assert_eq!(r.body_bytes(), Some(&b"no such page"[..]));
    /// ```
    #[must_use]
    pub fn text(status: crate::FinalStatus, text: &str) -> Self {
        Self::new(status)
            .header("content-type", "text/plain; charset=utf-8")
            .body(text.as_bytes().to_vec())
    }

    /// The response a server sends after [`ServerConn::poll`](crate::ServerConn::poll)
    /// returned a parse error: the status from [`PeerError::status`], a short `text/plain` body with the error's
    /// one-line description, and [`close`](Self::close). The text is static
    /// and never includes the bytes that were refused.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyLimit, Response, ServerConn};
    ///
    /// let r = Response::from_error(&BodyLimit(1000).exceeded());
    /// assert_eq!(r.status(), 413);
    /// assert!(r.closes());
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\n\r\n");
    /// let err = conn.poll().unwrap_err();
    /// let mut out = Vec::new();
    /// conn.respond(&Response::from_error(&err), &mut out).unwrap();
    /// assert!(out.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    /// ```
    #[must_use]
    pub fn from_error(error: &PeerError) -> Self {
        Self::text(error.status().into(), error.message()).close()
    }

    /// A `101 Switching Protocols` response handing the connection to
    /// `protocol` (for example `websocket`, or a `name/version` product
    /// token). The connection writes `connection: upgrade` and
    /// `upgrade: <protocol>`; add any protocol-specific headers (such as
    /// `sec-websocket-accept`) with [`header`](Self::header).
    ///
    /// The protocol must be one the request offered (RFC 9110 section 7.8),
    /// compared ASCII case-insensitively; a name without a version matches
    /// an offer of that name with any version. Otherwise writing it fails with
    /// [`UsageError::UpgradeNotOffered`]. For `h2c` (RFC 9113 section 3.1) it
    /// always fails with [`UsageError::DeprecatedProtocol`]. It fails with
    /// [`UsageError::InvalidState`] when the request is not a complete
    /// upgrade request ([`RequestHead::is_upgrade`](crate::RequestHead::is_upgrade)
    /// false, or its body not yet read), and with
    /// [`UsageError::InvalidHeaderValue`] when `protocol` is not a token.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::switching_protocols("websocket")
    ///     .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    /// assert_eq!(r.status(), 101);
    /// assert_eq!(r.header_value("upgrade"), Some(&b"websocket"[..]));
    /// ```
    #[must_use]
    pub fn switching_protocols(protocol: &str) -> Self {
        let mut r = Self::new(crate::FinalStatus::SWITCHING_PROTOCOLS);
        r.error = check_upgrade_protocol(protocol.as_bytes())
            .and_then(|()| r.fields.push_upgrade(protocol))
            .err()
            .map(Box::new);
        r
    }

    /// A `426 Upgrade Required` response: the request is refused over this
    /// protocol, and might be served over one of `protocols`, a
    /// comma-separated list with the preferred one first (`websocket`, or
    /// `name/version` product tokens). RFC 9110 section 15.5.22 requires the
    /// response to name them, so the connection writes `connection: upgrade`
    /// and `upgrade: <protocols>`. A 426 made with [`Response::new`] lacks both
    /// fields and the HTTP/1 writer refuses it.
    ///
    /// Nothing is switched: this is a response like any other, with a body if
    /// it is given one, and the connection stays in HTTP and open unless
    /// something closes it. The protocols need not be those the request
    /// offered. Writing it fails with [`UsageError::InvalidHeaderValue`] when
    /// the list has a member that is not a protocol, or is empty, and with
    /// [`UsageError::DeprecatedProtocol`] for `h2c`.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /chat HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// conn.respond(&Response::upgrade_required("websocket"), &mut out)?;
    /// assert_eq!(out, b"HTTP/1.1 426 Upgrade Required\r\ncontent-length: 0\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n");
    /// assert!(!conn.is_upgraded());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn upgrade_required(protocols: &str) -> Self {
        let mut r = Self::new(crate::FinalStatus::UPGRADE_REQUIRED);
        r.error = check_advertised_protocols(protocols.as_bytes())
            .and_then(|()| r.fields.push_upgrade(protocols))
            .err()
            .map(Box::new);
        r
    }
}

impl<S: Copy> Response<S> {
    /// Adds a header field. The name must be a token and the value may not
    /// contain control characters other than tab, nor leading or trailing
    /// whitespace. The framing and hop-by-hop fields (`content-length`,
    /// `transfer-encoding`, `connection`, `upgrade`, `trailer`, `keep-alive`,
    /// `proxy-connection`, and `te`) are refused with
    /// [`UsageError::ReservedHeader`]; the first problem is reported when the
    /// response is written.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{UsageError, Response, ServerConn};
    ///
    /// let bad = Response::new(straumr_http_core::FinalStatus::OK).header("content-length", "5");
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// let _ = conn.poll();
    /// assert_eq!(conn.respond(&bad, &mut Vec::new()), Err(UsageError::ReservedHeader.at(straumr_http_core::FieldSection::Response,0)));
    /// ```
    #[must_use]
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        if self.error.is_none() {
            let value = value.as_ref();
            let added =
                check_response_field(name, value).and_then(|_| self.fields.push(name, value));
            if let Err(error) = added {
                self.error = Some(Box::new(error.at(
                    crate::FieldSection::Response,
                    self.fields.count() as usize
                        - if self.upgrade_protocol().is_some() {
                            2
                        } else {
                            0
                        },
                )));
            }
        }
        self
    }

    /// Check the sticky construction error before dispatch. The connection
    /// checks admission and message framing when the message is sent.
    ///
    /// # Errors
    /// Returns the first failed operation, including its original field position.
    pub fn validate(&self) -> Result<(), UsageError>
    where
        S: Into<crate::Status>,
    {
        if let Some(e) = self.error() {
            return Err(e);
        }
        if matches!(self.status.into().as_u16(), 101 | 426) && self.upgrade_protocol().is_none() {
            return Err(UsageError::InvalidState(
                crate::InvalidState::MissingUpgrade,
            ));
        }
        Ok(())
    }
}
impl Response {
    /// Sets the whole body; it is sent with `content-length`. For `HEAD` the
    /// length alone is sent, that of an empty body included.
    ///
    /// `Vec<u8>`, `String` and `Box<[u8]>` give their storage away and nothing is
    /// copied. Static slices and strings are borrowed. `include_bytes!` gives a
    /// reference to an array, so an embedded file takes an `as_slice()` behind it.
    ///
    /// Keep content that answers many requests as [`Bytes`], and pass a clone or a
    /// [`slice`](Bytes::slice) for each response, which share it. An `Arc<[u8]>`,
    /// or any other owner that is `AsRef<[u8]> + Send + 'static`, becomes one with
    /// [`Bytes::from_owner`], once, when it is loaded. The owner is dropped on the
    /// thread that lets go of the last of them, which can be one of the server's.
    ///
    /// # Examples
    ///
    /// ```
    /// static PAGE: &[u8] = b"<!doctype html><title>x</title>";
    /// let r = straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK).body(PAGE);
    /// assert_eq!(r.body_bytes(), Some(PAGE));
    /// ```
    ///
    /// ```
    /// use std::sync::Arc;
    /// use straumr_http_core::{Bytes, FinalStatus, Response};
    ///
    /// let loaded: Arc<[u8]> = Arc::from(&b"an image"[..]);
    /// let image = Bytes::from_owner(Arc::clone(&loaded));
    ///
    /// let whole = Response::new(FinalStatus::OK).body(image.clone());
    /// assert!(std::ptr::eq(whole.body_bytes().unwrap(), &*loaded));
    /// let part = Response::new(FinalStatus::PARTIAL_CONTENT).body(image.slice(3..));
    /// assert!(std::ptr::eq(part.body_bytes().unwrap(), &loaded[3..]));
    /// ```
    #[must_use]
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = OutBody::Full(body.into());
        self
    }

    /// Streams the body with chunked encoding: after
    /// [`ServerConn::respond`](crate::ServerConn::respond) returns
    /// [`BodyPlan::Stream`](crate::BodyPlan::Stream), send data with
    /// [`ServerConn::send_body`](crate::ServerConn::send_body) and end it
    /// with [`ServerConn::end_body`](crate::ServerConn::end_body). For an
    /// HTTP/1.0 client the connection falls back to closing the connection
    /// to end the body.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK).chunked();
    /// assert_eq!(r.body_bytes(), None);
    /// ```
    #[must_use]
    pub fn chunked(mut self) -> Self {
        self.body = OutBody::Unbuffered(Framing::Chunked);
        self
    }

    /// On HEAD or 304 this declares the length a corresponding 200 GET
    /// would have sent. No body follows (RFC 9110 section 8.6).
    /// Otherwise streams a body of exactly `len` bytes, sent with `content-length`;
    /// sending more or fewer is [`UsageError::BodyOverrun`] or [`UsageError::BodyIncomplete`].
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK).content_length(1 << 20);
    /// assert_eq!(r.body_bytes(), None);
    /// ```
    #[must_use]
    pub fn content_length(mut self, len: u64) -> Self {
        self.body = OutBody::Unbuffered(Framing::Length(len));
        self
    }

    /// Takes back whatever was said of a body, as in a new response.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{FinalStatus, OutgoingBody, Response};
    ///
    /// let r = Response::text(FinalStatus::OK, "hi").without_body();
    /// assert_eq!(r.outgoing_body(), OutgoingBody::Empty);
    /// assert_eq!(r.header_value("content-type"), Some(&b"text/plain; charset=utf-8"[..]));
    /// ```
    #[must_use]
    pub fn without_body(mut self) -> Self {
        self.body = OutBody::Unbuffered(Framing::Empty);
        self
    }

    /// Closes the connection after this response, unless it is a `101` or a
    /// 2xx to `CONNECT`, which hand the connection over.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::new(straumr_http_core::FinalStatus::SERVICE_UNAVAILABLE).close();
    /// assert!(r.closes());
    /// ```
    #[must_use]
    pub fn close(mut self) -> Self {
        self.close = true;
        self
    }
}
impl<S: Copy> Response<S> {
    /// Resets the response to `Response::new(status)` while keeping the
    /// allocation of its field storage, so one `Response` per connection
    /// can be reused without allocating for every request. The body is
    /// released.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::Response;
    ///
    /// let mut r = Response::new(straumr_http_core::FinalStatus::OK).header("x-request", "1").close();
    /// r.clear(straumr_http_core::FinalStatus::NO_CONTENT);
    /// assert_eq!(r.status(), 204);
    /// assert_eq!(r.header_value("x-request"), None);
    /// assert!(!r.closes());
    /// r = r.header("x-request", "2"); // reuses the field storage
    /// assert_eq!(r.header_value("x-request"), Some(&b"2"[..]));
    /// ```
    pub fn clear(&mut self, status: S) {
        self.status = status;
        self.fields.clear();
        self.body = OutBody::Unbuffered(Framing::Empty);
        self.close = false;
        self.error = None;
    }

    /// The status code.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Response::new(straumr_http_core::FinalStatus::new(418).unwrap()).status(), 418);
    /// ```
    #[must_use]
    pub fn status(&self) -> S {
        self.status
    }

    /// Whether [`close`](Self::close) was requested.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK).closes());
    /// ```
    #[must_use]
    pub fn closes(&self) -> bool {
        self.close
    }

    /// The full body, or `None` for a streamed one.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK).body_bytes(), Some(&[][..]));
    /// ```
    #[must_use]
    pub fn body_bytes(&self) -> Option<&[u8]> {
        self.body.bytes()
    }

    /// The value of the first header named `name` added to this response
    /// (ASCII case-insensitive), including the `upgrade` of
    /// [`switching_protocols`](Response::switching_protocols) and
    /// [`upgrade_required`](Response::upgrade_required).
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK).header("x-id", "7");
    /// assert_eq!(r.header_value("X-ID"), Some(&b"7"[..]));
    /// ```
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&[u8]> {
        self.fields.get(name)
    }

    /// All values of this field, in insertion order, without comma joining.
    #[must_use]
    pub fn header_all<'a, 'n>(&'a self, name: &'n str) -> HeaderValues<'a, 'n> {
        self.fields.all(name)
    }

    /// Elements of a list field across all lines added to the builder.
    /// See [`crate::grammar::list_elements`] for quoting and whitespace.
    #[must_use]
    pub fn header_list<'a, 'n>(&'a self, name: &'n str) -> ListElements<'a, 'n> {
        self.fields.list(name)
    }

    /// Every header field added to this response, as `(name, value)` in
    /// the order they were added, the `connection` and `upgrade` of
    /// [`switching_protocols`](Response::switching_protocols) and
    /// [`upgrade_required`](Response::upgrade_required) included.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK).header("a", "1").header("B", "2");
    /// let all: Vec<_> = r.header_fields().collect();
    /// assert_eq!(all, [(&b"a"[..], &b"1"[..]), (&b"B"[..], &b"2"[..])]);
    /// ```
    pub fn header_fields(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.fields
            .iter()
            .map(|(name, value)| (name.as_bytes(), value))
    }

    /// Removes every header field named `name` (ASCII case-insensitive), for
    /// code that rewrites a response someone else built: a proxy replacing
    /// the upstream's CORS policy, say.
    ///
    /// `connection` and `upgrade` only mean something together, so removing
    /// one of them removes both. A 101 can then not be sent any more.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK)
    ///     .header("x-a", "1")
    ///     .header("x-b", "2")
    ///     .header("X-A", "3")
    ///     .without_header("x-a");
    /// assert_eq!(r.header_value("x-a"), None);
    /// assert_eq!(r.header_value("x-b"), Some(&b"2"[..]));
    /// ```
    #[must_use]
    pub fn without_header(mut self, name: &str) -> Self {
        if matches!(
            crate::fields::Role::of(name.as_bytes()),
            crate::fields::Role::Connection | crate::fields::Role::Upgrade
        ) {
            self.fields.remove_upgrade();
        } else {
            self.fields.remove(name);
        }
        self
    }

    /// How the body will be sent: [`OutgoingBody::Empty`] if nothing was said
    /// of one, [`OutgoingBody::Full`] with the length of a body set with
    /// [`body`](Self::body), [`OutgoingBody::Length`] for
    /// [`content_length`](Self::content_length), [`OutgoingBody::Chunked`]
    /// for [`chunked`](Self::chunked).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{OutgoingBody, Response};
    ///
    /// assert_eq!(Response::new(straumr_http_core::FinalStatus::OK).outgoing_body(), OutgoingBody::Empty);
    /// assert_eq!(Response::text(straumr_http_core::FinalStatus::OK, "hi").outgoing_body(), OutgoingBody::Full(2));
    /// assert_eq!(Response::new(straumr_http_core::FinalStatus::OK).content_length(9).outgoing_body(), OutgoingBody::Length(9));
    /// assert_eq!(Response::new(straumr_http_core::FinalStatus::OK).chunked().outgoing_body(), OutgoingBody::Chunked);
    /// ```
    #[inline]
    #[must_use]
    pub fn outgoing_body(&self) -> OutgoingBody {
        self.body.outgoing()
    }

    /// Takes a full body out of the response, leaving it without one, so that
    /// a filter can stream it some other way; `None` for a streamed body.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut r = straumr_http_core::Response::text(straumr_http_core::FinalStatus::OK, "hi");
    /// assert_eq!(r.take_body().as_deref(), Some(&b"hi"[..]));
    /// assert_eq!(r.body_bytes(), Some(&[][..]));
    /// assert_eq!(straumr_http_core::Response::new(straumr_http_core::FinalStatus::OK).chunked().take_body(), None);
    /// ```
    pub fn take_body(&mut self) -> Option<Bytes> {
        match std::mem::replace(&mut self.body, OutBody::Unbuffered(Framing::Empty)) {
            OutBody::Full(b) => Some(b),
            OutBody::Unbuffered(Framing::Empty) => Some(Bytes::new()),
            streamed @ OutBody::Unbuffered(Framing::Length(_) | Framing::Chunked) => {
                self.body = streamed;
                None
            }
        }
    }

    pub(crate) fn error(&self) -> Option<UsageError> {
        self.error.as_deref().copied()
    }

    pub(crate) fn fields(&self) -> &[u8] {
        &self.fields.bytes
    }

    /// The protocol a `101` built with `switching_protocols` switches to, or
    /// those a `426` built with `upgrade_required` names. Nothing else can add
    /// the field, since [`header`](Self::header) refuses it.
    pub(crate) fn upgrade_protocol(&self) -> Option<&[u8]> {
        self.header_value("upgrade")
    }

    /// Whether the response brings its own `date`.
    pub(crate) fn has_date(&self) -> bool {
        self.header_value("date").is_some()
    }
}

/// Shows the status, the names of the fields, the lengths of the values and of
/// the body, and flags.
impl<S: fmt::Debug> fmt::Debug for Response<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("fields", &self.fields)
            .field("body", &self.body)
            .field("close", &self.close)
            .field("error", &self.error)
            .finish()
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn test_response_refuses_reserved_and_invalid_headers() {
        assert_eq!(
            Response::new(crate::FinalStatus::OK)
                .header("Transfer-Encoding", "chunked")
                .error(),
            Some(UsageError::ReservedHeader.at(crate::FieldSection::Response, 0))
        );
        assert_eq!(
            Response::new(crate::FinalStatus::OK)
                .header("bad name", "x")
                .error(),
            Some(UsageError::InvalidHeaderName.at(crate::FieldSection::Response, 0))
        );
        assert_eq!(
            Response::new(crate::FinalStatus::OK)
                .header("x", "a\r\nInjected: 1")
                .error(),
            Some(UsageError::BareCr.at(crate::FieldSection::Response, 0))
        );
        assert_eq!(
            Response::new(crate::FinalStatus::OK)
                .header("x", " padded")
                .error(),
            Some(UsageError::InvalidHeaderValue.at(crate::FieldSection::Response, 0))
        );
        // The first error sticks.
        let r = Response::new(crate::FinalStatus::OK)
            .header("a b", "1")
            .header("connection", "close");
        assert_eq!(
            r.error(),
            Some(UsageError::InvalidHeaderName.at(crate::FieldSection::Response, 0))
        );
        let bad = Response::new(crate::FinalStatus::OK)
            .header("x", "ok")
            .header("y", " padded")
            .header("z", " padded");
        assert_eq!(
            bad.validate(),
            Err(UsageError::InvalidHeaderValue.at(crate::FieldSection::Response, 1))
        );
    }

    #[test]
    fn test_from_error_uses_status_text_and_close() {
        let r = Response::from_error(&PeerError::UnsupportedTransferEncoding);
        assert_eq!(r.status(), 501);
        assert!(r.closes());
        assert_eq!(
            r.header_value("content-type"),
            Some(&b"text/plain; charset=utf-8"[..])
        );
        assert_eq!(
            r.body_bytes(),
            Some(
                PeerError::UnsupportedTransferEncoding
                    .to_string()
                    .as_bytes()
            )
        );
        // A truncated message is a bad request.
        assert_eq!(
            Response::from_error(&PeerError::UnexpectedEof).status(),
            400
        );
    }
    #[test]
    fn test_upgrade_builders_accept_product_tokens_and_refuse_h2c() {
        let r = Response::switching_protocols("foo/2");
        assert_eq!(r.error(), None);
        assert_eq!(r.upgrade_protocol(), Some(&b"foo/2"[..]));
        assert_eq!(
            Response::switching_protocols("h2c").error(),
            Some(UsageError::DeprecatedProtocol)
        );
        assert_eq!(
            Response::switching_protocols("H2C").error(),
            Some(UsageError::DeprecatedProtocol)
        );
        assert_eq!(
            Response::switching_protocols("foo/").error(),
            Some(UsageError::InvalidHeaderValue)
        );
        assert_eq!(
            Response::new(crate::FinalStatus::OK).upgrade_protocol(),
            None
        );
    }

    #[test]
    fn test_upgrade_required_takes_protocols_and_nothing_else() {
        for list in ["websocket", "foo/2, websocket/13", "a,b"] {
            let r = Response::upgrade_required(list);
            assert_eq!((r.status().as_u16(), r.error()), (426, None), "{list}");
            assert_eq!(r.header_value("upgrade"), Some(list.as_bytes()));
            assert_eq!(r.header_value("connection"), Some(&b"upgrade"[..]));
        }
        for (list, error) in [
            ("", UsageError::InvalidHeaderValue),
            ("a, ", UsageError::InvalidHeaderValue),
            (" a", UsageError::InvalidHeaderValue),
            ("a,,b", UsageError::InvalidHeaderValue),
            ("a b", UsageError::InvalidHeaderValue),
            ("\"a,b\"", UsageError::InvalidHeaderValue),
            ("a\r\nX: 1", UsageError::InvalidHeaderValue),
            ("a, \r\nb", UsageError::InvalidHeaderValue),
            ("websocket, H2C", UsageError::DeprecatedProtocol),
        ] {
            let r = Response::upgrade_required(list);
            assert_eq!(r.error(), Some(error), "{list:?}");
            assert_eq!(r.header_fields().count(), 0, "{list:?}");
        }
        // One of the two fields alone would say something else.
        for name in ["Connection", "upgrade"] {
            let r = Response::upgrade_required("a")
                .header("x", "1")
                .without_header(name);
            assert_eq!(r.fields(), b"x: 1\r\n");
            assert_eq!(r.upgrade_protocol(), None);
        }
    }

    /// Only application fields count, even after removing the generated upgrade.
    #[test]
    fn a_rejected_field_keeps_its_place_without_the_upgrade() {
        let r = Response::upgrade_required("a")
            .header("x", "1")
            .header("content-length", "4")
            .without_header("upgrade");
        assert_eq!(
            r.validate(),
            Err(UsageError::ReservedHeader.at(crate::FieldSection::Response, 1))
        );
        assert_eq!(r.fields(), b"x: 1\r\n");
    }

    /// An empty one counts too, and `clear` and `without_header` take it back.
    #[test]
    fn a_date_counts_for_as_long_as_it_is_there() {
        let mut r = Response::new(crate::FinalStatus::OK).header("Date", "");
        assert!(r.has_date());
        r = r.header("DATE", "second").without_header("dAtE");
        assert!(!r.has_date());
        r = r.header("date", "x");
        r.clear(crate::FinalStatus::OK);
        assert!(!r.has_date());
    }

    #[test]
    fn test_field_lookup_and_debug() {
        let r = Response::switching_protocols("websocket").header("x", "");
        assert_eq!(r.header_value("connection"), Some(&b"upgrade"[..]));
        assert_eq!(r.header_value("x"), Some(&b""[..]));
        assert!(format!("{r:?}").contains("Response"));
        assert_eq!(
            Response::switching_protocols("a b").error(),
            Some(UsageError::InvalidHeaderValue)
        );
    }
}
