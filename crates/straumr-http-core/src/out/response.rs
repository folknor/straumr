//! Outgoing HTTP responses. The builder validates fields and remembers the first error.
//! A response can be built in one chained expression. A builder error
//! surfaces when the connection writes
//! the message. Framing headers (`content-length`, `transfer-encoding`,
//! `connection`, `upgrade`) are owned by the connection, which derives them
//! from the body and the exchange; setting them by hand is refused, which
//! makes conflicting framing on the way out impossible.

use super::{Framing, OutBody};
use crate::{
    BodySize, HeaderValues, HttpRule, ListElements, OutgoingBody, ResponseMessage, UsageError,
    fields::{Role, check_advertised_protocols, check_response_field, check_upgrade_protocol},
    headers::FieldLines,
    status::ResponseKind,
};
use bytes::Bytes;
use std::fmt;

/// A response for a [`ServerConn`](crate::h1::ServerConn) to send.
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
pub struct Response<B = Whole> {
    head: AnswerHead,
    body: B,
}

/// No declaration, or all the bytes, including an explicit empty body.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Whole(Option<Bytes>);

/// A switch or a successful CONNECT. Only a handoff can carry this marker.
#[derive(Clone, PartialEq, Eq)]
pub struct Handoff;

/// A message for a sans-IO driver supplying the rest of the bytes itself.
#[derive(Clone, PartialEq, Eq)]
pub struct Wire(OutBody);

/// Status and application fields, without a body or framing.
#[derive(Clone, PartialEq, Eq)]
pub struct Head<S = crate::FinalStatus> {
    status: S,
    fields: FieldLines,
    close: bool,
    extra: Option<Box<Extra>>,
}
#[derive(Clone, Default, PartialEq, Eq)]
struct Extra {
    protocol: Option<Box<str>>,
    error: Option<UsageError>,
}

impl<B> std::ops::Deref for Response<B> {
    type Target = AnswerHead;
    fn deref(&self) -> &AnswerHead {
        &self.head
    }
}
impl<B> Response<B> {
    #[must_use]
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        self.head = self.head.header(name, value);
        self
    }
    #[must_use]
    pub fn without_header(mut self, name: &str) -> Self {
        self.head = self.head.without_header(name);
        self
    }
    #[must_use]
    pub fn close(mut self) -> Self {
        self.head.close = true;
        self
    }
}
impl Response<Handoff> {
    /// The handshake without its marker, for a driver that owns the takeover.
    pub fn into_head(self) -> AnswerHead {
        self.head
    }
}
impl From<crate::FinalStatus> for Head {
    fn from(status: crate::FinalStatus) -> Self {
        Self::new(status)
    }
}
/// A head for either a final response or a protocol switch.
pub type AnswerHead = Head<crate::AnswerStatus>;
impl AnswerHead {
    /// Prevent reuse for another HTTP exchange.
    pub fn set_close(&mut self) {
        self.close = true;
    }
}
impl From<Head> for AnswerHead {
    fn from(h: Head) -> Self {
        Self {
            status: h.status.into(),
            fields: h.fields,
            close: h.close,
            extra: h.extra,
        }
    }
}
impl Head {
    pub fn new(status: crate::FinalStatus) -> Self {
        Self::empty(status)
    }
    /// A successful CONNECT may hand off the connection with any 2xx status.
    pub fn tunnel(self) -> Option<Response<Handoff>> {
        let head = AnswerHead::from(self);
        (head.status.handoff_candidate() == Some(crate::HandOff::Tunnel)).then_some(Response {
            head,
            body: Handoff,
        })
    }
    pub fn body(self, bytes: impl Into<Bytes>) -> Response {
        Response {
            head: self.into(),
            body: Whole(Some(bytes.into())),
        }
    }
    pub fn close(mut self) -> Self {
        self.close = true;
        self
    }
}
impl From<Head> for Response {
    fn from(head: Head) -> Self {
        Self {
            head: head.into(),
            body: Whole::default(),
        }
    }
}
impl Response {
    /// Split a buffered answer without losing the distinction between absent and empty.
    pub fn into_parts(self) -> (AnswerHead, Option<Bytes>) {
        (self.head, self.body.0)
    }
    /// Hand a CONNECT tunnel to a driver.
    pub fn tunnel() -> Response<Handoff> {
        Response {
            head: Head::new(crate::FinalStatus::OK).into(),
            body: Handoff,
        }
    }
}
impl Response {
    /// A response with this status, no extra headers, and no body.
    ///
    /// The client is told `content-length: 0` where the status lets a length be, but not for a
    /// `304`, which would say that of the representation, and not in answer to `HEAD`:
    /// nothing was said here of what `GET` would be sent, and a wrong length
    /// is worse than none (RFC 9110 section 8.6). A handler for `HEAD` that
    /// knows it says so with [`content_length`](Head::content_length), and so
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
        Head::new(status).into()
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
    /// ```compile_fail
    /// use straumr_http_core::{Response, InterimStatus};
    /// Response::informational(InterimStatus::EARLY_HINTS).set_close();
    /// ```
    pub fn informational(status: crate::InterimStatus) -> Head<crate::InterimStatus> {
        Head::empty(status)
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

impl<S: Copy> Head<S> {
    fn empty(status: S) -> Self {
        Self {
            status,
            fields: FieldLines::default(),
            extra: None,
            close: false,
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

    /// The response a server sends after [`ServerConn::poll`](crate::h1::ServerConn::poll)
    /// returned a parse error: the status from [`crate::RefusalStatus::for_request`], a short `text/plain` body with the error's
    /// one-line description, and [`close`](Head::close). The text is static
    /// and never includes the bytes that were refused.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyLimit, Response, h1::ServerConn};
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
    pub fn from_error(error: &HttpRule) -> Self {
        Self::text(
            crate::RefusalStatus::for_request(*error).into(),
            error.message(),
        )
        .close()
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
    /// upgrade request ([`RequestHead::is_upgrade`](crate::h1::RequestHead::is_upgrade)
    /// false, or its body not yet read), and with
    /// [`UsageError::InvalidProtocol`] when `protocol` is not a token.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Response::switching_protocols("websocket")
    ///     .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    /// assert_eq!(r.status(), 101);
    /// assert_eq!(r.upgrade_protocol(), Some(&b"websocket"[..]));
    /// ```
    #[must_use]
    pub fn switching_protocols(protocol: &str) -> Response<Handoff> {
        let mut r = Head::empty(crate::AnswerStatus::SWITCHING_PROTOCOLS);
        r.protocol(protocol, check_upgrade_protocol);

        Response {
            head: r,
            body: Handoff,
        }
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
    /// offered. Writing it fails with [`UsageError::InvalidProtocol`] when
    /// the list has a member that is not a protocol, or is empty, and with
    /// [`UsageError::DeprecatedProtocol`] for `h2c`.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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
        Head::upgrade_required(protocols).into()
    }
}
impl Head {
    pub fn upgrade_required(protocols: &str) -> Self {
        let mut r = Head::new(crate::FinalStatus::UPGRADE_REQUIRED);
        r.protocol(protocols, check_advertised_protocols);

        r
    }
}

impl<S: Copy> Head<S> {
    fn protocol(&mut self, text: &str, validate: fn(&[u8]) -> Result<(), UsageError>) {
        let extra = self.extra.get_or_insert_default();
        match validate(text.as_bytes()) {
            Ok(()) => extra.protocol = Some(text.into()),
            Err(e) => extra.error = Some(e),
        }
    }
    /// Adds a header field. The name must be a token and the value may not
    /// contain control characters other than tab, nor leading or trailing
    /// whitespace. The framing and hop-by-hop fields (`content-length`,
    /// `transfer-encoding`, `connection`, `upgrade`, `trailer`, `keep-alive`,
    /// `proxy-connection`, and `te`) are refused with
    /// [`crate::FieldRule::ReservedHeader`]; the first problem is reported when the
    /// response is written.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{UsageError, Response, h1::ServerConn};
    ///
    /// let bad = Response::new(straumr_http_core::FinalStatus::OK).header("content-length", "5");
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// let _ = conn.poll();
    /// assert_eq!(conn.respond(&bad, &mut Vec::new()), Err(straumr_http_core::FieldRule::ReservedHeader.at(straumr_http_core::FieldSection::Response.field(0))));
    /// ```
    #[must_use]
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        if self.error().is_none() {
            let value = value.as_ref();
            let added =
                check_response_field(name, value).and_then(|_| self.fields.push(name, value));
            if let Err(error) = added {
                self.extra.get_or_insert_default().error = Some(
                    error.at(crate::FieldSection::Response.field(self.fields.count() as usize)),
                );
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
        self.status.into().check_upgrade(self.upgrade_protocol())
    }
}
impl crate::Status {
    pub(crate) fn check_upgrade(self, upgrade: Option<&[u8]>) -> Result<(), UsageError> {
        match (self.as_u16(), upgrade) {
            (101, Some(p)) => check_upgrade_protocol(p),
            (426, Some(p)) => check_advertised_protocols(p),
            (101 | 426, None) => Err(UsageError::InvalidState(
                crate::InvalidState::MissingUpgrade,
            )),
            (_, Some(_)) => Err(UsageError::InvalidState(
                crate::InvalidState::UpgradeNeeds101Or426,
            )),
            (_, None) => Ok(()),
        }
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
        self.body = Whole(Some(body.into()));
        self
    }
}
impl Head {
    /// Streams the body with chunked encoding: after
    /// [`ServerConn::respond`](crate::h1::ServerConn::respond) returns
    /// [`BodyPlan::Stream`](crate::h1::BodyPlan::Stream), send data with
    /// [`ServerConn::send_body`](crate::h1::ServerConn::send_body) and end it
    /// with [`ServerConn::end_body`](crate::h1::ServerConn::end_body). For an
    /// HTTP/1.0 client the connection falls back to closing the connection
    /// to end the body.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked();
    /// assert_eq!(r.body_bytes(), None);
    /// ```
    #[must_use]
    pub fn chunked(self) -> Response<Wire> {
        Response {
            head: self.into(),
            body: Wire(OutBody::Unbuffered(Framing::Chunked)),
        }
    }

    /// On HEAD or 304 this declares the length a corresponding 200 GET
    /// would have sent. No body follows (RFC 9110 section 8.6).
    /// Otherwise streams a body of exactly `len` bytes, sent with `content-length`;
    /// sending more or fewer is [`UsageError::BodyOverrun`] or [`UsageError::BodyIncomplete`].
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).content_length(1 << 20);
    /// assert_eq!(r.body_bytes(), None);
    /// ```
    #[must_use]
    pub fn content_length(self, len: u64) -> Response<Wire> {
        Response {
            head: self.into(),
            body: Wire(OutBody::Unbuffered(Framing::Length(len))),
        }
    }
}
impl Response<Wire> {
    /// A response for the client of a proxy, built from the one that the next server gave:
    /// the same status, and every field except the hop-by-hop ones
    /// ([`hop_by_hop`](crate::ResponseMessage::hop_by_hop), so also those that `Connection`
    /// lists) in their order, each line of a repeated one by itself. Add `via` with
    /// [`header`](Response::header).
    ///
    /// `content-length` is not copied but declared, and the connection to the client writes
    /// the framing. A body of known length keeps it, and one of any other framing is
    /// streamed. Pass its bytes on through `send_body` and `end_body`. The answer to a
    /// `HEAD`, and a `304` to a `GET` or `HEAD`, keep the length that they declare, zero
    /// included, and declare none if they came without. Where no length may be, as in a `204`,
    /// it is left out. A `205` has no content, so one without a length says zero, and the
    /// connection refuses one that declares more.
    ///
    /// # Errors
    ///
    /// [`InvalidState::NotAFinalAnswer`](crate::InvalidState::NotAFinalAnswer) for an interim
    /// response, a `101` and a 2xx to `CONNECT`: the first has a call of its own
    /// ([`informational`](Response::informational)), and the others hand over a connection
    /// that only the proxy can take. [`InvalidState::MissingUpgrade`](crate::InvalidState::MissingUpgrade)
    /// for a `426`, whose `upgrade` field is about the connection to the proxy and is not
    /// passed on. Such a proxy says with [`Head::upgrade_required`] what it speaks itself.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, h1::{ClientConn, ClientEvent, Request}};
    ///
    /// let mut upstream = ClientConn::new();
    /// upstream.send_request(&Request::get("/").header("host", "app"), &mut Vec::new())?;
    /// let _ = upstream.feed(b"HTTP/1.1 200 OK\r\nConnection: x-hop\r\nX-Hop: 1\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 2\r\n\r\nhi");
    /// let ClientEvent::Response(head) = upstream.poll()? else { unreachable!() };
    /// let answer = Response::forward_from(&head)?.header("via", "1.1 proxy");
    /// let names: Vec<_> = answer.header_fields().map(|(name, _)| name).collect();
    /// assert_eq!(names, [&b"Set-Cookie"[..], b"Set-Cookie", b"via"]);
    /// assert_eq!(answer.outgoing_body(), straumr_http_core::OutgoingBody::Length(2));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn forward_from(head: &ResponseMessage<'_>) -> Result<Self, UsageError> {
        let refused = UsageError::InvalidState(crate::InvalidState::NotAFinalAnswer);
        let kind = head.kind();
        let status = match kind {
            ResponseKind::Continue | ResponseKind::Interim | ResponseKind::HandOff(_) => None,
            _ => crate::FinalStatus::new(head.status().as_u16()),
        };
        let mut answer = Head::new(status.ok_or(refused)?);
        for (name, value) in head.end_to_end_headers() {
            if Role::of(name.as_bytes()) != Role::Length {
                answer = answer.header(name, value);
            }
        }
        let body = match kind {
            ResponseKind::Head | ResponseKind::NotModified => {
                head.content_length().map(Framing::Length)
            }
            ResponseKind::Body => match head.body_size() {
                BodySize::Empty => None,
                BodySize::Length(n) => Some(Framing::Length(n.get())),
                // No content may follow a 205, whatever framing says that there is none.
                BodySize::Unmeasured if status == Some(crate::FinalStatus::RESET_CONTENT) => None,
                BodySize::Unmeasured => Some(Framing::Chunked),
            },
            _ => None,
        };
        let answer = Response {
            head: answer.into(),
            body: Wire(OutBody::Unbuffered(body.unwrap_or(Framing::Empty))),
        };
        answer.validate()?;
        Ok(answer)
    }
}
impl Response {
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
        self.body = Whole::default();
        self
    }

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
    pub fn clear(&mut self, status: crate::FinalStatus) {
        self.head.status = status.into();
        self.head.fields.clear();
        self.head.extra = None;
        self.body = Whole::default();
        self.head.close = false;
    }
}
impl<S: Copy> Head<S> {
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

    /// Whether [`close`](Head::close) was requested.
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

    /// The value of the first header named `name` added to this response
    /// (ASCII case-insensitive). Generated fields are separate.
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
    /// the order they were added.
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
        if matches!(Role::of(name.as_bytes()), Role::Connection | Role::Upgrade) {
            if let Some(extra) = &mut self.extra {
                extra.protocol = None;
            }
        } else {
            self.fields.remove(name);
        }
        self
    }

    pub(crate) fn error(&self) -> Option<UsageError> {
        self.extra.as_ref()?.error
    }

    pub(crate) fn fields(&self) -> &[u8] {
        &self.fields.bytes
    }

    /// The protocol a `101` built with `switching_protocols` switches to, or
    /// those a `426` built with `upgrade_required` names. Nothing else can add
    /// the field, since [`header`](Self::header) refuses it.
    pub fn upgrade_protocol(&self) -> Option<&[u8]> {
        self.extra.as_ref()?.protocol.as_deref().map(str::as_bytes)
    }

    /// Whether the response brings its own `date`.
    pub(crate) fn has_date(&self) -> bool {
        self.header_value("date").is_some()
    }
}

/// Shows the status, the names of the fields, the lengths of the values and of
/// the body, and flags.
impl<S: fmt::Debug> fmt::Debug for Head<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("fields", &self.fields)
            .field("close", &self.close)
            .field("error", &self.extra.as_ref().and_then(|e| e.error))
            .finish()
    }
}

/// The payloads the HTTP engines can send.
pub trait Payload: private::Sealed {
    #[doc(hidden)]
    fn outgoing(&self) -> OutgoingBody;
    #[doc(hidden)]
    fn bytes(&self) -> Option<&[u8]>;
    #[doc(hidden)]
    fn wire(self) -> Wire;
}
mod private {
    pub trait Sealed {}
}
impl private::Sealed for Whole {}
impl private::Sealed for Handoff {}
impl private::Sealed for Wire {}
impl Payload for Whole {
    fn outgoing(&self) -> OutgoingBody {
        self.0
            .as_ref()
            .map_or(OutgoingBody::Empty, |b| OutgoingBody::Full(b.len() as u64))
    }
    fn bytes(&self) -> Option<&[u8]> {
        Some(self.0.as_deref().unwrap_or_default())
    }
    fn wire(self) -> Wire {
        Wire(
            self.0
                .map_or(OutBody::Unbuffered(Framing::Empty), OutBody::Full),
        )
    }
}
impl Payload for Handoff {
    fn outgoing(&self) -> OutgoingBody {
        OutgoingBody::Empty
    }
    fn bytes(&self) -> Option<&[u8]> {
        Some(&[])
    }
    fn wire(self) -> Wire {
        Wire(OutBody::Unbuffered(Framing::Empty))
    }
}
impl Payload for Wire {
    fn outgoing(&self) -> OutgoingBody {
        self.0.outgoing()
    }
    fn bytes(&self) -> Option<&[u8]> {
        self.0.bytes()
    }
    fn wire(self) -> Wire {
        self
    }
}
impl<B: Payload> Response<B> {
    pub fn body_bytes(&self) -> Option<&[u8]> {
        self.body.bytes()
    }
    pub fn outgoing_body(&self) -> OutgoingBody {
        self.body.outgoing()
    }
    /// Erase the payload type at the boundary of a sans-IO driver.
    pub fn into_wire(self) -> Response<Wire> {
        Response {
            head: self.head,
            body: self.body.wire(),
        }
    }
}
impl Response {
    pub fn take_body(&mut self) -> Bytes {
        self.body.0.take().unwrap_or_default()
    }
}
impl<B: Payload> fmt::Debug for Response<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("head", &self.head)
            .field("body", &self.outgoing_body())
            .finish()
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn only_successful_final_heads_can_become_tunnels() {
        for code in 200..=599 {
            let head = Head::new(crate::FinalStatus::new(code).unwrap()).header("x", "kept");
            let tunnel = head.tunnel();
            assert_eq!(tunnel.is_some(), code < 300);
            if let Some(tunnel) = tunnel {
                assert_eq!(tunnel.status(), code);
                assert_eq!(tunnel.header_value("x"), Some(b"kept".as_slice()));
                assert_eq!(tunnel.outgoing_body(), OutgoingBody::Empty);
            }
        }
    }

    #[test]
    fn test_response_refuses_reserved_and_invalid_headers() {
        assert_eq!(
            Response::new(crate::FinalStatus::OK)
                .header("Transfer-Encoding", "chunked")
                .error(),
            Some(crate::FieldRule::ReservedHeader.at(crate::FieldSection::Response.field(0)))
        );
        assert_eq!(
            Response::new(crate::FinalStatus::OK)
                .header("bad name", "x")
                .error(),
            Some(crate::FieldRule::InvalidHeaderName.at(crate::FieldSection::Response.field(0)))
        );
        assert_eq!(
            Response::new(crate::FinalStatus::OK)
                .header("x", "a\r\nInjected: 1")
                .error(),
            Some(crate::FieldRule::BareCr.at(crate::FieldSection::Response.field(0)))
        );
        assert_eq!(
            Response::new(crate::FinalStatus::OK)
                .header("x", " padded")
                .error(),
            Some(crate::FieldRule::InvalidHeaderValue.at(crate::FieldSection::Response.field(0)))
        );
        // The first error sticks.
        let r = Response::new(crate::FinalStatus::OK)
            .header("a b", "1")
            .header("connection", "close");
        assert_eq!(
            r.error(),
            Some(crate::FieldRule::InvalidHeaderName.at(crate::FieldSection::Response.field(0)))
        );
        let bad = Response::new(crate::FinalStatus::OK)
            .header("x", "ok")
            .header("y", " padded")
            .header("z", " padded");
        assert_eq!(
            bad.validate(),
            Err(crate::FieldRule::InvalidHeaderValue.at(crate::FieldSection::Response.field(1)))
        );
    }

    #[test]
    fn test_from_error_uses_status_text_and_close() {
        let r = Response::from_error(&HttpRule::UnsupportedTransferEncoding);
        assert_eq!(r.status(), 501);
        assert!(r.closes());
        assert_eq!(
            r.header_value("content-type"),
            Some(&b"text/plain; charset=utf-8"[..])
        );
        assert_eq!(
            r.body_bytes(),
            Some(HttpRule::UnsupportedTransferEncoding.to_string().as_bytes())
        );
        // A truncated message is a bad request.
        assert_eq!(Response::from_error(&HttpRule::UnexpectedEof).status(), 400);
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
            Some(UsageError::InvalidProtocol)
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
            assert_eq!(r.upgrade_protocol(), Some(list.as_bytes()));
            assert_eq!(r.header_value("connection"), None);
        }
        for (list, error) in [
            ("", UsageError::InvalidProtocol),
            ("a, ", UsageError::InvalidProtocol),
            (" a", UsageError::InvalidProtocol),
            ("a,,b", UsageError::InvalidProtocol),
            ("a b", UsageError::InvalidProtocol),
            ("\"a,b\"", UsageError::InvalidProtocol),
            ("a\r\nX: 1", UsageError::InvalidProtocol),
            ("a, \r\nb", UsageError::InvalidProtocol),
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
            Err(crate::FieldRule::ReservedHeader.at(crate::FieldSection::Response.field(1)))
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
        assert_eq!(r.header_value("connection"), None);
        assert_eq!(r.header_value("x"), Some(&b""[..]));
        assert!(format!("{r:?}").contains("Response"));
        assert_eq!(
            Response::switching_protocols("a b").error(),
            Some(UsageError::InvalidProtocol)
        );
    }
}
