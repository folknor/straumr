//! Field views and outgoing message semantics shared by HTTP/1 and HTTP/2.
use crate::{
    UsageError,
    redact::{Hidden, Name},
    status::{ResponseKind, Status, must_be_empty},
};
use std::fmt;

/// One field: a name, a value, and whether it must never be put in a
/// dynamic table (the never-indexed representation, RFC 7541 section
/// 6.2.3, which a proxy must keep when it forwards the field).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeaderField<'a> {
    /// The name, as sent (HTTP/2 requires lowercase; the connection checks).
    pub name: &'a [u8],
    /// The value.
    pub value: &'a [u8],
    /// Never indexed.
    pub sensitive: bool,
}

impl<'a> HeaderField<'a> {
    /// A field that may be indexed.
    #[must_use]
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            sensitive: false,
        }
    }

    /// A field that must never be indexed.
    #[must_use]
    pub const fn sensitive(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            sensitive: true,
        }
    }
}
impl fmt::Debug for HeaderField<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match Name(self.name).text().filter(|_| !self.sensitive) {
            Some(name) => f.write_str(name)?,
            None => Hidden(self.name).fmt(f)?,
        }
        write!(f, ": {:?}", Hidden(self.value))?;
        if self.sensitive {
            f.write_str(" (never indexed)")?;
        }
        Ok(())
    }
}

/// Content to receive, independent of its transport. An explicit zero
/// declaration remains available through the head's content_length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodySize {
    Empty,
    Length(std::num::NonZeroU64),
    Unmeasured,
}
impl BodySize {
    pub const fn known(n: u64) -> Self {
        match std::num::NonZeroU64::new(n) {
            Some(n) => Self::Length(n),
            None => Self::Empty,
        }
    }
}

/// Bytes still owed by a fixed-length body. A transform that changes the
/// wire length can check the original producer with an independent counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyLength(u64);

impl BodyLength {
    /// Start a body with the given declared length.
    #[must_use]
    pub const fn new(declared: u64) -> Self {
        Self(declared)
    }

    /// Bytes still required before the body can end.
    #[must_use]
    pub const fn remaining(self) -> u64 {
        self.0
    }

    /// Count a block, leaving the counter unchanged on overrun.
    ///
    /// # Errors
    ///
    /// Returns [`UsageError::BodyOverrun`] if the block exceeds the bytes left.
    pub fn consume(&mut self, bytes: usize) -> Result<(), UsageError> {
        self.0 = self
            .0
            .checked_sub(bytes as u64)
            .ok_or(UsageError::BodyOverrun {
                remaining: self.0,
                attempted: bytes,
            })?;
        Ok(())
    }

    /// Check the producer's end of body.
    ///
    /// # Errors
    ///
    /// Returns [`UsageError::BodyIncomplete`] if bytes are still owed.
    pub fn finish(self) -> Result<(), UsageError> {
        if self.0 == 0 {
            Ok(())
        } else {
            Err(UsageError::BodyIncomplete { remaining: self.0 })
        }
    }
}

/// A body declaration for an outgoing message.
///
/// # Examples
///
/// ```
/// use straumr_http_core::OutgoingBody;
///
/// let body = b"hello";
/// let full = OutgoingBody::Full(body.len() as u64);
/// assert_ne!(full, OutgoingBody::Chunked);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutgoingBody {
    /// No body, and nothing said of one: `content-length: 0`, or no length
    /// for a status that never carries a body, and for `HEAD`, since what
    /// `GET` would be sent is not known (RFC 9110 section 8.6). The length of
    /// a `205` is zero for `HEAD` too.
    Empty,
    /// A body of exactly this many bytes that the caller writes itself,
    /// right after the head (for example with one vectored write of head and
    /// body); sent with `content-length`, to `HEAD` as well and also if it is
    /// zero. The response is complete once the caller has written them.
    Full(u64),
    /// A streamed body of exactly this many bytes, sent with
    /// `content-length` through `send_body` and `end_body`. For HEAD and 304
    /// this describes the selected representation without sending its bytes.
    Length(u64),
    /// A streamed body with chunked encoding (close-delimited to an
    /// HTTP/1.0 client), through `send_body` and `end_body`.
    Chunked,
}

/// What the head says of its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Announced {
    Nothing,
    Length(u64),
    /// A body comes, or would for `GET`, and its length is not known.
    Unmeasured,
}

/// The method and status decide once what can follow the head.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ResponseRules {
    pub(crate) kind: ResponseKind,
    pub(crate) empty_only: bool,
}

impl ResponseRules {
    pub(crate) fn new(method: crate::method::Kind, status: Status) -> Self {
        let kind = crate::status::response_kind(method, status);
        Self {
            kind,
            empty_only: must_be_empty(kind, status),
        }
    }
    /// What the head of this kind and status says of the body, on HTTP/1.1 and
    /// HTTP/2 alike, or that the response cannot have such a one.
    #[inline]
    pub(crate) fn announce(self, body: OutgoingBody) -> Result<Announced, UsageError> {
        let Self {
            kind,
            empty_only: must_be_empty,
        } = self;
        // A 304 can declare the selected representation's length, but
        // cannot supply that representation (RFC 9110 section 8.6).
        if kind == ResponseKind::NotModified
            && let OutgoingBody::Length(n) = body
        {
            return Ok(Announced::Length(n));
        }
        let framed = kind.allows_framing_fields() && kind != ResponseKind::NotModified;
        let empty = match body {
            OutgoingBody::Empty | OutgoingBody::Full(0) => true,
            OutgoingBody::Length(0) => framed,
            _ => false,
        };
        // One of unknown length is refused as well: that of a 205 is known.
        if (!framed || must_be_empty) && !empty {
            return Err(UsageError::BodyNotAllowed);
        }
        Ok(match body {
            _ if !framed => Announced::Nothing,
            // It may only be told what GET would be, and nobody has said that.
            OutgoingBody::Empty if kind == ResponseKind::Head && !must_be_empty => {
                Announced::Nothing
            }
            OutgoingBody::Empty => Announced::Length(0),
            OutgoingBody::Full(n) | OutgoingBody::Length(n) => Announced::Length(n),
            OutgoingBody::Chunked => Announced::Unmeasured,
        })
    }
}

/// The state of a request's Expect handshake. A timer permits an attempt,
/// but only accepted data or successful finalization starts the upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinueState {
    /// No wait was requested.
    Open,
    /// No body has been accepted.
    Waiting,
    /// The peer sent 100 Continue.
    Continued,
    /// The sender has committed body data or framing.
    Started,
    /// A final response arrived while the sender still waited.
    Declined,
}

impl ContinueState {
    /// Decide once when preparing the upload.
    pub fn new(wait: bool) -> Self {
        if wait { Self::Waiting } else { Self::Open }
    }
    /// Whether this 100 releases a wait.
    pub fn continued(&mut self) -> bool {
        if *self != Self::Waiting {
            return false;
        }
        *self = Self::Continued;
        true
    }
    /// Record accepted bytes or final framing.
    pub fn started(&mut self) {
        if *self != Self::Declined {
            *self = Self::Started;
        }
    }
    /// Whether the final response declines an unstarted, uninvited upload.
    pub fn final_response(&mut self) -> bool {
        if *self == Self::Waiting {
            *self = Self::Declined;
        }
        *self == Self::Declined
    }
}

impl Announced {
    pub(crate) fn length(self) -> Option<u64> {
        match self {
            Self::Length(n) => Some(n),
            Self::Nothing | Self::Unmeasured => None,
        }
    }

    pub(crate) fn has_content(self) -> bool {
        !matches!(self, Self::Nothing | Self::Length(0))
    }
}

impl OutgoingBody {
    /// The length to write for a request, if any. An unknown length
    /// needs streaming framing on HTTP/1.1.
    ///
    /// # Errors
    /// CONNECT has no framing, and TRACE can carry no content.
    pub fn request_length(self, method: &crate::Method) -> Result<Option<u64>, crate::HttpRule> {
        Ok(self.request_framing(method.into())?.length())
    }

    fn request_framing(self, method: crate::method::Kind) -> Result<Announced, crate::HttpRule> {
        use crate::method::Kind;
        let announcement = match self {
            Self::Empty | Self::Full(0) if !method.announce_empty() => Announced::Nothing,
            Self::Empty => Announced::Length(0),
            Self::Full(n) | Self::Length(n) => Announced::Length(n),
            Self::Chunked => Announced::Unmeasured,
        };
        // RFC 9110 §§8.6, 9.3.6, 9.3.8. Never generate framing on
        // CONNECT, even an explicit zero. TRACE permits a known zero.
        if let Some(error) = method.content_refusal()
            && (announcement.has_content()
                || (method == Kind::Connect && announcement != Announced::Nothing))
        {
            return Err(error);
        }
        Ok(announcement)
    }

    pub(crate) fn announce_request(
        self,
        method: crate::method::Kind,
        expects: bool,
    ) -> Result<Announced, UsageError> {
        let announcement = self
            .request_framing(method)
            .map_err(|_refusal| UsageError::BodyNotAllowed)?;
        if expects && !announcement.has_content() {
            return Err(UsageError::InvalidState(
                crate::InvalidState::ContinueNeedsBody,
            ));
        }
        Ok(announcement)
    }
}

use crate::{
    HeaderValues, Headers, ListElements,
    forward::{HopByHop, end_to_end},
    headers::{find_header, header_values},
};

/// A checked response. A declared representation length can differ from
/// the body size, for example when the request method was HEAD.
#[derive(Clone, Copy)]
pub struct ResponseMessage<'a> {
    pub(crate) head: &'a [u8],
    pub(crate) fields: &'a [crate::FieldSpan],
    status: Status,
    kind: ResponseKind,
    content_length: Option<u64>,
    body: BodySize,
}
impl fmt::Debug for ResponseMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseMessage")
            .field("status", &self.status)
            .field("headers", &self.headers())
            .field("body", &self.body)
            .finish()
    }
}
impl<'a> ResponseMessage<'a> {
    pub(crate) fn new(
        head: &'a [u8],
        fields: &'a [crate::FieldSpan],
        status: Status,
        kind: ResponseKind,
        content_length: Option<u64>,
        body: BodySize,
    ) -> Self {
        Self {
            head,
            fields,
            status,
            kind,
            content_length,
            body,
        }
    }
    #[must_use]
    pub fn body_size(&self) -> BodySize {
        self.body
    }
    /// The status code (`100..=599`).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.status(), 200);
    /// ```
    #[must_use]
    pub fn status(&self) -> crate::Status {
        self.status
    }

    /// The semantics computed with the original request method.
    #[must_use]
    pub fn kind(&self) -> crate::status::ResponseKind {
        self.kind
    }

    /// All fields in arrival order.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: y\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.headers().count(), 2);
    /// ```
    #[must_use]
    pub fn headers(&self) -> Headers<'a> {
        Headers::new(self.head, self.fields)
    }

    /// The value of the first field named `name` (ASCII case-insensitive).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.header("content-type"), Some(&b"text/plain"[..]));
    /// ```
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&'a [u8]> {
        find_header(self.head, self.fields, name)
    }

    /// The first field as UTF-8, or `Ok(None)` when absent.
    ///
    /// # Errors
    /// Reports invalid UTF-8 in the first value, even if a later value is text.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.header_str("server"), Ok(Some("x")));
    /// ```
    pub fn header_str(&self, name: &str) -> Result<Option<&'a str>, std::str::Utf8Error> {
        crate::headers::header_text(self.header(name))
    }

    /// The values of every field named `name`, in arrival order. Each
    /// `Set-Cookie` is its own field (they are never comma-joined), so
    /// this is how a client reads all of them.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2; Path=/\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// let cookies: Vec<&[u8]> = resp.header_all("set-cookie").collect();
    /// assert_eq!(cookies, [&b"a=1"[..], &b"b=2; Path=/"[..]]);
    /// ```
    #[must_use]
    pub fn header_all<'n>(&self, name: &'n str) -> HeaderValues<'a, 'n> {
        header_values(self.head, self.fields, name)
    }

    /// The declared `Content-Length`, if the response has one, whatever the
    /// framing rules made of it (a `HEAD` response's length is reported
    /// here while [`body_size`](Self::body_size) is `Empty`). A successful
    /// `CONNECT` ignores the field entirely and returns `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{BodyFraming, ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::head("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.framing(), BodyFraming::None);
    /// assert_eq!(resp.content_length(), Some(1234));
    /// ```
    #[must_use]
    pub fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    /// The elements of a list field across every line with this name (see
    /// [`crate::RequestMessage::header_list`]).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nVary: accept\r\nVary: origin, cookie\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.header_list("vary").count(), 3);
    /// ```
    ///
    /// For `Connection` and `Proxy-Connection`, every comma starts another option, even after a stray quote.
    #[must_use]
    pub fn header_list<'n>(&self, name: &'n str) -> ListElements<'a, 'n> {
        self.header_all(name).elements()
    }

    /// Whether the status belongs to the informational class (1xx).
    /// This includes 101, which ends HTTP processing and is delivered as
    /// [`ClientEvent::Response`](crate::h1::ClientEvent::Response).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert!(!resp.is_informational());
    /// ```
    #[must_use]
    pub fn is_informational(&self) -> bool {
        self.status.is_informational()
    }

    /// The names that are hop-by-hop for this response, those its
    /// `Connection` fields list included.
    #[must_use]
    pub fn hop_by_hop(&self) -> HopByHop<'a> {
        HopByHop::new(self.header_list("connection"))
    }

    /// The fields a proxy forwards: every field except the hop-by-hop ones
    /// (as [`crate::RequestMessage::end_to_end_headers`]), in order.
    /// `content-length` is kept unless `Connection` lists it; the next hop's
    /// framing is the proxy's to write.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// let _ = conn.feed(b"HTTP/1.1 200 OK\r\nConnection: x-hop\r\nX-Hop: 1\r\nETag: \"7\"\r\nContent-Length: 0\r\n\r\n");
    /// let ClientEvent::Response(resp) = conn.poll()? else { panic!() };
    /// let names: Vec<&str> = resp.end_to_end_headers().map(|(name, _)| name).collect();
    /// assert_eq!(names, ["ETag", "Content-Length"]);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn end_to_end_headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + use<'a> {
        end_to_end(self.headers(), self.hop_by_hop())
    }
}

/// The size RFC 7541 and RFC 9113 count for each field on top of its name
/// and value.
pub const FIELD_OVERHEAD: usize = 32;

pub(crate) const fn field_size(name: usize, value: usize) -> usize {
    name.saturating_add(value).saturating_add(FIELD_OVERHEAD)
}

impl HeaderField<'_> {
    /// Bytes for this field in HTTP/1 including separator and line ending.
    #[must_use]
    pub fn line_len(&self) -> usize {
        crate::field_line::field_line_len(self.name, self.value)
    }

    /// The size RFC 9113 counts for this field: name, value, and 32.
    #[must_use]
    pub const fn size(&self) -> usize {
        field_size(self.name.len(), self.value.len())
    }
}
