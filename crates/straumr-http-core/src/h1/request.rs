//! The `Request` a client sends.
//!
//! As with [`Response`](crate::Response), the builder validates as it goes
//! and remembers the first problem instead of failing each call, so a
//! request can be built in one chained expression; the problem surfaces as
//! an error when the connection writes it.

use bytes::Bytes;
use std::fmt;

use super::RequestHead;
use crate::{
    BodySize, HeaderValues, ListElements, Method, UsageError,
    fields::check_request_field,
    grammar::{Offered, list_elements},
    headers::FieldLines,
    out::{Framing, OutBody},
    redact::Hidden,
    target::{CheckedTarget, check_target},
};

/// A raw Expect field can be forwarded without asking the engine to wait.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Continue {
    Absent,
    Header,
    Wait,
}

/// Accumulated across stored and borrowed lines, in wire order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestFacts {
    pub(crate) has_host: bool,
    pub(crate) expect: Continue,
}

impl RequestFacts {
    pub(crate) fn observe(
        &mut self,
        method: &Method,
        name: &str,
        value: &[u8],
        sensitive: bool,
    ) -> Result<(), crate::FieldRule> {
        self.has_host |= check_request_field(name, value, self.has_host)?;
        if method == Method::TRACE && crate::fields::trace_credential(name.as_bytes(), sensitive) {
            return Err(crate::FieldRule::TraceCredential);
        }
        if self.expect == Continue::Absent
            && crate::fields::expects_continue(name.as_bytes(), value)
        {
            self.expect = Continue::Header;
        }
        Ok(())
    }
}

impl RequestFacts {
    /// Borrowed fields, which `section` counts on from `offset`.
    pub(crate) fn observe_all(
        &mut self,
        method: &Method,
        fields: &[crate::HeaderField<'_>],
        section: crate::FieldSection,
        offset: usize,
    ) -> Result<(), UsageError> {
        for (index, field) in fields.iter().enumerate() {
            std::str::from_utf8(field.name)
                .map_err(|_| crate::FieldRule::InvalidHeaderName)
                .and_then(|name| self.observe(method, name, field.value, field.sensitive))
                .map_err(|rule| rule.at(section.field(offset + index)))?;
        }
        Ok(())
    }
}

/// A request for a [`ClientConn`](crate::h1::ClientConn) to send.
///
/// HTTP/1.1 requires a `Host` field; the connection refuses to send a
/// request without one. The request line always says HTTP/1.1.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::Request;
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
    method: Method,
    target: String,
    pub(crate) form: Option<crate::TargetForm>,
    fields: FieldLines,
    // Byte offsets keep the order of offers interspersed with application fields.
    pub(crate) offers: Vec<(usize, Offered)>,
    pub(crate) generated: u32,

    pub(crate) body: OutBody,
    pub(crate) close: bool,
    pub(crate) facts: RequestFacts,
    error: Option<UsageError>,
}

/// A request with additional fields borrowed until the head is written.
/// These bytes are copied only to the caller's output.
#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub(crate) request: &'a Request,
    pub(crate) fields: &'a [crate::HeaderField<'a>],
    pub(crate) generated: &'a [crate::HeaderField<'a>],
}
impl<'a> From<&'a Request> for Submission<'a> {
    fn from(request: &'a Request) -> Self {
        request.with_fields(&[], &[])
    }
}
impl Request {
    /// Append borrowed fields and driver-generated fields without retaining
    /// their values. Use a wiping output for credentials.
    pub fn with_fields<'a>(
        &'a self,
        fields: &'a [crate::HeaderField<'a>],
        generated: &'a [crate::HeaderField<'a>],
    ) -> Submission<'a> {
        Submission {
            request: self,
            fields,
            generated,
        }
    }

    /// A request with `method` and `target`, validated when it is sent:
    /// the method must be a token and the target must be in a form the
    /// method allows (`/path?query`, an absolute URI, `host:port` for
    /// `CONNECT`, or `*` for `OPTIONS`).
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::h1::Request::new("PURGE".parse().unwrap(), "/cache/a");
    /// assert_eq!(r.method(), "PURGE");
    /// ```
    #[must_use]
    pub fn new(method: Method, target: &str) -> Self {
        let checked = check_target(crate::method::Kind::from(&method), target.as_bytes());
        Self::from_target(
            method,
            target.into(),
            checked.ok().as_ref().map(CheckedTarget::form),
        )
    }

    /// Build an origin request with Host. The asterisk is reserved for OPTIONS.
    #[must_use]
    pub fn origin(
        method: Method,
        host: crate::grammar::WebAuthority<&str>,
        target: crate::OriginForm<'_>,
    ) -> Self {
        let text = target.as_str();
        let form = if method == Method::CONNECT {
            None
        } else if text == "*" {
            (method == Method::OPTIONS).then_some(crate::TargetForm::Asterisk)
        } else {
            Some(crate::TargetForm::Origin)
        };
        Self::from_target(method, text.into(), form).generated_header("host", host.as_str())
    }

    /// Build the proxy target and Host from the same checked authority.
    /// CONNECT requires authority form and a star is never a URI path.
    #[must_use]
    pub fn absolute(
        method: Method,
        scheme: crate::Scheme,
        host: crate::grammar::WebAuthority<&str>,
        target: crate::OriginForm<'_>,
    ) -> Self {
        let form = (method != Method::CONNECT && target.as_str() != "*")
            .then_some(crate::TargetForm::Absolute);
        let uri = format!("{}://{}{}", scheme.as_str(), host.as_str(), target.as_str());
        Self::from_target(method, uri, form).generated_header("host", host.as_str())
    }

    fn from_target(method: Method, target: String, form: Option<crate::TargetForm>) -> Self {
        let error = form.is_none().then_some(UsageError::InvalidTarget);
        Self {
            method,
            target,
            form,
            fields: FieldLines::default(),
            offers: Vec::new(),
            generated: 0,

            body: OutBody::Unbuffered(Framing::Empty),
            close: false,
            facts: RequestFacts {
                has_host: false,
                expect: Continue::Absent,
            },
            error,
        }
    }

    /// A CONNECT request with matching authority-form target and Host.
    pub fn connect(authority: crate::grammar::TunnelAuthority<&str>) -> Self {
        Self::new(Method::CONNECT, authority.as_str()).generated_header("Host", authority.as_str())
    }

    /// A `GET` request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::get("/").method(), "GET");
    /// ```
    #[must_use]
    pub fn get(target: &str) -> Self {
        Self::new(crate::Method::GET, target)
    }

    /// A `POST` request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::post("/").method(), "POST");
    /// ```
    #[must_use]
    pub fn post(target: &str) -> Self {
        Self::new(crate::Method::POST, target)
    }

    /// A `HEAD` request: its response carries headers and no body.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::head("/").method(), "HEAD");
    /// ```
    #[must_use]
    pub fn head(target: &str) -> Self {
        Self::new(crate::Method::HEAD, target)
    }

    /// A `PUT` request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::put("/files/a").method(), "PUT");
    /// ```
    #[must_use]
    pub fn put(target: &str) -> Self {
        Self::new(crate::Method::PUT, target)
    }

    /// A `DELETE` request.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::delete("/files/a").method(), "DELETE");
    /// ```
    #[must_use]
    pub fn delete(target: &str) -> Self {
        Self::new(crate::Method::DELETE, target)
    }

    /// An `OPTIONS` request; `*` asks about the server as a whole.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::options("*").target(), "*");
    /// ```
    #[must_use]
    pub fn options(target: &str) -> Self {
        Self::new(crate::Method::OPTIONS, target)
    }

    /// A request for an upstream server built from a received head, for a
    /// proxy: the same method and target, every field except the hop-by-hop
    /// ones (RFC 9110 section 7.6.1: `connection`, `keep-alive`,
    /// `proxy-connection`, `te`, `transfer-encoding`, `upgrade`, `trailer`,
    /// and any name the head's `Connection` lists; see
    /// [`HopByHop`](crate::HopByHop)) in their original order,
    /// except `content-length`, which the connection derives again from
    /// the body mode of the head's framing: a chunked body stays
    /// chunked, a length stays that length (stream it with
    /// [`ClientConn::send_body`](crate::h1::ClientConn::send_body)). The
    /// connection writes its own framing and connection fields.
    ///
    /// The target is copied as received: an absolute-form target (a request
    /// to a proxy) stays absolute, which an origin server also accepts (RFC
    /// 9112 section 3.2.2); rewrite it with [`Request::new`] if the upstream
    /// wants origin form. `host` is not copied: it is written from
    /// [`crate::RequestMessage::host`](crate::RequestMessage::host), the authority this
    /// proxy read. Absolute-form targets (RFC 9112 section 3.2.2) and
    /// `CONNECT` supply their own authority. Other requests use the `Host`
    /// field. Add `via` and forwarding fields with
    /// [`header`](Self::header); requests are re-serialized, never passed
    /// through as raw bytes.
    ///
    /// `proxy-authorization` is dropped: it is this proxy's credential (RFC
    /// 9110 section 11.7.2). A proxy chain that relays it on purpose adds it
    /// back with [`header`](Self::header).
    ///
    /// A `100-continue` that means nothing is dropped as well: on a request
    /// without content, where some clients send one and RFC 9110 section
    /// 10.1.1 lets no client pass it on, and on an HTTP/1.0 request, whose
    /// expectation a server has to ignore. Any other expectation is kept.
    ///
    /// Every name the client lists in `Connection` is dropped, as RFC 9110
    /// section 7.6.1 requires, including end-to-end names such as
    /// `authorization` or `x-forwarded-for`: a client can strip fields a
    /// proxy relies on this way. Check
    /// [`hop_by_hop`](crate::RequestMessage::hop_by_hop) first if the next hop
    /// must see one of them. The options are read once, as for
    /// [`crate::RequestMessage::end_to_end_headers`](crate::RequestMessage::end_to_end_headers).
    ///
    /// # Errors
    ///
    /// Recorded and returned by
    /// [`ClientConn::send_request`](crate::h1::ClientConn::send_request):
    /// [`UsageError::InvalidState`] for an upgrade request (the upgrade is
    /// hop-by-hop; a proxy tunnels it instead), and the builder errors of
    /// [`Request::new`] and [`Request::header`] (for example a missing or
    /// second `host` surfaces at send, and so do the credentials of a
    /// `TRACE`). A CONNECT with a body is refused
    /// by the parser before it can be forwarded.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, Request, ServerConn, ServerEvent};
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
    /// # Ok::<(), std::io::Error>(())
    /// ```
    ///
    /// ```
    /// use straumr_http_core::h1::{Request, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"CONNECT app:443 HTTP/1.1\r\nHost: other:443\r\n\r\n");
    /// let ServerEvent::Request(head) = conn.poll()? else { unreachable!() };
    /// let request = Request::forward_from(&head);
    /// assert_eq!(request.header_value("host"), Some(&b"app:443"[..]));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn forward_from(head: &RequestHead<'_>) -> Self {
        let mut request = Self::new(head.method(), head.target());
        if head.is_upgrade() {
            if request.error.is_none() {
                request.error = Some(UsageError::InvalidState(
                    crate::InvalidState::UpgradeNotForwardable,
                ));
            }
            return request;
        }
        request.forward_message(head, None)
    }

    /// Only translation to HTTP/1 combines cookie crumbs. A received
    /// HTTP/1 field stays in place, including any repeated Cookie field.
    pub(crate) fn forward_message(
        self,
        head: &crate::RequestMessage<'_>,
        cookies: Option<Vec<u8>>,
    ) -> Self {
        let mut request = self;
        if let Some(host) = head.host() {
            request = request.generated_header("host", host);
        }
        let hop = head.hop_by_hop();
        for (name, value) in head.headers() {
            if !hop.forward_request_field(name)
                || (cookies.is_some() && name.eq_ignore_ascii_case("cookie"))
            {
                continue;
            }
            if !head.expects_continue() && crate::fields::expects_continue(name.as_bytes(), value) {
                // The server side ignored it, so nobody may act on it now.
                // Extra spaces between compact list members can put the
                // forwarded line over the same limit it just passed.
                let others = list_elements(value).filter(|e| !crate::fields::is_continue(e));
                let padded = others.clone().map(|e| e.len() + 2).sum::<usize>();
                let separator: &[u8] = if padded <= value.len() + 2 {
                    b", "
                } else {
                    b","
                };
                let mut kept = Vec::new();
                for element in others {
                    if !kept.is_empty() {
                        kept.extend_from_slice(separator);
                    }
                    kept.extend_from_slice(element);
                }
                if !kept.is_empty() {
                    request = request.header(name, kept);
                }
            } else {
                request = request.header(name, value);
            }
        }
        if let Some(value) = cookies {
            request = request.header("cookie", value);
        }
        match head.body_size() {
            BodySize::Unmeasured => request.chunked(),
            BodySize::Length(n) => request.content_length(n.get()),
            BodySize::Empty => request,
        }
    }

    /// Adds a header field, validated as for [`crate::Response::header`].
    /// TE requires a Connection option the serializer does not emit.
    /// TRACE refuses a sensitive [`http::HeaderValue`] or a field whose name
    /// says that it carries credentials. Pass the value with its mark intact, see
    /// [`trace_credential`](crate::fields::trace_credential). Leave out any other
    /// sensitive fields too (RFC 9110 section 9.3.8).
    /// A second `host`, or a `host` value
    /// that is not `host[:port]`, is refused with [`crate::FieldRule::InvalidHost`].
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::h1::Request::get("/").header("host", "a").header("accept", "*/*");
    /// assert_eq!(r.header_value("accept"), Some(&b"*/*"[..]));
    /// ```
    #[must_use]
    pub fn header(self, name: &str, value: impl crate::HeaderInput) -> Self {
        let section = self.section();
        self.add_field(section, name, value)
    }

    pub(crate) fn section(&self) -> crate::FieldSection {
        if self.method == Method::CONNECT {
            crate::FieldSection::Connect
        } else {
            crate::FieldSection::Request
        }
    }

    pub(crate) fn field_count(&self) -> usize {
        (self.fields.count() - self.generated) as usize
    }
    /// Add a driver-generated field. These fields are numbered separately
    /// from application fields and undergo the same validation.
    #[must_use]
    pub fn generated_header(self, name: &str, value: impl crate::HeaderInput) -> Self {
        self.add_field(crate::FieldSection::Generated, name, value)
    }

    fn add_field(
        mut self,
        section: crate::FieldSection,
        name: &str,
        input: impl crate::HeaderInput,
    ) -> Self {
        if self.error.is_none() {
            let value = input.as_ref();
            let fault = self
                .facts
                .observe(&self.method, name, value, input.is_sensitive())
                .and_then(|()| self.fields.push(name, value))
                .err();
            let generated = section == crate::FieldSection::Generated;
            if let Some(error) = fault {
                let index = if generated {
                    self.generated
                } else {
                    self.fields.count() - self.generated
                };
                self.error = Some(error.at(section.field(index as usize)));
            } else if generated {
                self.generated += 1;
            }
        }
        self
    }

    /// Check the sticky construction error before dispatch. The connection
    /// checks admission and message framing when the message is sent.
    ///
    /// # Errors
    /// Returns the first failed operation, including its original field position.
    pub fn validate(&self) -> Result<(), UsageError> {
        self.error().map_or(Ok(()), Err)
    }

    /// Sets the whole body, sent with `content-length`. It takes what
    /// [`Response::body`](crate::Response::body) takes.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::h1::Request::post("/").body(&b"x=1"[..]);
    /// assert_eq!(r.body_bytes(), Some(&b"x=1"[..]));
    /// ```
    #[must_use]
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = OutBody::Full(body.into());
        self
    }

    /// Streams the body with chunked encoding through
    /// [`ClientConn::send_body`](crate::h1::ClientConn::send_body) and
    /// [`ClientConn::end_body`](crate::h1::ClientConn::end_body).
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::post("/").chunked().body_bytes(), None);
    /// ```
    #[must_use]
    pub fn chunked(mut self) -> Self {
        self.body = OutBody::Unbuffered(Framing::Chunked);
        self
    }

    /// Streams a body of exactly `len` bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::post("/").content_length(4).body_bytes(), None);
    /// ```
    #[must_use]
    pub fn content_length(mut self, len: u64) -> Self {
        self.body = OutBody::Unbuffered(Framing::Length(len));
        self
    }

    /// Asks the server to close the connection after its response.
    ///
    /// # Examples
    ///
    /// ```
    /// let _ = straumr_http_core::h1::Request::get("/").header("host", "a").close();
    /// ```
    #[must_use]
    pub fn close(mut self) -> Self {
        self.close = true;
        self
    }

    /// Sends `expect: 100-continue` and holds the body back until the
    /// server agrees (RFC 9110 section 10.1.1): for large uploads the
    /// server may refuse from the head alone. The body must be streamed
    /// (a positive [`content_length`](Self::content_length) or
    /// [`chunked`](Self::chunked)); send it with
    /// [`ClientConn::send_body`](crate::h1::ClientConn::send_body) after
    /// [`ClientEvent::Continue`](crate::h1::ClientEvent::Continue), or after a
    /// wait of your choosing. A final status instead means the server does
    /// not want the body: it must not be sent, and the connection closes
    /// after the response.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{UsageError, h1::{ClientConn, ClientEvent, Request}};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// let upload = Request::put("/f").header("host", "a").content_length(9).expect_continue();
    /// let token = conn.send_request(&upload, &mut out)?.unwrap();
    /// assert!(out.ends_with(b"expect: 100-continue\r\ncontent-length: 9\r\n\r\n"));
    /// let _ = conn.feed(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
    /// assert!(matches!(conn.poll()?, ClientEvent::Response(r) if r.status() == 413));
    /// assert!(matches!(conn.send_body(token, b"too large", &mut out), Err(UsageError::InvalidState(_))));
    /// assert!(matches!(conn.poll()?, ClientEvent::ResponseEnd));
    /// assert!(matches!(conn.poll()?, ClientEvent::Closed));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn expect_continue(mut self) -> Self {
        if self.facts.expect == Continue::Absent {
            self = self.header("expect", crate::fields::CONTINUE_EXPECTATION);
        }
        self.facts.expect = Continue::Wait;
        self
    }

    /// Asks to switch the connection to `protocol` (writes
    /// `connection: upgrade` and `upgrade: <protocol>`). A `101` answer
    /// hands the connection over; see
    /// [`ClientEvent::Upgraded`](crate::h1::ClientEvent::Upgraded).
    ///
    /// `protocol` is a token or a `name/version` product token; anything
    /// else is refused with [`UsageError::InvalidProtocol`]. `h2c` is
    /// refused with [`UsageError::DeprecatedProtocol`]: RFC 9113 section 3.1
    /// deprecates the HTTP/2 upgrade.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{UsageError, h1::{ClientConn, Request}};
    ///
    /// let r = Request::get("/rpc").header("host", "a").upgrade("websocket");
    /// assert_eq!(r.upgrade_protocols().next(), Some("websocket"));
    ///
    /// let h2c = Request::get("/").header("host", "a").upgrade("h2c");
    /// assert_eq!(
    ///     ClientConn::new().send_request(&h2c, &mut Vec::new()),
    ///     Err(UsageError::DeprecatedProtocol)
    /// );
    /// ```
    #[must_use]
    pub fn upgrade(mut self, protocol: &str) -> Self {
        if self.error.is_none() {
            match Offered::new(protocol) {
                Ok(offer) => self.offers.push((self.fields.bytes.len(), offer)),
                Err(e) => self.error = Some(e),
            }
        }
        self
    }
    /// The upgrade products in offer order, separate from application fields.
    pub fn upgrade_protocols(&self) -> impl Iterator<Item = &str> {
        self.offers.iter().map(|(_, offer)| offer.text())
    }

    /// The method text.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::new(straumr_http_core::Method::OPTIONS, "*").method(), "OPTIONS");
    /// ```
    #[must_use]
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The request target.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::Request::get("/a?b").target(), "/a?b");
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
    /// assert_eq!(straumr_http_core::h1::Request::get("/").body_bytes(), Some(&[][..]));
    /// ```
    #[must_use]
    pub fn body_bytes(&self) -> Option<&[u8]> {
        self.body.bytes()
    }

    /// The value of the first header named `name` added to this request.
    ///
    /// # Examples
    ///
    /// ```
    /// let r = straumr_http_core::h1::Request::get("/").header("host", "a");
    /// assert_eq!(r.header_value("HOST"), Some(&b"a"[..]));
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

    pub(crate) fn error(&self) -> Option<UsageError> {
        self.error
    }

    pub(crate) fn fields(&self) -> &[u8] {
        &self.fields.bytes
    }
}

/// Shows the method, the names of the fields, and the lengths of the target,
/// the values and the body.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &crate::redact::Method(&self.method))
            .field("target", &Hidden(self.target.as_bytes()))
            .field("fields", &self.fields)
            .field("body", &self.body)
            .field("error", &self.error)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_checks_sensitive_values_before_writing_any_bytes() {
        use crate::{FieldSection, h1::ClientConn};
        let trace = Request::new(Method::TRACE, "/").header("host", "a");
        let mut value = http::HeaderValue::from_static("private");
        assert_eq!(trace.clone().header("x-ref", &value).validate(), Ok(()));
        value.set_sensitive(true);
        assert_eq!(Request::get("/").header("x-ref", &value).validate(), Ok(()));
        for (request, section, index) in [
            (
                trace.clone().header("x-ref", &value),
                FieldSection::Request,
                1,
            ),
            (
                trace.generated_header("x-ref", value),
                FieldSection::Generated,
                0,
            ),
        ] {
            let mut out = Vec::new();
            assert_eq!(
                ClientConn::new().send_request(&request, &mut out),
                Err(crate::FieldRule::TraceCredential.at(section.field(index)))
            );
            assert!(out.is_empty());
        }
    }

    #[test]
    fn borrowed_proxy_authorization_obeys_generated_field_checks() {
        use crate::h1::ClientConn;
        let name = crate::fields::PROXY_AUTHORIZATION;
        for (method, value) in [(Method::TRACE, "secret"), (Method::GET, "bad\r\nvalue")] {
            let request = Request::new(method, "http://a/").generated_header("host", "a");
            let expected = request
                .clone()
                .generated_header(name, value)
                .validate()
                .unwrap_err();
            let mut out = Vec::new();
            let result = ClientConn::new().send_request(
                request.with_fields(
                    &[],
                    &[crate::HeaderField::sensitive(
                        name.as_bytes(),
                        value.as_bytes(),
                    )],
                ),
                &mut out,
            );
            assert_eq!(result, Err(expected));
            assert!(out.is_empty());
        }
        let request = Request::post("http://a/")
            .header("host", "a")
            .body(b"abc".to_vec());
        let mut out = Vec::new();
        ClientConn::new()
            .send_request(
                request.with_fields(
                    &[],
                    &[crate::HeaderField::sensitive(
                        name.as_bytes(),
                        b"Basic dTpw",
                    )],
                ),
                &mut out,
            )
            .unwrap();
        assert!(out.ends_with(b"proxy-authorization: Basic dTpw\r\n\r\nabc"));
    }

    #[test]
    fn forwarding_does_not_expand_compact_expectations() {
        use crate::{
            Limits,
            h1::{ClientConn, ServerConn, ServerEvent},
        };

        let compact = "a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p";
        for prefix in ["", "100-continue,"] {
            let line = format!("Expect: {prefix}{compact}\r\n");
            let limits = Limits::new()
                .try_with_max_field_line(crate::ByteCount(line.len()))
                .unwrap();
            let wire = format!("GET / HTTP/1.1\r\nHost: a\r\n{line}\r\n");
            let mut downstream = ServerConn::with_limits(limits);
            assert_eq!(downstream.feed(wire.as_bytes()), wire.len());
            let ServerEvent::Request(head) = downstream.poll().unwrap() else {
                panic!()
            };
            let mut out = Vec::new();
            let request = Request::forward_from(&head);
            assert_eq!(ClientConn::new().send_request(&request, &mut out), Ok(None));
            let mut upstream = ServerConn::with_limits(limits);
            assert_eq!(upstream.feed(&out), out.len());
            let ServerEvent::Request(head) = upstream.poll().unwrap() else {
                panic!()
            };
            assert_eq!(head.header("expect"), Some(compact.as_bytes()));
        }
    }

    #[test]
    fn rejected_field_survives_dispatch_without_its_value() {
        let request = Request::get("/").header("host", "a").header("x", " secret");
        let mut out = Vec::new();
        let error = crate::h1::ClientConn::new()
            .send_request(&request, &mut out)
            .unwrap_err();
        assert_eq!(request.validate(), Err(error));
        assert!(matches!(
            error,
            UsageError::Field(crate::FieldFailure {
                position: crate::FieldPosition {
                    section: crate::FieldSection::Request,
                    index: 1
                },
                ..
            })
        ));
        assert_eq!(
            std::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<crate::FieldRule>(),
            Some(&crate::FieldRule::InvalidHeaderValue)
        );
        assert!(!format!("{error:?} {error}").contains("secret"));
        assert!(out.is_empty());
    }
    #[test]
    fn checked_targets_bind_host_and_keep_query() {
        let host = crate::grammar::WebAuthority::parse("[::1]:444").unwrap();
        let path = crate::OriginForm::parse("//a?x=%23").unwrap();
        let star = crate::OriginForm::parse("*").unwrap();
        let absolute =
            |method, target| Request::absolute(method, crate::Scheme::Https, host, target);
        let proxy = absolute(Method::GET, path);
        assert_eq!(proxy.target(), "https://[::1]:444//a?x=%23");
        assert_eq!(proxy.header_value("host"), Some(&b"[::1]:444"[..]));
        assert_eq!(
            Request::origin(Method::GET, host, path).target(),
            path.as_str()
        );
        assert!(
            Request::origin(Method::OPTIONS, host, star)
                .validate()
                .is_ok()
        );
        for bad in [
            absolute(Method::CONNECT, path),
            absolute(Method::OPTIONS, star),
            Request::origin(Method::GET, host, star),
            Request::origin(Method::CONNECT, host, path),
        ] {
            assert_eq!(bad.validate(), Err(UsageError::InvalidTarget));
        }
    }

    #[test]
    fn test_request_validates_method_target_and_host() {
        assert!(Method::from_bytes(b"G T").is_err());
        assert_eq!(
            Request::get("no-slash").error(),
            Some(UsageError::InvalidTarget)
        );
        assert_eq!(
            Request::get("/")
                .header("host", "a")
                .header("Host", "b")
                .error(),
            Some(crate::FieldRule::DuplicateHost.at(crate::FieldSection::Request.field(1)))
        );
        assert_eq!(
            Request::get("/").header("host", "a b").error(),
            Some(crate::FieldRule::InvalidHost.at(crate::FieldSection::Request.field(0)))
        );
        assert!(Request::get("/").header("host", "a").facts.has_host);
        assert_eq!(
            Request::get("/").upgrade("a b").error(),
            Some(UsageError::InvalidProtocol)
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
        assert_eq!(Request::put("*").error(), Some(UsageError::InvalidTarget));
        assert_eq!(Request::head("/").method(), &Method::HEAD);
    }

    #[test]
    fn test_upgrade_refuses_h2c_and_takes_product_tokens() {
        assert_eq!(
            Request::get("/").upgrade("h2c").error(),
            Some(UsageError::DeprecatedProtocol)
        );
        let request = Request::get("/").upgrade("websocket/13");
        assert_eq!(request.error(), None);
        assert_eq!(request.upgrade_protocols().next(), Some("websocket/13"));
        assert!(request.fields().is_empty());
    }
}
