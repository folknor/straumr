//! A checked request, whichever protocol it came with.

use crate::{
    BodySize, FieldSpan, HeaderValues, Headers, HttpRule, Limits, ListElements, Method, Span,
    TargetForm,
    facts::{Message, Transfer, scan_fields},
    fields::Expectations,
    grammar::is_host_value,
    headers::{IndexedHead, find_header, header_values},
    redact::Hidden,
    target::Destination,
};
use std::fmt;

/// Control values in a structured field section.
pub(crate) struct Controls {
    pub(crate) method: Span,
    pub(crate) target: Span,
    pub(crate) authority: Option<Span>,
    pub(crate) unmeasured: bool,
    pub(crate) extended: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestData {
    destination: Destination,
    pub(crate) body: BodySize,
    pub(crate) content_length: Option<u64>,
    pub(crate) expect_continue: bool,
    pub(crate) unknown_expectation: bool,
    pub(crate) host: Option<Span>,
}
impl std::ops::Deref for RequestData {
    type Target = Destination;
    fn deref(&self) -> &Self::Target {
        &self.destination
    }
}
impl RequestData {
    pub(crate) fn structured(
        controls: &Controls,
        block: &IndexedHead,
        limits: &Limits,
    ) -> Result<Self, HttpRule> {
        let bytes = &block.bytes;
        let destination = Destination::check(
            bytes,
            controls.method,
            Destination::method(controls.method.of(bytes))?,
            controls.target,
            controls.extended,
        )?;
        let facts = scan_fields(bytes, &block.fields, Message::Request)?;
        if facts.transfer != Transfer::Absent {
            return Err(HttpRule::InvalidTransferEncoding);
        }
        let host = controls.authority.ok_or(HttpRule::MissingHost)?;
        facts.host.checked(bytes)?;
        if !is_host_value(host.of(bytes)) {
            return Err(HttpRule::InvalidHost);
        }
        let body = match facts.content_length {
            Some(n) => BodySize::known(n),
            None if controls.unmeasured => BodySize::Unmeasured,
            None => BodySize::Empty,
        };
        facts.check_content(destination.method, body != BodySize::Empty)?;
        if facts
            .content_length
            .is_some_and(|n| n > limits.max_body().0)
        {
            return Err(limits.max_body().exceeded());
        }
        Ok(Self::new(
            destination,
            Some(host),
            body,
            facts.content_length,
            &facts.expectations,
        ))
    }

    pub(crate) fn new(
        destination: Destination,
        host: Option<Span>,
        body: BodySize,
        content_length: Option<u64>,
        expectations: &Expectations,
    ) -> Self {
        Self {
            destination,
            host,
            body,
            content_length,
            expect_continue: expectations.continue_requested && body != BodySize::Empty,
            unknown_expectation: expectations.other,
        }
    }
}

/// A checked request, borrowing the method, target and fields in their
/// original order. Transport details stay with the receiving connection.
#[derive(Clone, Copy)]
pub struct RequestMessage<'a> {
    pub(crate) head: &'a [u8],
    pub(crate) fields: &'a [FieldSpan],
    info: &'a RequestData,
}

impl<'a> RequestMessage<'a> {
    /// Whether this hop advertised trailer support with a bare `trailers`
    /// member of `TE`. Optional response trailers can still be sent without
    /// that signal. An intermediary may discard them.
    #[must_use]
    pub fn declares_trailers(&self) -> bool {
        self.header_list("te")
            .any(|member| member.eq_ignore_ascii_case(b"trailers"))
    }

    pub(crate) const fn new(
        head: &'a [u8],
        fields: &'a [FieldSpan],
        info: &'a RequestData,
    ) -> Self {
        Self { head, fields, info }
    }
    #[must_use]
    pub fn body_size(&self) -> BodySize {
        self.info.body
    }
    /// The method as an owned value. Use [`method_str`](Self::method_str)
    /// to borrow the token without copying it.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{Method, h1::{ServerConn, ServerEvent}};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"DELETE /x HTTP/1.1\r\nHost: a\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.method(), Method::DELETE);
    /// ```
    #[must_use]
    pub fn method(&self) -> Method {
        Method::from_bytes(self.info.method_span.of(self.head)).expect("validated method token")
    }

    /// The method exactly as received.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{Method, h1::{ServerConn, ServerEvent}};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"PROPFIND /x HTTP/1.1\r\nHost: a\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.method(), "PROPFIND");
    /// assert_eq!(req.method_str(), "PROPFIND");
    /// ```
    #[must_use]
    pub fn method_str(&self) -> &'a str {
        self.info.method_span.text(self.head)
    }

    /// The request target exactly as received (origin form `/path?query`,
    /// absolute form, authority form for `CONNECT`, or `*`).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /a%20b?x=1 HTTP/1.1\r\nHost: a\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.target(), "/a%20b?x=1");
    /// ```
    #[must_use]
    pub fn target(&self) -> &'a str {
        self.info.target.text(self.head)
    }

    /// Which of the four RFC 9112 section 3.2 forms the target uses.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{TargetForm, h1::{ServerConn, ServerEvent}};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET http://a.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.target_form(), TargetForm::Absolute);
    /// ```
    #[must_use]
    pub fn target_form(&self) -> TargetForm {
        self.info.form()
    }

    /// The path: the target up to (not including) the first `?`, with
    /// percent-encoding left as received.
    ///
    /// For an absolute-form target (`http://host/p?q`) this is the path
    /// after the authority (`/p`), and `/` when that path is empty, so a
    /// router sees the same path whichever form the client used. For `*`
    /// and for `CONNECT`'s authority form it is the whole target.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /files/a.txt?v=2 HTTP/1.1\r\nHost: a\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.path(), "/files/a.txt");
    ///
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET http://a/files/b.txt HTTP/1.1\r\nHost: a\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.path(), "/files/b.txt");
    /// ```
    #[must_use]
    pub fn path(&self) -> &'a str {
        let origin = self.origin();
        let path = origin.split_once('?').map_or(origin, |(p, _)| p);
        if path.is_empty() && self.info.authority().is_some() {
            // RFC 9110 section 4.2.3: an empty path in an http URI is "/".
            "/"
        } else {
            path
        }
    }

    /// The query after the first `?`, if there is one.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.query(), None);
    /// ```
    #[must_use]
    pub fn query(&self) -> Option<&'a str> {
        self.origin().split_once('?').map(|(_, q)| q)
    }

    /// The path-and-query part of the target.
    fn origin(&self) -> &'a str {
        self.info.origin().text(self.head)
    }

    /// All fields in arrival order.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /x HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.headers().len(), 2);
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
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /x HTTP/1.1\r\nHost: a\r\nAccept:  text/html \r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.header("accept"), Some(&b"text/html"[..]));
    /// assert_eq!(req.header("cookie"), None);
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
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /x HTTP/1.1\r\nHost: a\r\nX: \xff\r\nX: text\r\nEmpty:\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.header_str("host"), Ok(Some("a")));
    /// assert!(req.header_str("x").is_err());
    /// assert_eq!(req.header_str("empty"), Ok(Some("")));
    /// assert_eq!(req.header_str("absent"), Ok(None));
    /// ```
    pub fn header_str(&self, name: &str) -> Result<Option<&'a str>, std::str::Utf8Error> {
        crate::headers::header_text(self.header(name))
    }

    /// The values of every field named `name` (ASCII case-insensitive), in
    /// arrival order: for fields that may be repeated, such as `via`,
    /// `forwarded`, or `cookie` from clients that send one line per cookie.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /x HTTP/1.1\r\nHost: a\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let cookies: Vec<&[u8]> = req.header_all("cookie").collect();
    /// assert_eq!(cookies, [&b"a=1"[..], &b"b=2"[..]]);
    /// assert_eq!(req.header_all("accept").count(), 0);
    ///
    /// // The values borrow the head, not the name.
    /// let first = {
    ///     let name = String::from("COOKIE");
    ///     req.header_all(&name).next()
    /// };
    /// assert_eq!(first, Some(&b"a=1"[..]));
    /// ```
    #[must_use]
    pub fn header_all<'n>(&self, name: &'n str) -> HeaderValues<'a, 'n> {
        header_values(self.head, self.fields, name)
    }

    /// The declared `Content-Length`, if the request has one. Unlike
    /// [`framing`](crate::h1::RequestHead::framing), which reports `Content-Length: 0` as
    /// [`BodyFraming::None`](crate::h1::BodyFraming::None), this tells `Some(0)` from an absent field.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{BodyFraming, ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.framing(), BodyFraming::None);
    /// assert_eq!(req.content_length(), Some(0));
    /// ```
    #[must_use]
    pub fn content_length(&self) -> Option<u64> {
        self.info.content_length
    }

    /// The authority the request is for (`host [":" port]`), if known.
    ///
    /// Use the request target for absolute-form requests and CONNECT, and
    /// otherwise the supplied authority or Host field. The raw field stays available through
    /// `header("host")`. HTTP/1.1 requests always carry a valid `Host`;
    /// HTTP/1.0 requests may not, and an empty `Host` (a target with no
    /// authority) is reported as `Some("")`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /x HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.host(), Some("127.0.0.1:8080"));
    ///
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET http://a.test/x HTTP/1.1\r\nHost: b.test\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.host(), Some("a.test"));
    /// assert_eq!(req.header("host"), Some(&b"b.test"[..]));
    /// ```
    #[must_use]
    pub fn host(&self) -> Option<&'a str> {
        self.info
            .authority()
            .or(self.info.host)
            .and_then(|s| std::str::from_utf8(s.of(self.head)).ok())
    }

    /// The effective [`Authority`](crate::Authority), which can be forwarded
    /// even with an empty port. For an endpoint to connect to, see
    /// [`WebAuthority`](crate::grammar::WebAuthority).
    pub fn authority(&self) -> Option<crate::Authority<'a>> {
        crate::Authority::parse(self.host()?)
    }

    /// Whether the client sent `Expect: 100-continue` and is waiting for a
    /// `100 Continue` before sending the body. A request with no body or using
    /// HTTP/1.0 ignores the expectation (RFC 9110 section 10.1.1).
    ///
    /// Answer it before reading the body: either
    /// [`ServerConn::send_continue`](crate::h1::ServerConn::send_continue), or a
    /// final response straight away (which closes the connection afterwards,
    /// since the body was not read). The blocking `Server` sends
    /// `100 Continue` itself.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"PUT /f HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert!(req.expects_continue());
    /// ```
    #[must_use]
    pub fn expects_continue(&self) -> bool {
        self.info.expect_continue
    }

    /// Whether the request carries an expectation other than
    /// `100-continue` (any `Expect` list element, any HTTP version), which
    /// a server may answer with `417 Expectation Failed` (RFC 9110 section
    /// 10.1.1). The core never answers it by itself; the blocking server
    /// does. The expectation never changes how the body is framed.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"PUT /f HTTP/1.1\r\nHost: a\r\nExpect: 100-continue, x-fast\r\nContent-Length: 1\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert!(req.expects_continue());
    /// assert!(req.has_unknown_expectation());
    /// ```
    #[must_use]
    pub fn has_unknown_expectation(&self) -> bool {
        self.info.unknown_expectation
    }

    /// The options the request's `Connection` field lists, across every
    /// `Connection` line, in order (`close`, `keep-alive`, `upgrade`, and the
    /// names of fields that are hop-by-hop for this message). Compare them
    /// ASCII case-insensitively. A proxy asks
    /// [`hop_by_hop`](Self::hop_by_hop) instead.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, X-Trace\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let options: Vec<&[u8]> = req.connection_options().collect();
    /// assert_eq!(options, [&b"keep-alive"[..], b"X-Trace"]);
    /// ```
    #[must_use]
    pub fn connection_options(&self) -> ListElements<'a, 'static> {
        self.header_list("connection")
    }

    /// The elements of a comma-separated list field (`#rule`, RFC 9110
    /// section 5.6.1) across every line with this name, in order, trimmed
    /// of whitespace, empty elements skipped. A comma inside a quoted
    /// string does not split an element.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nAccept: text/html, ,\r\nAccept: x/y;q=\"0.5,1\"\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let accept: Vec<&[u8]> = req.header_list("accept").collect();
    /// assert_eq!(accept, [&b"text/html"[..], b"x/y;q=\"0.5,1\""]);
    /// ```
    ///
    /// For `Connection` and `Proxy-Connection`, every comma starts another option, even after a stray quote.
    #[must_use]
    pub fn header_list<'n>(&self, name: &'n str) -> ListElements<'a, 'n> {
        self.header_all(name).elements()
    }
}
impl fmt::Debug for RequestMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestMessage")
            .field("method", &crate::redact::Name(self.method_str().as_bytes()))
            .field("target", &Hidden(self.target().as_bytes()))
            .field("headers", &self.headers())
            .field("body", &self.body_size())
            .finish()
    }
}
