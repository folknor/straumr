//! Borrowed response views and stateless parsing.
use super::{
    interpret::{ResponseInfo, interpret_response},
    parts,
    scanner::{Field, HeadKind, LineScan, Scan, SliceSink},
};
use crate::{
    BodyFraming, FieldSpan, HeaderValues, Headers, Limits, ListElements, Method, ParseError,
    PeerError, Persistence, Span, Version,
    forward::{HopByHop, end_to_end},
    headers::{FieldBlock, find_header, header_values},
    raw::{Parsed, RawHead, StartLine},
};
use std::fmt;

/// Which HTTP/1 request a response answers. Stateless parsing reports
/// a protocol switch indicated on the wire. Only a live exchange can
/// authorize it against the offers and upload progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseContext {
    pub(crate) method: crate::method::Kind,
    route: Route,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Direct,
    AbsoluteProxy,
    Connect,
}
impl ResponseContext {
    /// Context for an absolute-form request through a proxy.
    #[must_use]
    pub fn proxy(method: Method) -> Self {
        Self::new(method.into(), true)
    }
    pub(crate) fn new(method: crate::method::Kind, proxy: bool) -> Self {
        let route = if method == crate::method::Kind::Connect {
            Route::Connect
        } else if proxy {
            Route::AbsoluteProxy
        } else {
            Route::Direct
        };
        Self { method, route }
    }
    pub(crate) fn via_proxy(self) -> bool {
        self.route != Route::Direct
    }
}
impl From<Method> for ResponseContext {
    fn from(method: Method) -> Self {
        Self::new(method.into(), false)
    }
}

/// A parsed response head, borrowed from the client connection's buffer.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ClientConn, ClientEvent, Request};
///
/// let mut conn = ClientConn::new();
/// let mut out = Vec::new();
/// conn.send_request(&Request::get("/").header("host", "a"), &mut out).unwrap();
/// let _ = conn.feed(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
/// let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
/// assert_eq!(resp.status(), 404);
/// assert_eq!(resp.reason(), "Not Found");
/// ```
#[derive(Clone, Copy)]
pub struct ResponseHead<'a> {
    head: &'a [u8],
    fields: &'a [Field],
    info: &'a ResponseInfo,
}

impl<'a> ResponseHead<'a> {
    pub(crate) const fn new(head: &'a [u8], fields: &'a [Field], info: &'a ResponseInfo) -> Self {
        Self { head, fields, info }
    }

    /// As [`crate::RequestHead::parts`], for a response.
    pub(crate) const fn parts(&self) -> (&'a [u8], &'a [Field], &'a ResponseInfo) {
        (self.head, self.fields, self.info)
    }

    /// The status code (`100..=599`).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.status(), 200);
    /// ```
    #[must_use]
    pub fn status(&self) -> crate::Status {
        self.info.status
    }

    /// The reason phrase, if it is UTF-8 (it carries no meaning; RFC 9112
    /// tells clients to ignore it). Empty for a status line without one,
    /// including `HTTP/1.1 200` with no space after the code.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.reason(), "");
    /// ```
    #[must_use]
    pub fn reason(&self) -> &'a str {
        std::str::from_utf8(self.info.reason.get(self.head)).unwrap_or("")
    }

    /// The protocol version.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request, Version};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.0 200 OK\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.version(), Version::Http10);
    /// ```
    #[must_use]
    pub fn version(&self) -> Version {
        self.info.version
    }

    /// All fields in arrival order.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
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
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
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
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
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
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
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
    /// here while [`framing`](Self::framing) is `None`). A successful
    /// `CONNECT` ignores the field entirely and returns `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{BodyFraming, ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::head("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.framing(), BodyFraming::None);
    /// assert_eq!(resp.content_length(), Some(1234));
    /// ```
    #[must_use]
    pub fn content_length(&self) -> Option<u64> {
        self.info.content_length
    }

    /// The elements of a list field across every line with this name (see
    /// [`crate::RequestHead::header_list`]).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nVary: accept\r\nVary: origin, cookie\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.header_list("vary").count(), 3);
    /// ```
    #[must_use]
    pub fn header_list<'n>(&self, name: &'n str) -> ListElements<'a, 'n> {
        self.header_all(name).elements()
    }

    /// Whether the status belongs to the informational class (1xx).
    /// This includes 101, which ends HTTP processing and is delivered as
    /// [`ClientEvent::Response`](crate::ClientEvent::Response).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert!(!resp.is_informational());
    /// ```
    #[must_use]
    pub fn is_informational(&self) -> bool {
        self.info.status.is_informational()
    }

    /// How the response body is delimited (accounts for `HEAD` requests and
    /// bodiless status codes).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{BodyFraming, ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.framing(), BodyFraming::UntilClose);
    /// ```
    #[must_use]
    pub fn framing(&self) -> BodyFraming {
        self.info.framing
    }

    /// What this response permits after its body. The request and the
    /// connection state can still prevent reuse. For a 101, read the
    /// selected protocols with `header_list("upgrade")`. The stateless
    /// parser cannot check them against the offer.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert!(resp.persistence().is_keep_alive());
    /// ```
    #[must_use]
    pub fn persistence(&self) -> Persistence {
        self.info.persistence
    }
}

/// Shows the status, the version, the framing, the names of the fields and the
/// lengths of their values. The reason is left out: it is the peer's own text.
impl fmt::Debug for ResponseHead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseHead")
            .field("status", &self.status())
            .field("version", &self.version())
            .field("headers", &self.headers())
            .field("framing", &self.framing())
            .finish()
    }
}

impl<'a> ResponseHead<'a> {
    /// The head's bytes and the spans of its parts (see [`RawHead`]).
    ///
    /// # Examples
    ///
    /// See [`RawHead::line`].
    #[must_use]
    pub fn raw(&self) -> RawHead<'a> {
        let (head, fields, info) = self.parts();
        let end = info.start_line;
        let bytes = &head[..info.head_end as usize];
        RawHead {
            bytes,
            start_line: Span { start: 0, end },
            line: StartLine::Response {
                reason: info.reason,
                version: Span {
                    start: 0,
                    end: end.min(8),
                },
                status: Span {
                    start: end.min(9),
                    end: end.min(12),
                },
            },
            fields,
        }
    }
}
impl<'a> ResponseHead<'a> {
    /// The names that are hop-by-hop for this response, those its
    /// `Connection` fields list included.
    #[must_use]
    pub fn hop_by_hop(&self) -> HopByHop<'a> {
        HopByHop::new(self.header_list("connection"))
    }

    /// The fields a proxy forwards: every field except the hop-by-hop ones
    /// (as [`crate::RequestHead::end_to_end_headers`]), in order.
    /// `content-length` is kept unless `Connection` lists it; the next hop's
    /// framing is the proxy's to write.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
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
/// A response head from [`parse_response_head`].
///
/// # Examples
///
/// See [`parse_response_head`].
#[derive(Clone, Copy)]
pub struct ParsedResponse<'a> {
    bytes: &'a [u8],
    fields: &'a [FieldSpan],
    info: ResponseInfo,
}

impl ParsedResponse<'_> {
    /// The usual view of the head.
    ///
    /// # Examples
    ///
    /// See [`parse_response_head`].
    #[must_use]
    pub fn view(&self) -> ResponseHead<'_> {
        ResponseHead::new(self.bytes, self.fields, &self.info)
    }
}

impl fmt::Debug for ParsedResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

/// A response head that owns its bytes, made from a status and fields with
/// [`build`](Self::build). `Debug` shows it as it does [`ResponseHead`], without
/// its values.
///
/// # Examples
///
/// See [`build`](Self::build).
#[derive(Clone)]
pub struct OwnedResponseHead {
    block: FieldBlock,
    info: ResponseInfo,
}

impl OwnedResponseHead {
    /// The head of an HTTP/1.1 response that did not come over a connection, or
    /// that another HTTP layer has read, from its parts: what
    /// [`OwnedRequestHead::build`](crate::OwnedRequestHead::build) is for a
    /// request. The rules and `limits` are those of [`parse_response_head`], with
    /// `request_method` for how the body is framed. A name or value that would end
    /// its line early is refused, and so is whitespace around a value.
    ///
    /// Nothing is added, and the reason phrase is empty. `fields` is asked for no
    /// more once the head is over [`Limits::max_head_bytes`].
    ///
    /// # Errors
    ///
    /// As for [`OwnedRequestHead::build`](crate::OwnedRequestHead::build), with those
    /// of [`parse_response_head`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyFraming, Limits, Method, OwnedResponseHead, PeerError, status};
    ///
    /// let build = |value: &[u8]| {
    ///     let fields = [("content-length", value)];
    ///     OwnedResponseHead::build(Method::GET, status::OK, fields, &Limits::new())
    /// };
    /// assert_eq!(build(b"2")?.view().framing(), BodyFraming::Length(2));
    /// assert_eq!(build(b" 2").unwrap_err(), PeerError::InvalidHeaderValue);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn build<'f>(
        request_method: impl Into<ResponseContext>,
        status: crate::Status,
        fields: impl IntoIterator<Item = (&'f str, &'f [u8])>,
        limits: &Limits,
    ) -> Result<Self, PeerError> {
        let line = format!("HTTP/1.1 {status} ");
        let (block, start_line) = parts::build(&[line.as_bytes()], fields, limits)?;
        let info = ParsedResponse::interpret(
            &block.bytes,
            start_line,
            &block.fields,
            limits,
            request_method,
        )?
        .info;
        Ok(Self { block, info })
    }

    /// A view of the owned head, with every accessor of a borrowed one.
    ///
    /// # Examples
    ///
    /// See [`build`](Self::build).
    #[must_use]
    pub fn view(&self) -> ResponseHead<'_> {
        ResponseHead::new(&self.block.bytes, &self.block.fields, &self.info)
    }
}

impl fmt::Debug for OwnedResponseHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

/// Parses one response head from the start of `input` with the rules of
/// [`ClientConn`](crate::ClientConn), framed by the method of the request
/// it answers (a response to `HEAD` has no body; a 2xx to `CONNECT` is a
/// tunnel). For an informational head parse the next head after `len`,
/// except when [`ResponseHead::persistence`] indicates a protocol switch.
/// Only CONNECT implies a proxy here, since no target is provided.
/// No [`ClientLeniency`](crate::ClientLeniency) applies, so obsolete line
/// folding is always [`PeerError::ObsFold`]. Allocates nothing.
///
/// # Errors
///
/// Every response parse error `ClientConn::poll` can return for a head
/// (`UnexpectedEof` aside), and [`ParseError::FewSlots`] if `fields` is too short for
/// a head that is within `limits`.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{BodyFraming, FieldSpan, Limits, Method, Parsed, parse_response_head};
///
/// let input = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
/// let mut fields = [FieldSpan::default(); 8];
/// let Parsed::Complete { head, .. } = parse_response_head(input, &Limits::new(), Method::HEAD, &mut fields)? else {
///     panic!("incomplete");
/// };
/// // A response to HEAD has no body, whatever its fields say.
/// assert_eq!(head.view().framing(), BodyFraming::None);
/// assert_eq!(head.view().content_length(), Some(100));
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn parse_response_head<'a>(
    input: &'a [u8],
    limits: &Limits,
    request_method: impl Into<ResponseContext>,
    fields: &'a mut [FieldSpan],
) -> Result<Parsed<ParsedResponse<'a>>, ParseError> {
    let mut lines = LineScan::new();
    let mut sink = SliceSink::new(fields);
    let len = match lines.advance(input, limits, HeadKind::Head, &mut sink)? {
        Scan::Partial => return Ok(Parsed::Partial),
        Scan::Done(len) => len,
    };
    let (slots, count) = sink.into_parts();
    let slots: &'a [FieldSpan] = slots;
    let fields = slots.get(..count).unwrap_or(&[]);
    let bytes = input.get(..len).unwrap_or(input);
    let head =
        ParsedResponse::interpret(bytes, lines.start_line(), fields, limits, request_method)?;
    Ok(Parsed::Complete { head, len })
}

impl<'a> ParsedResponse<'a> {
    pub(crate) fn interpret(
        bytes: &'a [u8],
        start_line: usize,
        fields: &'a [FieldSpan],
        limits: &Limits,
        request_method: impl Into<ResponseContext>,
    ) -> Result<Self, PeerError> {
        let info = interpret_response(bytes, start_line, fields, limits, request_method.into())?;
        Ok(Self {
            bytes,
            fields,
            info,
        })
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn absolute_form_context_observes_proxy_close() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nProxy-Connection: close\r\n\r\n";
        for (context, persistent) in [
            (Method::GET.into(), true),
            (ResponseContext::proxy(Method::GET), false),
        ] {
            let mut slots = [FieldSpan::default(); 2];
            let Parsed::Complete { head, .. } =
                parse_response_head(wire, &Limits::new(), context, &mut slots).unwrap()
            else {
                panic!()
            };
            assert_eq!(head.view().persistence().is_keep_alive(), persistent);
        }
    }

    fn response(line: &[u8]) -> Result<ResponseInfo, PeerError> {
        let mut msg = line.to_vec();
        msg.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let mut lines = LineScan::new();
        let mut fields: Vec<Field> = Vec::new();
        let Scan::Done(_) = lines.advance(&msg, &Limits::new(), HeadKind::Head, &mut fields)?
        else {
            panic!("incomplete");
        };
        interpret_response(
            &msg,
            lines.start_line(),
            &fields,
            &Limits::new(),
            Method::GET.into(),
        )
    }

    #[test]
    fn test_shared_response_framing_exceptions() {
        let mut fields = [FieldSpan::default(); 4];
        let limits = Limits::new();
        let tunnel = b"HTTP/1.1 200 OK\r\nContent-Length: invalid\r\nContent-Length: 1\r\nTransfer-Encoding: invalid;\r\n\r\ntunnel";
        let Ok(Parsed::Complete { head, len }) =
            parse_response_head(tunnel, &limits, Method::CONNECT, &mut fields)
        else {
            panic!("successful CONNECT ignores framing fields");
        };
        assert_eq!(head.view().content_length(), None);
        assert_eq!(&tunnel[len..], b"tunnel");
        assert!(parse_response_head(tunnel, &limits, Method::GET, &mut fields).is_err());

        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: , chunked, ,\r\n\r\n";
        let Ok(Parsed::Complete { head, .. }) =
            parse_response_head(response, &limits, Method::GET, &mut fields)
        else {
            panic!("responses tolerate a bounded number of empty codings");
        };
        assert_eq!(head.view().framing(), BodyFraming::Chunked);
        let excessive = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ,,,,,,,,,,,,,,,,,chunked\r\n\r\n";
        let over = Some(ParseError::Peer(PeerError::OverLimit(
            crate::OverLimit::EMPTY_CODINGS,
        )));
        assert_eq!(
            parse_response_head(excessive, &limits, Method::GET, &mut fields).err(),
            over
        );
        for n in [8, 9] {
            let wire = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: ,,,,,,,\r\nTransfer-Encoding: {}chunked\r\n\r\n",
                ",".repeat(n)
            );
            assert_eq!(
                parse_response_head(wire.as_bytes(), &limits, Method::GET, &mut fields).err(),
                if n == 8 { None } else { over }
            );
        }
    }

    #[test]
    fn metadata_can_describe_other_codings_but_never_double_chunking() {
        for (method, status) in [(Method::HEAD, 200), (Method::GET, 304)] {
            for codings in [
                "gzip, chunked",
                "chunked, Chunked",
                "chunked\r\nTransfer-Encoding: chunked",
            ] {
                let wire = format!("HTTP/1.1 {status} OK\r\nTransfer-Encoding: {codings}\r\n\r\n");
                let mut fields = [FieldSpan::default(); 2];
                let result = parse_response_head(
                    wire.as_bytes(),
                    &Limits::new(),
                    method.clone(),
                    &mut fields,
                );
                if codings == "gzip, chunked" {
                    assert!(matches!(result, Ok(Parsed::Complete { .. })));
                } else {
                    let error = ParseError::Peer(PeerError::InvalidTransferEncoding);
                    assert_eq!(result.unwrap_err(), error);
                }
            }
        }
    }

    #[test]
    fn test_content_free_responses_check_framing_fields() {
        let mut fields = [FieldSpan::default(); 3];
        let limits = Limits::new();
        for (method, status) in [
            (Method::GET, 204),
            (Method::HEAD, 200),
            (Method::GET, 304),
            (Method::GET, 103),
        ] {
            let msg = format!(
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"
            );
            assert_eq!(
                parse_response_head(msg.as_bytes(), &limits, method, &mut fields).err(),
                Some(ParseError::Peer(PeerError::ConflictingFraming))
            );
        }
        let msg = b"HTTP/1.1 204 Empty\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            parse_response_head(msg, &limits, Method::GET, &mut fields).err(),
            Some(ParseError::Peer(PeerError::InvalidTransferEncoding))
        );
        let msg = b"HTTP/1.1 204 Empty\r\nContent-Length: 9\r\n\r\nnext";
        let Parsed::Complete { head, len } =
            parse_response_head(msg, &limits, Method::GET, &mut fields).unwrap()
        else {
            panic!()
        };
        assert_eq!(head.view().framing(), BodyFraming::None);
        assert_eq!(head.view().content_length(), Some(9));
        assert_eq!(&msg[len..], b"next");
    }

    #[test]
    fn test_status_line_without_space_after_code_is_accepted() {
        let info = response(b"HTTP/1.1 200").unwrap();
        assert_eq!(info.status, 200);
        assert_eq!(info.reason, Span::new(12, 12));
        assert_eq!(response(b"HTTP/1.1 200 ").unwrap().status, 200);
        assert_eq!(response(b"HTTP/1.1 204 No Content").unwrap().status, 204);
        assert_eq!(
            response(b"HTTP/1.1 20").err(),
            Some(PeerError::InvalidStartLine)
        );
        assert_eq!(
            response(b"HTTP/1.1 2000").err(),
            Some(PeerError::InvalidStartLine)
        );
        assert_eq!(
            response(b"HTTP/1.1200 OK").err(),
            Some(PeerError::InvalidStartLine)
        );
        assert_eq!(
            response(b"HTTP/1.1 600").err(),
            Some(PeerError::InvalidStatus)
        );
    }

    /// What is built is what the parser reads from the same text, or refuses, with
    /// the same limits.
    #[test]
    fn a_built_head_is_the_one_the_wire_gives() {
        let small = Limits::new()
            .try_with_max_start_line(16)
            .and_then(|l| l.try_with_max_header_bytes(40))
            .and_then(|l| l.try_with_max_field_line(30))
            .and_then(|l| l.try_with_max_headers(3))
            .and_then(|l| l.try_with_max_head_bytes(24))
            .unwrap();
        let long = [b'v'; 40];
        for limits in [Limits::new(), small] {
            for method in [Method::GET, Method::HEAD, Method::CONNECT] {
                for status in [101, 103, 200, 204, 304, 404] {
                    let status = crate::Status::new(status).unwrap();
                    for (name, value) in [
                        ("X", &b""[..]),
                        ("X", b"\xff \tx"),
                        ("Content-Length", b"3"),
                        ("Content-Length", b"x"),
                        ("Transfer-Encoding", b"chunked"),
                    ] {
                        for more in 0..4 {
                            for length in 0..long.len() {
                                let mut fields = vec![(name, value), ("L", &long[..length])];
                                fields.resize(2 + more, ("Y", b""));
                                let mut wire = format!("HTTP/1.1 {status} \r\n").into_bytes();
                                for (name, value) in &fields {
                                    crate::wire::write_field(&mut wire, name, value);
                                }
                                wire.extend_from_slice(b"\r\n");
                                let mut slots = [FieldSpan::default(); 8];
                                let parsed =
                                    parse_response_head(&wire, &limits, method.clone(), &mut slots);
                                let built = OwnedResponseHead::build(
                                    method.clone(),
                                    status,
                                    fields,
                                    &limits,
                                );
                                match (built, parsed) {
                                    (Ok(built), Ok(Parsed::Complete { head, .. })) => {
                                        let (built, parsed) = (built.view(), head.view());
                                        assert_eq!(built.raw().bytes(), wire);
                                        assert_eq!(built.parts(), parsed.parts());
                                        assert_eq!(built.reason(), "");
                                    }
                                    (built, parsed) => {
                                        assert_eq!(
                                            ParseError::Peer(built.unwrap_err()),
                                            parsed.unwrap_err()
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn no_part_of_a_built_head_can_become_another() {
        let build = |name: &str, value: &[u8]| {
            let fields = [(name, value)];
            OwnedResponseHead::build(Method::GET, crate::status::OK, fields, &Limits::new())
                .map(|head| assert_eq!(head.view().headers().len(), 1))
        };
        assert_eq!(build("a", b"1\r\nb: 2"), Err(PeerError::BareCr));
        assert_eq!(build("a: 1\r\nb", b"2"), Err(PeerError::InvalidHeaderName));
        for padded in [&b" 1"[..], b"1\t", b" "] {
            assert_eq!(build("a", padded), Err(PeerError::InvalidHeaderValue));
        }
        // What yields fields without end is stopped.
        let endless = std::iter::repeat(("a", &b"1"[..]));
        let built =
            OwnedResponseHead::build(Method::GET, crate::status::OK, endless, &Limits::ceilings());
        assert_eq!(built.unwrap_err(), Limits::ceilings().over_headers());
    }

    #[test]
    fn test_stateless_response_parse_follows_what_was_asked() {
        let mut fields = [FieldSpan::default(); 4];
        let input = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        let Ok(Parsed::Complete { head, len }) =
            parse_response_head(input, &Limits::new(), Method::GET, &mut fields)
        else {
            panic!()
        };
        assert_eq!(head.view().framing(), crate::BodyFraming::Length(3));
        assert_eq!(&input[len..], b"abc");
        assert_eq!(
            match head.view().raw().line() {
                StartLine::Response { status, .. } => status.get(head.view().raw().bytes()),
                _ => panic!(),
            },
            b"200"
        );
        let mut fields = [FieldSpan::default(); 4];
        let Ok(Parsed::Complete { head, .. }) =
            parse_response_head(input, &Limits::new(), Method::CONNECT, &mut fields)
        else {
            panic!()
        };
        assert_eq!(head.view().framing(), crate::BodyFraming::None);
        let mut fields = [FieldSpan::default(); 4];
        assert_eq!(
            parse_response_head(
                b"\r\nHTTP/1.1 200 OK\r\n\r\n",
                &Limits::new(),
                Method::GET,
                &mut fields
            )
            .err(),
            Some(ParseError::Peer(PeerError::InvalidStartLine))
        );
        let mut fields = [FieldSpan::default(); 4];
        assert!(matches!(
            parse_response_head(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", &Limits::new(), Method::GET, &mut fields),
            Ok(Parsed::Complete { head, .. }) if head.view().is_informational()
        ));
        let v = vec![b'x'; 3];
        let mut fields = [FieldSpan::default(); 4];
        assert!(matches!(
            parse_response_head(&v, &Limits::new(), Method::GET, &mut fields),
            Ok(Parsed::Partial)
        ));
    }
}
