//! The view of a parsed response head, borrowed or owned, and what it answers.

use super::{
    BodyFraming, Persistence, RawHead, StartLine, Version,
    interpret::{ResponseInfo, interpret_response},
    parts,
};
use crate::{FieldSpan, HttpRule, Limits, Method, Span, headers::IndexedHead};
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
    /// Origin-form or asterisk-form. CONNECT always selects the tunnel route.
    #[must_use]
    pub fn origin(method: Method) -> Self {
        Self::new(method.into(), false)
    }
    /// Absolute-form through a proxy. CONNECT always selects the tunnel route.
    #[must_use]
    pub fn absolute(method: Method) -> Self {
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

/// A parsed response head, borrowed from the client connection's buffer.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
///
/// let mut conn = ClientConn::new();
/// let mut out = Vec::new();
/// conn.send_request(&Request::get("/").header("host", "a"), &mut out).unwrap();
/// let _ = conn.feed(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
/// let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
/// assert_eq!(resp.status(), 404);
/// assert_eq!(resp.reason(), b"Not Found");
/// ```
#[derive(Clone, Copy)]
pub struct ResponseHead<'a> {
    message: crate::ResponseMessage<'a>,
    info: &'a ResponseInfo,
}

impl<'a> std::ops::Deref for ResponseHead<'a> {
    type Target = crate::ResponseMessage<'a>;
    fn deref(&self) -> &Self::Target {
        &self.message
    }
}
impl<'a> ResponseHead<'a> {
    pub(crate) fn new(head: &'a [u8], fields: &'a [FieldSpan], info: &'a ResponseInfo) -> Self {
        Self {
            message: crate::ResponseMessage::new(
                head,
                fields,
                info.status,
                info.kind,
                info.content_length,
                info.framing.into(),
            ),
            info,
        }
    }

    /// As [`crate::h1::RequestHead::parts`], for a response.
    pub(crate) const fn parts(&self) -> (&'a [u8], &'a [FieldSpan], &'a ResponseInfo) {
        (self.message.head, self.message.fields, self.info)
    }

    /// The reason phrase as received, including non-UTF-8 bytes (RFC 9112
    /// tells clients to ignore it). Empty for a status line without one,
    /// including `HTTP/1.1 200` with no space after the code.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    /// # let mut conn = ClientConn::new();
    /// # conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// # let _ = conn.feed(b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n");
    /// # let ClientEvent::Response(resp) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(resp.reason(), b"");
    /// ```
    #[must_use]
    pub fn reason(&self) -> &'a [u8] {
        self.info.reason.of(self.message.head)
    }

    /// The protocol version.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request, Version};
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

    /// Strict membership of upgrade in Connection across all field lines.
    #[must_use]
    pub fn connection_upgrade(&self) -> super::Membership {
        self.info.connection_upgrade
    }

    /// How the response body is delimited (accounts for `HEAD` requests and
    /// bodiless status codes).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{BodyFraming, ClientConn, ClientEvent, Request};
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
    /// # use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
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

/// A response head that owns its bytes, made from a status and fields with
/// [`build`](Self::build). `Debug` shows it as it does [`ResponseHead`], without
/// its values.
///
/// # Examples
///
/// See [`build`](Self::build).
#[derive(Clone)]
pub struct OwnedResponseHead {
    block: IndexedHead,
    info: ResponseInfo,
}

impl OwnedResponseHead {
    /// The head of an HTTP/1.1 response that did not come over a connection, or
    /// that another HTTP layer has read, from its parts: what
    /// [`OwnedRequestHead::build`](crate::OwnedRequestHead::build) is for a
    /// request. The rules and `limits` are those of [`crate::h1::parse_response_head`], with
    /// `context` for how the body is framed. A name or value that would end
    /// its line early is refused, and so is whitespace around a value.
    ///
    /// Nothing is added, and the reason phrase is empty. `fields` is asked for no
    /// more once the head is over [`Limits::max_head_bytes`].
    ///
    /// # Errors
    ///
    /// As for [`OwnedRequestHead::build`](crate::OwnedRequestHead::build), with those
    /// of [`crate::h1::parse_response_head`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, Method, HttpRule, status, h1::{BodyFraming, OwnedResponseHead}};
    ///
    /// let build = |value: &[u8]| {
    ///     let fields = [("content-length", value)];
    ///     OwnedResponseHead::build(straumr_http_core::h1::ResponseContext::origin(Method::GET), status::OK, fields, &Limits::new())
    /// };
    /// assert_eq!(build(b"2")?.view().framing(), BodyFraming::Length(std::num::NonZeroU64::new(2).unwrap()));
    /// assert_eq!(build(b" 2").unwrap_err(), HttpRule::InvalidHeaderValue);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn build<'f>(
        context: ResponseContext,
        status: crate::Status,
        fields: impl IntoIterator<Item = (&'f str, &'f [u8])>,
        limits: &Limits,
    ) -> Result<Self, HttpRule> {
        let line = format!("HTTP/1.1 {status} ");
        let scanned = parts::build(&[line.as_bytes()], fields, limits)?;
        let info = interpret_response(scanned.view(), limits, context)?;
        Ok(Self {
            block: scanned.block,
            info,
        })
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
