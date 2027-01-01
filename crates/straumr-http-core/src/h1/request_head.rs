//! The borrowed view of a parsed request head.

use super::{BodyFraming, Persistence, RawHead, StartLine, Version, interpret::RequestInfo};
use crate::{
    FieldSpan, ListElements, RequestMessage, Span,
    grammar::{Protocol, Selection},
    headers::header_values,
    redact::Hidden,
};
use std::fmt;

/// A parsed request head, borrowed from the connection's buffer.
///
/// The target, field names and values, and [method text](RequestMessage::method_str)
/// borrow the request bytes. [`method`](RequestMessage::method) returns an owned
/// [`Method`](crate::Method) and can allocate for a long extension method.
/// The view stays valid until the next call that mutates the connection.
/// Read it again later with [`ServerConn::request`](crate::h1::ServerConn::request).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{Method, h1::{ServerConn, ServerEvent, Version}};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET /search?q=rust HTTP/1.1\r\nHost: example.com\r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
/// assert_eq!(req.method(), Method::GET);
/// assert_eq!(req.path(), "/search");
/// assert_eq!(req.query(), Some("q=rust"));
/// assert_eq!(req.version(), Version::Http11);
/// assert_eq!(req.host(), Some("example.com"));
/// assert!(req.persistence().is_keep_alive());
/// ```
#[derive(Clone, Copy)]
pub struct RequestHead<'a> {
    message: RequestMessage<'a>,
    info: &'a RequestInfo,
}
impl<'a> std::ops::Deref for RequestHead<'a> {
    type Target = RequestMessage<'a>;
    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

impl<'a> RequestHead<'a> {
    pub(crate) const fn new(
        head: &'a [u8],
        fields: &'a [FieldSpan],
        info: &'a RequestInfo,
    ) -> Self {
        Self {
            message: RequestMessage::new(head, fields, &info.message),
            info,
        }
    }
    /// The bytes the spans index (the head, possibly followed by more
    /// input), the field records, and the interpreted facts.
    pub(crate) const fn parts(&self) -> (&'a [u8], &'a [FieldSpan], &'a RequestInfo) {
        (self.message.head, self.message.fields, self.info)
    }

    /// The protocol version.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent, Version};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /x HTTP/1.0\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.version(), Version::Http10);
    /// ```
    #[must_use]
    pub fn version(&self) -> Version {
        self.info.wire.version
    }

    /// How the request body is delimited.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{BodyFraming, ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert_eq!(req.framing(), BodyFraming::Chunked);
    /// ```
    #[must_use]
    pub fn framing(&self) -> BodyFraming {
        self.info.wire.framing
    }

    /// Whether the client allows the connection to stay open after this
    /// exchange (HTTP/1.1 unless `Connection: close`; HTTP/1.0 only with
    /// `Connection: keep-alive`).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert!(!req.persistence().is_keep_alive());
    /// ```
    #[must_use]
    pub fn persistence(&self) -> Persistence {
        self.info.wire.persistence
    }

    /// Strict membership of upgrade in Connection across all field lines.
    #[must_use]
    pub fn connection_upgrade(&self) -> super::Membership {
        self.info.wire.connection_upgrade
    }

    /// Exact product membership, ignoring ASCII case. One malformed member
    /// spoils the list. A versioned offer does not match a bare name.
    #[must_use]
    pub fn upgrade_product(&self, product: &str) -> super::Membership {
        super::Membership::of(
            self.info.wire.malformed_upgrade,
            self.header_list("upgrade")
                .any(|p| p.eq_ignore_ascii_case(product.as_bytes())),
        )
    }

    /// Whether Expect includes the continue token, even on an empty request.
    #[must_use]
    pub fn continue_requested(&self) -> bool {
        self.info.wire.continue_requested
    }

    /// Recognizes even an offer beside malformed members so forwarding
    /// cannot overlook a switch. Strict opening protocols can inspect
    /// [Self::connection_upgrade] and [Self::upgrade_product] separately.
    ///
    /// Whether this is an HTTP/1.1 request to switch protocols: `Connection`
    /// lists `upgrade` and an `Upgrade` field offers at least one protocol
    /// other than `h2c` (read the offers with
    /// [`upgrade_protocols`](Self::upgrade_protocols)). Answer
    /// with [`Response::switching_protocols`](crate::Response::switching_protocols)
    /// naming an offered protocol to hand the connection over.
    ///
    /// `h2c` is never an offer: RFC 9113 section 3.1 deprecates the
    /// HTTP/2 upgrade, and a proxy that forwards it blindly is open to h2c
    /// smuggling. A request offering only `h2c` is served as HTTP/1.1.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert!(req.is_upgrade());
    /// assert_eq!(req.header("upgrade"), Some(&b"websocket"[..]));
    ///
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAA\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// assert!(!req.is_upgrade());
    /// ```
    #[must_use]
    pub fn is_upgrade(&self) -> bool {
        self.info.wire.upgrade
    }

    /// The protocols the request's `Upgrade` field offers, in order, as
    /// product tokens (`websocket`, `foo/2`), across every `Upgrade` line;
    /// malformed elements and `h2c` are left out. Empty unless
    /// [`is_upgrade`](Self::is_upgrade).
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::h1::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: h2c, websocket/13, irc\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let offered: Vec<&[u8]> = req.upgrade_protocols().collect();
    /// assert_eq!(offered, [&b"websocket/13"[..], b"irc"]);
    /// ```
    #[must_use]
    pub fn upgrade_protocols(&self) -> ListElements<'a, 'static> {
        let fields = if self.info.wire.upgrade {
            self.fields
        } else {
            &[]
        };
        header_values(self.head, fields, "upgrade").upgrade_protocols()
    }

    /// Whether the request's `Upgrade` field offers `protocol` (see
    /// [`Response::switching_protocols`](crate::Response::switching_protocols)).
    pub(crate) fn offers(&self, protocol: &[u8]) -> bool {
        Protocol::parse(protocol).is_ok_and(|chosen| {
            self.upgrade_protocols()
                .filter_map(|e| Protocol::parse(e).ok())
                .any(|offer| chosen.answers(offer, Selection::Send))
        })
    }

    /// The head's bytes and the spans of its parts, for code that works on
    /// offsets (buffer pools, proxies, other engines).
    ///
    /// # Examples
    ///
    /// See [`RawHead`].
    #[must_use]
    pub fn raw(&self) -> RawHead<'a> {
        let (head, fields, info) = self.parts();
        let end = info.wire.start_line;
        let bytes = &head[..info.wire.head_end as usize];
        RawHead {
            bytes,
            start_line: Span { start: 0, end },
            line: StartLine::Request {
                method: info.method_span,
                target: info.target,
                version: Span {
                    start: info.target.end.saturating_add(1),
                    end,
                },
            },
            fields,
        }
    }
}

/// Shows the method, the version, the framing, the names of the fields, and
/// the lengths of the target and of the values.
impl fmt::Debug for RequestHead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestHead")
            .field("method", &crate::redact::Name(self.method_str().as_bytes()))
            .field("target", &Hidden(self.target().as_bytes()))
            .field("version", &self.version())
            .field("headers", &self.headers())
            .field("framing", &self.framing())
            .finish()
    }
}
