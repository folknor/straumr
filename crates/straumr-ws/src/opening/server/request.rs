use crate::opening::fields;
use std::fmt;
use straumr_http_core::{
    Limits, Method, OwnedRequestHead, TargetForm,
    h1::{BodyFraming, Parsed, RequestHead, UpgradeHeadScan},
};

use crate::engine::Connection;
use crate::memory::{Allowance, WipedText, no_more};
use crate::opening::SubprotocolFault;
use crate::opening::grammar::{self, Listed, Listing, Place, Singleton, WebAuthority};
use crate::opening::head::{self, is_visible};
use crate::opening::keys::EncodedNonce;
use crate::opening::server::{AcceptPolicy, RequestRefusal, ServerOpening};
use crate::opening::{AcceptKey, accept_key};
use straumr_base::ids::ConnectionId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Span {
    start: usize,
    end: usize,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Selection<'a> {
    pub span: Span,
    pub token: &'a str,
}

/// A validated opening request, ready to be accepted.
///
/// It carries what a server decides policy on: the [`target`](Self::target)
/// to route, the [`host`](Self::host) to check against its own authority
/// (DNS-rebinding defense), and the [`origin`](Self::origin) to check
/// against the pages allowed to connect (cross-site WebSocket hijacking
/// defense). [`AcceptPolicy::check`] applies those rules before a 101 can be written.
///
/// # Examples
///
/// ```
/// use straumr_ws::ServerHandshake;
///
/// // The request from RFC 6455 section 1.2, as raw bytes.
/// let request = b"GET /chat HTTP/1.1\r\nHost: server.example.com\r\nUpgrade: websocket\r\n\
///     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
///     Origin: http://example.com\r\nSec-WebSocket-Protocol: chat, superchat\r\n\
///     Sec-WebSocket-Version: 13\r\n\r\n";
/// let (handshake, head_len) = ServerHandshake::from_head(request)?.expect("complete head");
/// assert_eq!(head_len, request.len());
/// assert_eq!(handshake.origin(), Some("http://example.com"));
/// assert_eq!(handshake.accept_key().as_str(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
/// assert_eq!(handshake.protocols().collect::<Vec<_>>(), ["chat", "superchat"]);
///
/// let mut response = Vec::new();
/// let policy = straumr_ws::AcceptPolicy::new()
///     .with_origins(straumr_ws::OriginPolicy::allow(&["http://example.com"])?)
///     .with_protocols(&["chat"])?;
/// policy.check(&handshake)?.write_response(&mut response);
/// assert!(response.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct ServerHandshake {
    /// Not a part of what was asked, so two requests can be equal with others.
    pub(super) connection: ConnectionId,
    accept: AcceptKey,
    buf: WipedText,
    target: Span,
    host: Span,
    /// What was read in the text at `host`, which never changes.
    place: Place<Span>,
    origin: Option<Span>,
    /// The offered names, each with a comma after it, which no token holds.
    protocols: Span,
}

/// Whether the same was asked, on whichever connection.
impl PartialEq for ServerHandshake {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            connection: _,
            accept,
            buf,
            target,
            host,
            place,
            origin,
            protocols,
        } = self;
        *accept == other.accept
            && *buf == other.buf
            && *target == other.target
            && *host == other.host
            && *place == other.place
            && *origin == other.origin
            && *protocols == other.protocols
    }
}
impl Eq for ServerHandshake {}

/// Shows how long the target is and how many subprotocols were offered. Either
/// can carry a token, the latter from a browser that has no other way.
impl fmt::Debug for ServerHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerHandshake")
            .field("connection", &self.connection)
            .field("target_bytes", &self.target().len())
            .field("host_bytes", &self.host().len())
            .field("origin_bytes", &self.origin().map(str::len))
            .field("protocols", &self.protocols().count())
            .finish_non_exhaustive()
    }
}

impl ServerHandshake {
    /// The most subprotocols accepted from one request, over all its
    /// `Sec-WebSocket-Protocol` fields; one more is
    /// [`RequestRefusal::InvalidProtocol`].
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::ServerHandshake::MAX_PROTOCOLS, 64);
    /// ```
    pub const MAX_PROTOCOLS: usize = crate::tuning::MAX_PROTOCOLS;

    /// Validates a client's opening request (RFC 6455 section 4.2.1) from
    /// its method, request target, and header fields, as an HTTP layer
    /// parsed them.
    ///
    /// Checked: the method is `GET`; the target is origin-form; exactly
    /// one `Host`, with a host and no port or one from 1; `Upgrade` lists `websocket` and `Connection` lists
    /// `upgrade` (case-insensitive, in any field of that name);
    /// exactly one `Sec-WebSocket-Version`, equal to `13`; exactly one
    /// `Sec-WebSocket-Key`, the canonical base64 of 16 bytes; at most one
    /// `Origin`; unique subprotocol tokens, at most 64; well-formed
    /// extension offers (all declined); no body (no
    /// `Transfer-Encoding`, no nonzero or duplicate `Content-Length`,
    /// no `100-continue` expectation).
    /// Supply HTTP/1.1 fields with surrounding whitespace already removed. A value
    /// that has any is refused.
    /// How large a head may be is for that layer to say: this only has the
    /// [ceilings](Limits::ceilings) of straumr-http-core. Prefer
    /// [`Self::from_http`] when the HTTP layer already has a parsed head.
    ///
    /// # Errors
    ///
    /// [`RequestRefusal::HeadTooLarge`] if the reconstructed head has too many bytes, an
    /// [`HttpHead`](RequestRefusal::HttpHead) if it has too many fields,
    /// [`NotGet`](RequestRefusal::NotGet),
    /// [`UnsupportedTarget`](RequestRefusal::UnsupportedTarget),
    /// [`HttpHead`](RequestRefusal::HttpHead) for HTTP syntax,
    /// [`InvalidHost`](RequestRefusal::InvalidHost),
    /// [`InvalidKey`](RequestRefusal::InvalidKey),
    /// [`UnsupportedVersion`](RequestRefusal::UnsupportedVersion),
    /// [`InvalidOrigin`](RequestRefusal::InvalidOrigin),
    /// [`InvalidUpgrade`](RequestRefusal::InvalidUpgrade),
    /// [`InvalidConnection`](RequestRefusal::InvalidConnection), and those that say of each of these
    /// fields that it is missing or repeated,
    /// [`InvalidExtension`](RequestRefusal::InvalidExtension),
    /// [`InvalidProtocol`](RequestRefusal::InvalidProtocol),
    /// [`UnexpectedBody`](RequestRefusal::UnexpectedBody). Answer with
    /// [`RequestRefusal::write_response`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ServerHandshake;
    ///
    /// let headers = [
    ///     ("Host", &b"127.0.0.1:8080"[..]),
    ///     ("Upgrade", b"websocket"),
    ///     ("Connection", b"keep-alive, Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"),
    ///     ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ///     ("Origin", b"http://127.0.0.1:8080"),
    /// ];
    /// let handshake = ServerHandshake::from_request(&straumr_ws::Method::GET, "/rpc", headers)?;
    /// assert_eq!(handshake.target(), "/rpc");
    /// assert_eq!(handshake.host(), "127.0.0.1:8080");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_request<'h, I>(
        method: &Method,
        target: &str,
        headers: I,
    ) -> Result<Self, RequestRefusal>
    where
        I: IntoIterator<Item = (&'h str, &'h [u8])>,
    {
        let head = OwnedRequestHead::build(method, target, headers, &Limits::ceilings())
            .map_err(head::request_error)?;
        Self::from_http(&head.http1().expect("built as HTTP/1"))
    }

    /// Check a parsed request using the HTTP layer's Host and body framing.
    /// Pass through the original head, before rewriting or filtering fields. It may be as
    /// large as that layer has allowed.
    ///
    /// # Errors
    ///
    /// As [`Self::from_request`]. The wire version must be exactly HTTP/1.1.
    pub fn from_http(request: &RequestHead<'_>) -> Result<Self, RequestRefusal> {
        Self::numbered(request, None)
    }

    /// Inherit the HTTP identity or allocate once after parsing a standalone head.
    pub(crate) fn numbered(
        request: &RequestHead<'_>,
        number: Option<ConnectionId>,
    ) -> Result<Self, RequestRefusal> {
        if request.raw().wire_minor() != 1 {
            return Err(RequestRefusal::UnsupportedHttpVersion);
        }
        if request.method() != Method::GET {
            return Err(RequestRefusal::NotGet);
        }
        let target = request.target();
        // An absolute target overrides Host. Reject network-path references
        // here too, since a downstream router may treat them as authorities.
        if request.target_form() != TargetForm::Origin || !Self::accepts_target(target) {
            return Err(RequestRefusal::UnsupportedTarget);
        }
        if request.framing() != BodyFraming::None {
            return Err(RequestRefusal::UnexpectedBody);
        }
        let authority = request
            .authority()
            .and_then(|authority| WebAuthority::try_from(authority).ok())
            .ok_or(RequestRefusal::InvalidHost)?;
        let host = authority.as_str();
        let mut upgrade = Listed::default();
        let mut connection = Listed::default();
        let mut origin = Singleton::default();
        let mut key = Singleton::default();
        let mut version = Singleton::default();
        let mut offer = grammar::Offers::new();
        let mut protocol_field = false;
        let mut extension_field = false;
        let mut extension_offered = false;
        for (name, value) in request.headers() {
            if name.eq_ignore_ascii_case(fields::UPGRADE) {
                upgrade.read(value, fields::WEBSOCKET.as_bytes(), grammar::is_protocol);
            } else if connection.connection_field(name, value) {
                continue;
            } else if straumr_http_core::fields::expects_continue(name.as_bytes(), value) {
                // RFC 9110 sections 7.8 and 10.1.1. A 100 would have
                // to precede the 101, but this GET cannot have content.
                return Err(RequestRefusal::UnexpectedBody);
            } else if name.eq_ignore_ascii_case(fields::KEY_FIELD) {
                key.add(value);
            } else if name.eq_ignore_ascii_case(fields::VERSION_FIELD) {
                version.add(value);
            } else if name.eq_ignore_ascii_case(fields::ORIGIN) {
                origin.add(value);
            } else if name.eq_ignore_ascii_case(fields::EXTENSIONS_FIELD) {
                extension_field = true;
                for member in grammar::list_elements(value) {
                    if !grammar::is_extension(member) {
                        return Err(RequestRefusal::InvalidExtension);
                    }
                    extension_offered = true;
                }
            } else if name.eq_ignore_ascii_case(fields::PROTOCOL_FIELD) {
                protocol_field = true;
                for p in grammar::list_elements(value) {
                    offer.insert(p).map_err(RequestRefusal::InvalidProtocol)?;
                }
            }
        }
        // Repeated fields form one list. Each 1# rule needs at least
        // one nonempty member across that whole list.
        let protocols = offer.tokens();
        if protocol_field && protocols.is_empty() {
            return Err(RequestRefusal::InvalidProtocol(SubprotocolFault::Empty));
        }
        if extension_field && !extension_offered {
            return Err(RequestRefusal::InvalidExtension);
        }
        match upgrade.outcome() {
            Listing::Found => {}
            Listing::Missing => return Err(RequestRefusal::MissingUpgrade),
            Listing::Malformed => return Err(RequestRefusal::InvalidUpgrade),
        }
        match connection.outcome() {
            Listing::Found => {}
            Listing::Missing => return Err(RequestRefusal::MissingConnectionUpgrade),
            Listing::Malformed => return Err(RequestRefusal::InvalidConnection),
        }
        // HTTP core says that a request asks for an upgrade by three facts, and all of them were
        // found above, by rules that are as strict. A test holds the two against each other.
        debug_assert!(request.is_upgrade());
        match version {
            Singleton::One(value) if value == fields::VERSION.as_bytes() => {}
            Singleton::One(_) => return Err(RequestRefusal::UnsupportedVersion),
            Singleton::Missing => return Err(RequestRefusal::MissingVersion),
            Singleton::Repeated => return Err(RequestRefusal::RepeatedVersion),
        }
        let key = match key {
            Singleton::One(key) => key,
            Singleton::Missing => return Err(RequestRefusal::MissingKey),
            Singleton::Repeated => return Err(RequestRefusal::RepeatedKey),
        };
        let key = EncodedNonce::parse(key).ok_or(RequestRefusal::InvalidKey)?;
        // Two Origins would let a policy check read one and a later layer
        // trust the other; refuse rather than pick.
        let origin = match origin {
            Singleton::Missing => None,
            Singleton::One(value) => Some(
                core::str::from_utf8(value)
                    .ok()
                    .filter(|value| is_visible(value.as_bytes()))
                    .ok_or(RequestRefusal::InvalidOrigin)?,
            ),
            Singleton::Repeated => return Err(RequestRefusal::RepeatedOrigin),
        };
        let len = target.len()
            + host.len()
            + origin.map_or(0, str::len)
            + protocols.iter().map(|p| p.len()).sum::<usize>();
        // One allocation for all the retained text and a comma per protocol. It is a part of a
        // head that whoever read it has held to a limit already.
        let mut buf = WipedText::default();
        let mut room = buf
            .grant(Allowance::exactly(len + protocols.len()), no_more)
            .map_err(|_| RequestRefusal::AllocationFailed)?;
        let mut end = 0;
        let mut push = |text: &str| {
            room.add(text);
            let start = end;
            end += text.len();
            Span { start, end }
        };
        let target = push(target);
        let host = push(host);
        // A name is what an authority begins with.
        let place = Place::from(authority).map_name(|name| Span {
            start: host.start,
            end: host.start + name.len(),
        });
        let origin = origin.map(&mut push);
        let start = push("").start;
        for token in protocols {
            push(token);
            push(",");
        }
        let offered = Span {
            start,
            end: push("").end,
        };
        Ok(Self {
            connection: number.unwrap_or_else(ConnectionId::next),
            accept: accept_key(key.bytes()),
            buf,
            target,
            host,
            place,
            origin,
            protocols: offered,
        })
    }

    /// Validates a request from its raw head bytes, for use without an HTTP
    /// layer: `Ok(None)` until the blank line ending the head has arrived,
    /// then the handshake and how many bytes were taken. Those after them
    /// are the connection's first frames: feed them to the
    /// [`Connection`].
    ///
    /// Empty lines before the request are skipped, as an HTTP server does
    /// (RFC 9112 section 2.2). They are among the bytes taken. Together with
    /// them the head may have [`ServerOpening::DEFAULT_MAX_REQUEST_HEAD`] bytes. For any other
    /// budget, and for a head that arrives in pieces, there is
    /// [`ServerOpening`](crate::ServerOpening). It must be
    /// strict HTTP/1.1: CRLF line endings (a bare LF is
    /// refused as soon as it arrives, a bare CR with the byte after it), `METHOD SP target SP HTTP/1.1`,
    /// token field names with no space before the colon, no line folding,
    /// no control bytes but tabs in values. Each call scans at most that many
    /// bytes, so calling it again after every read costs bounded work per
    /// read.
    ///
    /// # Errors
    ///
    /// [`RequestRefusal::HttpHead`], [`HeadTooLarge`](RequestRefusal::HeadTooLarge),
    /// and everything [`from_request`](Self::from_request) reports.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ServerHandshake;
    ///
    /// let request = b"GET /rpc HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUpgrade: websocket\r\n\
    ///     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    ///     Sec-WebSocket-Version: 13\r\n\r\n";
    /// // Not all of it has arrived yet.
    /// assert_eq!(ServerHandshake::from_head(&request[..40])?, None);
    /// let (handshake, len) = ServerHandshake::from_head(request)?.expect("complete");
    /// assert_eq!((handshake.target(), len), ("/rpc", request.len()));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_head(bytes: &[u8]) -> Result<Option<(Self, usize)>, RequestRefusal> {
        let mut scan = UpgradeHeadScan::default();
        let Parsed::Complete { head, len } = scan
            .request(bytes, ServerOpening::DEFAULT_MAX_REQUEST_HEAD)
            .map_err(head::request_error)?
        else {
            return Ok(None);
        };
        Ok(Some((Self::numbered(&head.view(), None)?, len)))
    }

    pub(super) fn place(&self) -> Place<&[u8]> {
        self.place.map_name(|name| self.at(name).as_bytes())
    }

    /// The number that the diagnostic events about this opening have, and those about the
    /// [`Connection`] that comes of it. It is new, or that of the connection that the HTTP server
    /// gave to [`AcceptPolicy::upgrade`]. Clones have the same.
    #[must_use]
    pub fn connection(&self) -> ConnectionId {
        self.connection
    }

    /// The `Sec-WebSocket-Accept` value for this request.
    ///
    /// # Examples
    ///
    /// See [`ServerHandshake`].
    #[must_use]
    pub fn accept_key(&self) -> &AcceptKey {
        &self.accept
    }

    /// The request target (the path and query), for routing.
    ///
    /// # Examples
    ///
    /// See [`from_request`](Self::from_request).
    #[must_use]
    pub fn target(&self) -> &str {
        self.at(self.target)
    }

    /// Whether this server accepts a request target. A general [`crate::WsUrl`]
    /// and an outbound request can retain two leading slashes for a remote server.
    #[must_use]
    pub fn accepts_target(target: &str) -> bool {
        target.starts_with('/')
            && !target.starts_with("//")
            && straumr_http_core::grammar::is_target_chars(target.as_bytes())
    }

    /// The `Host` field: compare it with this server's own authority before
    /// accepting.
    ///
    /// # Examples
    ///
    /// See [`from_request`](Self::from_request).
    #[must_use]
    pub fn host(&self) -> &str {
        self.at(self.host)
    }

    /// The `Origin` field, if the client sent one (browsers always do).
    /// RFC 6455 section 10.2: a server that only serves its own pages should
    /// refuse other origins, with `403`.
    ///
    /// # Examples
    ///
    /// See [`ServerHandshake`].
    #[must_use]
    pub fn origin(&self) -> Option<&str> {
        self.origin.map(|span| self.at(span))
    }

    /// The subprotocols the client offered, in its order of preference.
    ///
    /// # Examples
    ///
    /// See [`ServerHandshake`].
    pub fn protocols(&self) -> impl Iterator<Item = &str> {
        self.at(self.protocols).split_terminator(',')
    }

    /// The first protocol of the server's `preference` list that the client
    /// offered, or `None`. Protocols are tokens and compared exactly (case
    /// matters), so the server's order wins over the client's.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ServerHandshake;
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ///     ("Sec-WebSocket-Protocol", b"v1.rpc, v2.rpc"),
    /// ])?;
    /// assert_eq!(h.select_protocol(["v2.rpc", "v1.rpc"]), Some("v2.rpc"));
    /// assert_eq!(h.select_protocol(["V2.RPC"]), None);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn select_protocol<'p>(
        &self,
        preference: impl IntoIterator<Item = &'p str>,
    ) -> Option<&str> {
        self.selection(preference).map(|selection| selection.token)
    }
    pub(super) fn at(&self, span: Span) -> &str {
        &self.buf[span.start..span.end]
    }
    pub(super) fn selection<'p>(
        &self,
        preference: impl IntoIterator<Item = &'p str>,
    ) -> Option<Selection<'_>> {
        for preferred in preference {
            let mut start = self.protocols.start;
            for token in self.protocols() {
                let end = start + token.len();
                if token == preferred {
                    return Some(Selection {
                        span: Span { start, end },
                        token,
                    });
                }
                start = end + 1;
            }
        }
        None
    }
}

impl ServerHandshake {
    /// Applies `policy`, appends the `101` response with the selected
    /// subprotocol to `out`, and returns the server [`Connection`] with the
    /// policy's limits.
    ///
    /// # Errors
    ///
    /// As [`AcceptPolicy::check`], and [`RequestRefusal::AllocationFailed`]. Nothing is written. Answer with
    /// [`RequestRefusal::write_response`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, RequestRefusal, ServerHandshake};
    ///
    /// let request = b"GET / HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\n\
    ///     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    ///     Sec-WebSocket-Version: 13\r\nOrigin: https://evil.example\r\n\r\n";
    /// let (h, _) = ServerHandshake::from_head(request)?.expect("complete");
    /// let mut out = Vec::new();
    /// let refused = h.accept(&AcceptPolicy::new(), &mut out).unwrap_err();
    /// assert_eq!(refused, RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin));
    /// refused.write_response(&mut out);
    /// assert!(out.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn accept(
        self,
        policy: &AcceptPolicy,
        out: &mut Vec<u8>,
    ) -> Result<(Connection, crate::opening::server::Negotiated), RequestRefusal> {
        let decision = policy.check(&self)?;
        let selected = decision.selected_span();
        decision.try_write_response(out)?;
        Ok((
            decision.into_connection(),
            crate::opening::server::Negotiated::new(self, selected),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc_headers() -> [(&'static str, &'static [u8]); 5] {
        [
            ("Host", b"server.example.com"),
            ("Upgrade", b"websocket"),
            ("Connection", b"keep-alive, Upgrade"),
            ("Sec-WebSocket-Version", b"13"),
            ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
        ]
    }

    fn without(i: usize) -> Vec<(&'static str, &'static [u8])> {
        rfc_headers()
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, h)| *h)
            .collect()
    }

    #[test]
    fn test_accept_key_rfc_sample_matches() {
        assert_eq!(
            accept_key(b"dGhlIHNhbXBsZSBub25jZQ==").as_str(),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(
            std::format!("{}", accept_key(b"dGhlIHNhbXBsZSBub25jZQ==")),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn test_server_invalid_requests_refused() {
        let ok = rfc_headers();
        assert!(ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", ok).is_ok());
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::POST, "/", ok),
            Err(RequestRefusal::NotGet)
        );
        assert_eq!(
            ServerHandshake::from_request(&"get".parse().unwrap(), "/", ok),
            Err(RequestRefusal::NotGet)
        );
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/a b", ok),
            Err(RequestRefusal::HttpHead(
                straumr_http_core::HttpRule::InvalidTarget
            ))
        );
        let expect = [
            RequestRefusal::MissingHost,
            RequestRefusal::MissingUpgrade,
            RequestRefusal::MissingConnectionUpgrade,
            RequestRefusal::MissingVersion,
            RequestRefusal::MissingKey,
        ];
        for (i, e) in expect.into_iter().enumerate() {
            assert_eq!(
                ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", without(i)),
                Err(e)
            );
        }
        let mut twice: Vec<(&str, &[u8])> = ok.to_vec();
        twice.push(("sec-websocket-key", b"dGhlIHNhbXBsZSBub25jZQ=="));
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", twice),
            Err(RequestRefusal::RepeatedKey)
        );
        let mut two_versions: Vec<(&str, &[u8])> = ok.to_vec();
        two_versions.push(("sec-websocket-version", b"13"));
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", two_versions),
            Err(RequestRefusal::RepeatedVersion)
        );
        for bad_version in [&b"8"[..], b"13, 8", b"013", b""] {
            let mut h = without(3);
            h.push(("Sec-WebSocket-Version", bad_version));
            assert_eq!(
                ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h),
                Err(RequestRefusal::UnsupportedVersion),
                "{bad_version:?}"
            );
        }
        for bad_key in [
            &b"dGhlIHNhbXBsZSBub25jZQ"[..],
            b"dGhlIHNhbXBsZSBub25jZR==",
            b"AAAA",
            b"dGhlIHNhbXBsZSBub25jZSE=",
            b"dGhlIHNhbXBsZSBub25jZQ==AAAA",
            b"",
        ] {
            let mut h = without(4);
            h.push(("Sec-WebSocket-Key", bad_key));
            assert_eq!(
                ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h),
                Err(RequestRefusal::InvalidKey),
                "{bad_key:?}"
            );
        }
        let mut proto: Vec<(&str, &[u8])> = ok.to_vec();
        proto.push(("Sec-WebSocket-Protocol", b"a b"));
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", proto),
            Err(RequestRefusal::InvalidProtocol(
                SubprotocolFault::Malformed(0)
            ))
        );
        // More than 64 offered protocols are refused rather than stored.
        let list = (0..65).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        let mut proto: Vec<(&str, &[u8])> = ok.to_vec();
        proto.push(("Sec-WebSocket-Protocol", list.as_bytes()));
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", proto),
            Err(RequestRefusal::InvalidProtocol(SubprotocolFault::TooMany {
                count: 65,
                limit: 64
            }))
        );
        // Offers across several fields accumulate, in order.
        let mut proto: Vec<(&str, &[u8])> = ok.to_vec();
        proto.push(("Sec-WebSocket-Protocol", b"a, , b"));
        proto.push(("sec-websocket-protocol", b"c"));
        let h = ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", proto).unwrap();
        assert_eq!(h.protocols().collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(h.origin(), None);
    }

    #[test]
    fn test_server_lists_rfc9110_quote_aware() {
        let with = |name: &'static str, value: &'static [u8]| {
            let mut h: Vec<(&str, &[u8])> = rfc_headers().to_vec();
            h.push((name, value));
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h)
        };
        // A comma inside a quoted string does not split, and a quoted
        // string is not a token.
        assert_eq!(
            with("Sec-WebSocket-Protocol", b"\"a,b\""),
            Err(RequestRefusal::InvalidProtocol(
                SubprotocolFault::Malformed(0)
            ))
        );
        // An unterminated quote or a control byte is not a list at all.
        assert_eq!(
            with("Sec-WebSocket-Protocol", b"chat, \"x"),
            Err(RequestRefusal::InvalidProtocol(
                SubprotocolFault::Malformed(1)
            ))
        );
        // The index goes on from one field to the next, and so does the search for a repetition.
        for (value, fault) in [
            (&b"c, a"[..], SubprotocolFault::Repeated(2)),
            (b"c, d e", SubprotocolFault::Malformed(2)),
        ] {
            let mut h: Vec<(&str, &[u8])> = rfc_headers().to_vec();
            h.push(("Sec-WebSocket-Protocol", b"a"));
            h.push(("Sec-WebSocket-Protocol", value));
            assert_eq!(
                ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h),
                Err(RequestRefusal::InvalidProtocol(fault))
            );
        }
        assert_eq!(
            with("Sec-WebSocket-Protocol", b",,"),
            Err(RequestRefusal::InvalidProtocol(SubprotocolFault::Empty))
        );
        assert_eq!(
            with("Sec-WebSocket-Protocol", b"chat\x00"),
            Err(RequestRefusal::HttpHead(
                straumr_http_core::HttpRule::InvalidHeaderValue
            ))
        );
        // `upgrade` inside quotes or a comment is not the token.
        let mut h = without(2);
        h.push(("Connection", b"\"upgrade\""));
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h),
            Err(RequestRefusal::InvalidConnection)
        );
        let mut h = without(1);
        h.push(("Upgrade", b"(websocket) h2c"));
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h),
            Err(RequestRefusal::InvalidUpgrade)
        );
        // A list that does not parse holds nothing (fail closed).
        let mut h = without(1);
        h.push(("Upgrade", b"websocket, \"x"));
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h),
            Err(RequestRefusal::InvalidUpgrade)
        );
        // Empty elements are fine; a member that is no token spoils the
        // field, and the whole request, whatever another field says.
        let mut h = without(2);
        h.push(("Connection", b"keep-alive, , Upgrade"));
        assert!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h.clone()).is_ok()
        );
        for bad in [&b"keep-alive (legacy), Upgrade"[..], b"a b", b"\"x"] {
            let mut h = h.clone();
            h.push(("Connection", bad));
            assert_eq!(
                ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h),
                Err(RequestRefusal::InvalidConnection)
            );
        }
        for (value, ok) in [
            (&b"HTTP/2.0, websocket"[..], true),
            (b"websocket, a b", false),
        ] {
            let mut h = without(1);
            h.push(("Upgrade", value));
            assert_eq!(
                ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h).is_ok(),
                ok
            );
        }
        for host in [&b"a/b"[..], b"u@a", b"a b", b"", b"a:99999"] {
            let mut h = without(0);
            h.push(("Host", host));
            assert_eq!(
                ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", h),
                Err(RequestRefusal::InvalidHost)
            );
        }
        assert_eq!(
            ServerHandshake::from_request(&straumr_http_core::Method::GET, "/a#b", rfc_headers()),
            Err(RequestRefusal::HttpHead(
                straumr_http_core::HttpRule::InvalidTarget
            ))
        );
    }

    /// Whatever passes as an opening is an upgrade for HTTP core too, so it needs no check of its
    /// own. The other way around does not hold.
    #[test]
    fn an_opening_is_an_upgrade_for_http_too() {
        let mut opened = 0;
        let connections = [
            &b"upgrade"[..],
            b"a, UPGRADE",
            b"\"a,upgrade\"",
            b"close, upgrade",
            b"a",
        ];
        let upgrades = [
            &b"websocket"[..],
            b"a/1, WebSocket",
            b"websocket/13",
            b"h2c, websocket",
            b"a",
        ];
        for version in ["1.0", "1.1"] {
            for connection in connections {
                for upgrade in upgrades {
                    let mut wire = format!("GET / HTTP/{version}\r\nHost: a\r\n").into_bytes();
                    for (name, value) in [
                        ("Connection", connection),
                        ("Upgrade", upgrade),
                        ("Sec-WebSocket-Version", b"13"),
                        ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
                    ] {
                        wire.extend_from_slice(&[name.as_bytes(), b": ", value, b"\r\n"].concat());
                    }
                    wire.extend_from_slice(b"\r\n");
                    let mut scan = UpgradeHeadScan::default();
                    let Ok(Parsed::Complete { head, .. }) = scan.request(&wire, 4096) else {
                        panic!("valid HTTP")
                    };
                    if ServerHandshake::from_http(&head.view()).is_ok() {
                        assert!(head.view().is_upgrade());
                        opened += 1;
                    }
                }
            }
        }
        assert!(opened >= 6, "{opened}");
    }
}
