//! The opening handshake (RFC 6455 section 4): validating a client's
//! upgrade request, computing `Sec-WebSocket-Accept`, writing the `101`
//! response, and the client's side of the same exchange.
//!
//! Two ways in, with the same rules behind both:
//!
//! - **Behind an HTTP layer** ([`ServerHandshake::from_request`],
//!   [`ClientHandshake::verify`]): the method, target, and header fields as
//!   `(name, value)` pairs, which any HTTP server can
//!   produce.
//! - **Standalone over raw bytes** ([`ServerHandshake::from_head`],
//!   [`ClientHandshake::verify_head`]): the head as it came off the socket,
//!   read by the strict, bounded reader in `head.rs`.

use core::fmt;
use std::{
    string::{String, ToString},
    vec::Vec,
};

use crate::{
    conn::Connection,
    error::HandshakeError,
    grammar::{self, is_token},
    head::{self, is_visible},
    keepalive::Keepalive,
    keys::{Entropy, opening_nonce},
    limits::Limits,
};
use straumr_tls::hash::{Digest, Sha1};

/// The GUID RFC 6455 section 1.3 appends to the client's key.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// A `Sec-WebSocket-Accept` value: base64 of
/// `SHA-1(key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")`, always 28 ASCII
/// characters.
///
/// # Examples
///
/// ```
/// let accept = straumr_ws::accept_key(b"dGhlIHNhbXBsZSBub25jZQ==");
/// assert_eq!(accept.as_str(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="); // RFC 6455 section 1.3
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AcceptKey([u8; 28]);

impl AcceptKey {
    /// The value as text.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::accept_key(b"x").as_str().len(), 28);
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }

    /// The value as bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::accept_key(b"x").as_bytes().len(), 28);
    /// ```
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AcceptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AcceptKey").field(&self.as_str()).finish()
    }
}

impl fmt::Display for AcceptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Computes the `Sec-WebSocket-Accept` value for a client's
/// `Sec-WebSocket-Key`. Validation of the key is
/// [`ServerHandshake`]'s job; this is the bare computation.
///
/// # Examples
///
/// ```
/// assert_eq!(
///     straumr_ws::accept_key(b"dGhlIHNhbXBsZSBub25jZQ==").as_str(),
///     "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
/// );
/// ```
#[must_use]
pub fn accept_key(key: &[u8]) -> AcceptKey {
    let mut h = Sha1::new();
    h.update(key);
    h.update(GUID);
    let digest = h.finalize();
    AcceptKey(encode_base64(&digest))
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn is_opening_key(key: &[u8]) -> bool {
    // A 16-byte nonce uses 21 full sextets and two bits in the last
    // sextet. Its four unused bits must be zero before the two pads.
    let [prefix @ .., tail, b'=', b'='] = key else {
        return false;
    };
    prefix.len() == 21
        && prefix.iter().all(|byte| BASE64_ALPHABET.contains(byte))
        && matches!(tail, b'A' | b'Q' | b'g' | b'w')
}

fn encode_base64<const N: usize>(input: &[u8]) -> [u8; N] {
    assert_eq!(N, input.len().div_ceil(3) * 4);
    let mut output = [b'='; N];
    for (bytes, encoded) in input.chunks(3).zip(output.as_chunks_mut::<4>().0) {
        let a = bytes[0];
        let b = bytes.get(1).copied().unwrap_or(0);
        let c = bytes.get(2).copied().unwrap_or(0);
        encoded[0] = BASE64_ALPHABET[usize::from(a >> 2)];
        encoded[1] = BASE64_ALPHABET[usize::from((a & 3) << 4 | b >> 4)];
        if bytes.len() >= 2 {
            encoded[2] = BASE64_ALPHABET[usize::from((b & 15) << 2 | c >> 6)];
        }
        if bytes.len() == 3 {
            encoded[3] = BASE64_ALPHABET[usize::from(c & 63)];
        }
    }
    output
}

/// One member looked for in the `#rule` lists of every field of a name. A
/// member that is not well formed spoils them all (fail closed).
#[derive(Default)]
struct Listed {
    found: bool,
    spoiled: bool,
}

impl Listed {
    /// Reads one field: `token` is compared ASCII case-insensitively, and
    /// `valid` is the grammar of a member.
    fn read(&mut self, value: &[u8], token: &[u8], valid: fn(&[u8]) -> bool) {
        for member in grammar::list(value) {
            self.found |= member.eq_ignore_ascii_case(token);
            self.spoiled |= !valid(member);
        }
    }

    fn ok(&self) -> bool {
        self.found && !self.spoiled
    }
}

/// Whether the comma list `value` is `websocket` alone (ASCII
/// case-insensitive): a client fails a response whose `Upgrade` names
/// anything else (RFC 6455 section 4.1).
fn only_websocket(value: &[u8]) -> bool {
    let mut members = grammar::list(value).peekable();
    members.peek().is_some() && members.all(|m| m.eq_ignore_ascii_case(b"websocket"))
}

/// A path and query, with no fragment.
fn is_target(s: &str) -> bool {
    s.starts_with('/') && is_visible(s.as_bytes()) && !s.contains('#')
}

/// A validated opening request, ready to be accepted.
///
/// It carries what a server decides policy on: the [`target`](Self::target)
/// to route, the [`host`](Self::host) to check against its own authority
/// (DNS-rebinding defense), and the [`origin`](Self::origin) to check
/// against the pages allowed to connect (cross-site WebSocket hijacking
/// defense). Refuse with `403` when a check fails; this crate makes no
/// policy decision itself.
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
/// handshake.write_response(Some("chat"), &mut response)?;
/// assert!(response.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
/// # Ok::<(), straumr_ws::HandshakeError>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ServerHandshake {
    accept: AcceptKey,
    /// One allocation for everything kept: the target, `Host`, `Origin`,
    /// and the offered protocols joined by `,`, in that order.
    buf: String,
    /// Where each part of `buf` ends: target, host, origin, protocols.
    ends: [usize; 4],
    has_origin: bool,
}

impl fmt::Debug for ServerHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // budget: max_head: the request's protocols, at most `MAX_PROTOCOLS`.
        f.debug_struct("ServerHandshake")
            // The path only: a query string can carry a token.
            .field("path", &self.target().split('?').next().unwrap_or(""))
            .field("host", &self.host())
            .field("origin", &self.origin())
            .field("protocols", &self.protocols().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Whether `name` is a field the handshake writes itself, so a caller may
/// not add it: `host`, `upgrade`, `connection`, any `sec-websocket-*`, and
/// the body framing fields.
fn reserved(name: &str) -> bool {
    [
        "host",
        "upgrade",
        "connection",
        "content-length",
        "transfer-encoding",
        "origin",
    ]
    .iter()
    .any(|r| name.eq_ignore_ascii_case(r))
        || name
            .get(..14)
            .is_some_and(|p| p.eq_ignore_ascii_case("sec-websocket-"))
}

/// Checks an extra header: a token name that is not reserved, and a field
/// value with no control bytes.
fn check_extra(name: &str, value: &[u8]) -> Result<(), HandshakeError> {
    if !is_token(name.as_bytes())
        || reserved(name)
        || !grammar::is_field_value(value)
        || value.first().is_some_and(|b| *b == b' ' || *b == b'\t')
        || value.last().is_some_and(|b| *b == b' ' || *b == b'\t')
    {
        return Err(HandshakeError::InvalidExtraHeader);
    }
    Ok(())
}

impl ServerHandshake {
    /// The largest request head [`from_head`](Self::from_head) accepts, and
    /// the largest response head
    /// [`ClientHandshake::verify_head`] accepts: 16 KiB.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::ServerHandshake::MAX_HEAD, 16 * 1024);
    /// ```
    pub const MAX_HEAD: usize = head::MAX_HEAD;

    /// The most subprotocols accepted from one request, over all its
    /// `Sec-WebSocket-Protocol` fields; one more is
    /// [`HandshakeError::InvalidProtocol`].
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::ServerHandshake::MAX_PROTOCOLS, 64);
    /// ```
    pub const MAX_PROTOCOLS: usize = 64;

    /// Validates a client's opening request (RFC 6455 section 4.2.1) from
    /// its method, request target, and header fields, as an HTTP layer
    /// parsed them.
    ///
    /// Checked: the method is `GET`; the target is visible ASCII; exactly
    /// one `Host`; `Upgrade` lists `websocket` and `Connection` lists
    /// `upgrade` (case-insensitive, in any field of that name);
    /// exactly one `Sec-WebSocket-Version`, equal to `13`; exactly one
    /// `Sec-WebSocket-Key`, the canonical base64 of 16 bytes; at most one
    /// `Origin`; every offered subprotocol a token, at most 64; no body (no
    /// `Transfer-Encoding`, no `Content-Length` other than `0`), because the
    /// bytes after the head are the first frames. The HTTP
    /// layer is trusted for the rest (an HTTP/1.1 request, well-formed
    /// fields); [`from_head`](Self::from_head) checks those too.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::NotGet`], [`MalformedHead`](HandshakeError::MalformedHead)
    /// (bad target), [`InvalidHost`](HandshakeError::InvalidHost),
    /// [`MissingUpgrade`](HandshakeError::MissingUpgrade),
    /// [`MissingConnectionUpgrade`](HandshakeError::MissingConnectionUpgrade),
    /// [`UnsupportedVersion`](HandshakeError::UnsupportedVersion),
    /// [`MissingKey`](HandshakeError::MissingKey),
    /// [`InvalidKey`](HandshakeError::InvalidKey),
    /// [`InvalidOrigin`](HandshakeError::InvalidOrigin),
    /// [`InvalidProtocol`](HandshakeError::InvalidProtocol),
    /// [`UnexpectedBody`](HandshakeError::UnexpectedBody). Answer with
    /// [`HandshakeError::write_response`].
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
    /// let handshake = ServerHandshake::from_request("GET", "/rpc", headers)?;
    /// assert_eq!(handshake.target(), "/rpc");
    /// assert_eq!(handshake.host(), "127.0.0.1:8080");
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    pub fn from_request<'h, I>(
        method: &str,
        target: &str,
        headers: I,
    ) -> Result<Self, HandshakeError>
    where
        I: IntoIterator<Item = (&'h str, &'h [u8])>,
    {
        if method != "GET" {
            return Err(HandshakeError::NotGet);
        }
        // Origin-form only: a resource name starting with `/` (RFC 6455
        // section 4.1). An absolute-form target would carry an authority
        // that HTTP says to use instead of `Host`, so the Host policy would
        // check a value the target overrides; `*` and authority-form are
        // not WebSocket requests.
        if target.starts_with("//") || !is_target(target) {
            return Err(HandshakeError::MalformedHead);
        }
        let mut upgrade = Listed::default();
        let mut connection = Listed::default();
        let (mut hosts, mut host): (usize, &[u8]) = (0, &[]);
        let (mut origins, mut origin): (usize, &[u8]) = (0, &[]);
        let (mut keys, mut key): (usize, &[u8]) = (0, &[]);
        let (mut versions, mut version_ok) = (0usize, false);
        let mut body = false;
        // Borrowed until the record is built, so it takes one allocation.
        let mut protocols: [&[u8]; Self::MAX_PROTOCOLS] = [&[]; Self::MAX_PROTOCOLS];
        let mut protocol_count = 0usize;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host") {
                hosts += 1;
                host = value;
            } else if name.eq_ignore_ascii_case("upgrade") {
                upgrade.read(value, b"websocket", grammar::is_protocol);
            } else if name.eq_ignore_ascii_case("connection") {
                connection.read(value, b"upgrade", is_token);
            } else if name.eq_ignore_ascii_case("sec-websocket-key") {
                keys += 1;
                key = value;
            } else if name.eq_ignore_ascii_case("sec-websocket-version") {
                versions += 1;
                version_ok = value == b"13";
            } else if name.eq_ignore_ascii_case("origin") {
                origins += 1;
                origin = value;
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                body = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                // Only a lone `0` declares no body; anything else (another
                // number, a list, garbage) is refused, never interpreted.
                body |= value != b"0";
            } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
                for p in grammar::list(value) {
                    let Some(slot) = protocols.get_mut(protocol_count) else {
                        return Err(HandshakeError::InvalidProtocol);
                    };
                    if !is_token(p) {
                        return Err(HandshakeError::InvalidProtocol);
                    }
                    *slot = p;
                    protocol_count += 1;
                }
            }
        }
        if body {
            return Err(HandshakeError::UnexpectedBody);
        }
        if hosts != 1 || grammar::HostPort::parse(host).is_none() {
            return Err(HandshakeError::InvalidHost);
        }
        if !upgrade.ok() {
            return Err(HandshakeError::MissingUpgrade);
        }
        if !connection.ok() {
            return Err(HandshakeError::MissingConnectionUpgrade);
        }
        if versions != 1 || !version_ok {
            return Err(HandshakeError::UnsupportedVersion);
        }
        if keys != 1 {
            return Err(HandshakeError::MissingKey);
        }
        if !is_opening_key(key) {
            return Err(HandshakeError::InvalidKey);
        }
        // Two Origins would let a policy check read one and a later layer
        // trust the other; refuse rather than pick.
        if origins > 1 || (origins == 1 && !is_visible(origin)) {
            return Err(HandshakeError::InvalidOrigin);
        }
        let protocols = protocols.get(..protocol_count).unwrap_or(&[]);
        let origin = if origins == 1 { origin } else { &[] };
        let len = target.len()
            + host.len()
            + origin.len()
            + protocols.iter().map(|p| p.len() + 1).sum::<usize>();
        // budget: max_head: the record holds parts of a head of at most
        // `MAX_HEAD` bytes, in one allocation.
        let mut buf = String::with_capacity(len);
        let mut ends = [0usize; 4];
        let push = |bytes: &[u8], buf: &mut String| -> Result<(), HandshakeError> {
            // Every part was checked to be ASCII (visible or tokens), so this
            // never fails.
            let text = core::str::from_utf8(bytes).map_err(|_| HandshakeError::MalformedHead)?;
            buf.push_str(text);
            Ok(())
        };
        push(target.as_bytes(), &mut buf)?;
        ends[0] = buf.len();
        push(host, &mut buf)?;
        ends[1] = buf.len();
        push(origin, &mut buf)?;
        ends[2] = buf.len();
        for (i, p) in protocols.iter().enumerate() {
            if i > 0 {
                buf.push(',');
            }
            push(p, &mut buf)?;
        }
        ends[3] = buf.len();
        Ok(Self {
            accept: accept_key(key),
            buf,
            ends,
            has_origin: origins == 1,
        })
    }

    /// Validates a request from its raw head bytes, for use without an HTTP
    /// layer: `Ok(None)` until the blank line ending the head has arrived,
    /// then the handshake and the head's length in bytes. Bytes after the
    /// head are the connection's first frames: feed them to the
    /// [`Connection`](crate::Connection).
    ///
    /// The head must be strict HTTP/1.1 and at most
    /// [`MAX_HEAD`](Self::MAX_HEAD) bytes: CRLF line endings (a bare CR or
    /// LF is refused as soon as it arrives), `METHOD SP target SP HTTP/1.1`,
    /// token field names with no space before the colon, no line folding,
    /// no control bytes in values. Each call scans at most `MAX_HEAD`
    /// bytes, so calling it again after every read costs bounded work per
    /// read.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::MalformedHead`], [`HeadTooLarge`](HandshakeError::HeadTooLarge),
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
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    pub fn from_head(bytes: &[u8]) -> Result<Option<(Self, usize)>, HandshakeError> {
        let Some(head) = head::split(bytes)? else {
            return Ok(None);
        };
        let (method, target) =
            head::request_line(head.first).ok_or(HandshakeError::MalformedHead)?;
        let handshake = Self::from_request(method, target, head.fields())?;
        Ok(Some((handshake, head.len)))
    }

    /// Part `i` of the record (see `ends`).
    fn part(&self, i: usize) -> &str {
        let start = match i {
            0 => 0,
            _ => self.ends.get(i - 1).copied().unwrap_or(0),
        };
        let end = self.ends.get(i).copied().unwrap_or(start);
        self.buf.get(start..end).unwrap_or("")
    }

    fn offered(&self, protocol: &str) -> bool {
        self.protocols().any(|offered| offered == protocol)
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
        self.part(0)
    }

    /// The `Host` field: compare it with this server's own authority before
    /// accepting.
    ///
    /// # Examples
    ///
    /// See [`from_request`](Self::from_request).
    #[must_use]
    pub fn host(&self) -> &str {
        self.part(1)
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
        self.has_origin.then(|| self.part(2))
    }

    /// The subprotocols the client offered, in its order of preference.
    ///
    /// # Examples
    ///
    /// See [`ServerHandshake`].
    pub fn protocols(&self) -> impl Iterator<Item = &str> {
        self.part(3).split(',').filter(|p| !p.is_empty())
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
    /// let h = ServerHandshake::from_request("GET", "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ///     ("Sec-WebSocket-Protocol", b"v1.rpc, v2.rpc"),
    /// ])?;
    /// assert_eq!(h.select_protocol(["v2.rpc", "v1.rpc"]), Some("v2.rpc"));
    /// assert_eq!(h.select_protocol(["V2.RPC"]), None);
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    #[must_use]
    pub fn select_protocol<'p>(
        &self,
        preference: impl IntoIterator<Item = &'p str>,
    ) -> Option<&str> {
        preference
            .into_iter()
            .find_map(|preferred| self.protocols().find(|offered| *offered == preferred))
    }

    /// Writes the `101` with the selected `protocol` and `extra` response
    /// headers (a `Set-Cookie`, a server name). Extra headers are validated: a token name that is not
    /// one the handshake writes itself (`upgrade`, `connection`,
    /// `sec-websocket-*`, ...), and a value with no control bytes and no
    /// surrounding whitespace.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::InvalidProtocol`] for a protocol that was not
    /// offered; [`HandshakeError::InvalidExtraHeader`] for a bad extra header.
    /// Nothing is written then.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{HandshakeError, ServerHandshake};
    ///
    /// let h = ServerHandshake::from_request("GET", "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let mut out = Vec::new();
    /// h.write_response_with(None, &[("x-served-by", b"edge-1")], &mut out)?;
    /// assert!(out.ends_with(b"x-served-by: edge-1\r\n\r\n"));
    /// let bad = h.write_response_with(None, &[("Upgrade", b"h2c")], &mut out);
    /// assert_eq!(bad, Err(HandshakeError::InvalidExtraHeader));
    /// # Ok::<(), HandshakeError>(())
    /// ```
    pub fn write_response_with(
        &self,
        protocol: Option<&str>,
        extra: &[(&str, &[u8])],
        out: &mut Vec<u8>,
    ) -> Result<(), HandshakeError> {
        for (name, value) in extra {
            check_extra(name, value)?;
        }
        self.write_response(protocol, out)?;
        // Insert the extra fields before the blank line that ends the head.
        let end = out.len() - 2;
        let mut tail = Vec::new();
        for (name, value) in extra {
            // budget: caller: the extra headers the caller passes
            tail.extend_from_slice(name.as_bytes());
            tail.extend_from_slice(b": ");
            tail.extend_from_slice(value);
            tail.extend_from_slice(b"\r\n");
        }
        let _ = out.splice(end..end, tail);
        Ok(())
    }

    /// The `101` response's header fields as `(name, value)` pairs, for an
    /// HTTP server that writes the status line itself: `upgrade`, `connection`,
    /// `sec-websocket-accept`, and `sec-websocket-protocol` when one is
    /// selected.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::InvalidProtocol`] for a protocol that was not
    /// offered.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, ServerHandshake};
    ///
    /// let h = ServerHandshake::from_request("GET", "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ///     ("Sec-WebSocket-Protocol", b"chat"), ("Origin", b"http://a"),
    /// ])?;
    /// let decision = AcceptPolicy::new().with_protocols(&["chat"])?.check(&h)?;
    /// let fields: Vec<_> = h.response_fields(decision.protocol)?.collect();
    /// assert_eq!(fields, [
    ///     ("upgrade", &b"websocket"[..]),
    ///     ("connection", b"upgrade"),
    ///     ("sec-websocket-accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    ///     ("sec-websocket-protocol", b"chat"),
    /// ]);
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    pub fn response_fields<'s>(
        &'s self,
        protocol: Option<&'s str>,
    ) -> Result<ResponseFields<'s>, HandshakeError> {
        if protocol.is_some_and(|p| !self.offered(p)) {
            return Err(HandshakeError::InvalidProtocol);
        }
        Ok(ResponseFields {
            accept: self.accept.as_bytes(),
            protocol,
            next: 0,
        })
    }

    /// Writes the complete `101 Switching Protocols` response, selecting
    /// `protocol` (which must be one the client offered) or none. No
    /// extension is ever accepted. An HTTP server that writes the status line
    /// itself sends [`response_fields`](Self::response_fields) instead.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::InvalidProtocol`] when `protocol` was not offered.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ServerHandshake;
    ///
    /// let h = ServerHandshake::from_request("GET", "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let mut out = Vec::new();
    /// h.write_response(None, &mut out)?;
    /// assert_eq!(out, b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\
    ///     connection: upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
    /// assert!(h.write_response(Some("chat"), &mut out).is_err());
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    pub fn write_response(
        &self,
        protocol: Option<&str>,
        out: &mut Vec<u8>,
    ) -> Result<(), HandshakeError> {
        if protocol.is_some_and(|p| !self.offered(p)) {
            return Err(HandshakeError::InvalidProtocol);
        }
        // budget: max_head: fixed lines, the accept value, and one protocol from the request
        out.extend_from_slice(
            b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: ",
        );
        out.extend_from_slice(self.accept.as_bytes());
        out.extend_from_slice(b"\r\n");
        if let Some(p) = protocol {
            out.extend_from_slice(b"sec-websocket-protocol: ");
            out.extend_from_slice(p.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        Ok(())
    }
}

/// The header fields of a `101` response, from
/// [`ServerHandshake::response_fields`].
///
/// # Examples
///
/// See [`ServerHandshake::response_fields`].
#[derive(Clone, Debug)]
pub struct ResponseFields<'s> {
    accept: &'s [u8],
    protocol: Option<&'s str>,
    next: u8,
}

impl<'s> Iterator for ResponseFields<'s> {
    type Item = (&'static str, &'s [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let item = match self.next {
                0 => Some(("upgrade", &b"websocket"[..])),
                1 => Some(("connection", &b"upgrade"[..])),
                2 => Some(("sec-websocket-accept", self.accept)),
                3 => self
                    .protocol
                    .map(|p| ("sec-websocket-protocol", p.as_bytes())),
                _ => return None,
            };
            self.next += 1;
            if item.is_some() {
                return item;
            }
        }
    }
}

/// The client side of the opening handshake: the request to send and the
/// check of the server's response.
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, ServerHandshake};
///
/// let client = ClientHandshake::with_nonce(*b"the sample nonce");
/// assert_eq!(client.key(), "dGhlIHNhbXBsZSBub25jZQ==");
/// let mut request = Vec::new();
/// client.write_request("server.example.com", "/chat", &mut request)?;
/// assert!(request.starts_with(b"GET /chat HTTP/1.1\r\nhost: server.example.com\r\n"));
///
/// // The server's side, then its response checked from raw bytes.
/// let (server, _) = ServerHandshake::from_head(&request)?.expect("complete");
/// let mut response = Vec::new();
/// server.write_response(None, &mut response)?;
/// let (verified, len) = client.verify_head(&response)?.expect("complete");
/// assert_eq!((verified.protocol, len), (None, response.len()));
/// // The client connection. The seed must come from a cryptographic source;
/// // `connection` draws one from the OS.
/// let conn = client.connection_with_seed([7; 32]);
/// assert_eq!(conn.role(), straumr_ws::Role::Client);
/// # Ok::<(), straumr_ws::HandshakeError>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ClientHandshake {
    opening: Option<([u8; 24], AcceptKey)>,
    protocols: Vec<String>,
    origin: Option<String>,
    /// Extra request headers, validated at write.
    headers: Vec<(String, Vec<u8>)>,
    /// What the resulting connection starts with.
    limits: Limits,
    keepalive: Keepalive,
}

impl ClientHandshake {
    /// A handshake with a fresh 16-byte nonce from the operating system's
    /// cryptographic random source.
    ///
    /// The OS source can fail (a sandbox that filters the system call). This
    /// constructor then fails closed: [`write_request`](Self::write_request)
    /// returns [`HandshakeError::RandomUnavailable`] and writes nothing; it
    /// never falls back to a predictable nonce and never panics. Use
    /// [`try_new`](Self::try_new) to see the failure up front.
    ///
    /// # Examples
    ///
    /// ```
    /// let a = straumr_ws::ClientHandshake::new();
    /// let b = straumr_ws::ClientHandshake::new();
    /// assert_ne!(a.key(), b.key());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::try_new().unwrap_or_else(|_| Self::template())
    }

    /// A handshake with a fresh nonce from the operating system's
    /// cryptographic random source, or an error when that source fails.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::RandomUnavailable`].
    ///
    /// # Examples
    ///
    /// ```
    /// let client = straumr_ws::ClientHandshake::try_new()?;
    /// assert_eq!(client.key().len(), 24);
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    pub fn try_new() -> Result<Self, HandshakeError> {
        Ok(Self::with_nonce(Self::draw_nonce(None)?))
    }

    /// A handshake with a fresh nonce from a caller's cryptographically secure source.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::RandomUnavailable`] if the source fails.
    pub fn try_with_entropy(fill: &Entropy) -> Result<Self, HandshakeError> {
        Ok(Self::with_nonce(Self::draw_nonce(Some(fill))?))
    }

    fn draw_nonce(source: Option<&Entropy>) -> Result<[u8; 16], HandshakeError> {
        opening_nonce(source).map_err(|_| HandshakeError::RandomUnavailable)
    }

    /// Request options for a dialer, which draws a fresh nonce on each opening.
    ///
    /// Calling [`Self::write_request`] or [`Self::verify`] directly on a template
    /// returns [`HandshakeError::RandomUnavailable`].
    #[must_use]
    pub const fn template() -> Self {
        Self {
            opening: None,
            protocols: Vec::new(),
            origin: None,
            headers: Vec::new(),
            limits: Limits::new(),
            keepalive: Keepalive::new(),
        }
    }

    /// A handshake with a caller-chosen 16-byte nonce. RFC 6455 requires
    /// the nonce to be randomly selected for each connection.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    #[must_use]
    pub fn with_nonce(nonce: [u8; 16]) -> Self {
        let key = encode_base64(&nonce);
        Self {
            opening: Some((key, accept_key(&key))),
            ..Self::template()
        }
    }

    /// Resolve the request options with a fresh nonce from the dialer's source.
    #[cfg(feature = "dial")]
    pub(crate) fn renewed(&self, source: Option<&Entropy>) -> Result<Self, HandshakeError> {
        let fresh = Self::with_nonce(Self::draw_nonce(source)?);
        Ok(Self {
            opening: fresh.opening,
            ..self.clone()
        })
    }

    #[cfg(feature = "dial")]
    pub(crate) fn has_header(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(name))
    }

    /// Sets the limits of the resulting connection, in force from the first
    /// byte after the server's response head.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, Limits};
    ///
    /// let h = ClientHandshake::with_nonce([0; 16]).with_limits(Limits::new().with_max_message(1 << 30));
    /// assert_eq!(h.connection_with_seed([1; 32]).limits().max_message(), 1 << 30);
    /// ```
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the keepalive and timeouts of the resulting connection.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_ws::{ClientHandshake, Keepalive};
    ///
    /// let k = Keepalive::new().with_ping_interval(Duration::from_secs(30));
    /// let h = ClientHandshake::with_nonce([0; 16]).with_keepalive(k);
    /// # let _ = h;
    /// ```
    #[must_use]
    pub fn with_keepalive(mut self, keepalive: Keepalive) -> Self {
        self.keepalive = keepalive;
        self
    }

    /// Offers subprotocols, in order of preference. Each must be a token;
    /// this is checked by [`write_request`](Self::write_request).
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::ClientHandshake::with_nonce([0; 16]).with_protocols(&["jsonrpc", "v2.rpc"]);
    /// let mut out = Vec::new();
    /// h.write_request("a", "/", &mut out)?;
    /// assert!(out.windows(39).any(|w| w == b"sec-websocket-protocol: jsonrpc, v2.rpc"));
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    #[must_use]
    pub fn with_protocols(mut self, protocols: &[&str]) -> Self {
        // budget: caller
        self.protocols = protocols.iter().map(ToString::to_string).collect();
        self
    }

    /// Sends an `Origin` field, as a browser does. It must be visible
    /// ASCII; this is checked by [`write_request`](Self::write_request).
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::ClientHandshake::with_nonce([0; 16]).with_origin("http://127.0.0.1:8080");
    /// let mut out = Vec::new();
    /// h.write_request("127.0.0.1:8080", "/rpc", &mut out)?;
    /// assert!(out.windows(30).any(|w| w == b"origin: http://127.0.0.1:8080\r"));
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    #[must_use]
    pub fn with_origin(mut self, origin: &str) -> Self {
        // budget: caller
        self.origin = Some(origin.to_string());
        self
    }

    /// Adds a request header: `Authorization`, `Cookie`, a back-channel
    /// credential. Validated by [`write_request`](Self::write_request): a
    /// token name that is not one the handshake writes itself (`host`,
    /// `upgrade`, `connection`, `origin`, `sec-websocket-*`, body framing),
    /// and a value with no control bytes and no surrounding whitespace.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, HandshakeError};
    ///
    /// let h = ClientHandshake::with_nonce([0; 16]).with_header("authorization", b"Bearer t0k3n");
    /// let mut out = Vec::new();
    /// h.write_request("a", "/", &mut out)?;
    /// assert!(out.ends_with(b"authorization: Bearer t0k3n\r\n\r\n"));
    ///
    /// let bad = ClientHandshake::with_nonce([0; 16]).with_header("Sec-WebSocket-Key", b"x");
    /// assert_eq!(bad.write_request("a", "/", &mut out), Err(HandshakeError::InvalidExtraHeader));
    /// # Ok::<(), HandshakeError>(())
    /// ```
    #[must_use]
    pub fn with_header(mut self, name: &str, value: &[u8]) -> Self {
        // budget: caller
        self.headers.push((name.to_string(), value.to_vec()));
        self
    }

    /// The `Sec-WebSocket-Key` value, or an empty string before a nonce is available.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    #[must_use]
    pub fn key(&self) -> &str {
        self.opening
            .as_ref()
            .and_then(|(key, _)| core::str::from_utf8(key).ok())
            .unwrap_or("")
    }

    /// Writes the opening request for `path` on `host` (the `Host` value,
    /// with the port if it is not the default).
    ///
    /// # Errors
    ///
    /// [`HandshakeError::InvalidRequest`] when `host` is not a host with an
    /// optional port, `path` does not start with `/`, or `path` or the
    /// origin holds anything but visible ASCII, or `path` a `#`; [`HandshakeError::InvalidProtocol`] for an
    /// offered protocol that is not a token. Nothing is written then.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    pub fn write_request(
        &self,
        host: &str,
        path: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), HandshakeError> {
        let (key, _) = self
            .opening
            .as_ref()
            .ok_or(HandshakeError::RandomUnavailable)?;
        let origin_ok = self
            .origin
            .as_deref()
            .is_none_or(|o| is_visible(o.as_bytes()));
        if grammar::HostPort::parse(host.as_bytes()).is_none() || !is_target(path) || !origin_ok {
            return Err(HandshakeError::InvalidRequest);
        }
        if self.protocols.iter().any(|p| !is_token(p.as_bytes())) {
            return Err(HandshakeError::InvalidProtocol);
        }
        for (name, value) in &self.headers {
            check_extra(name, value)?;
        }
        // budget: caller: the caller's host, path, and configuration
        out.extend_from_slice(b"GET ");
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\nhost: ");
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(
            b"\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-key: ",
        );
        out.extend_from_slice(key);
        out.extend_from_slice(b"\r\nsec-websocket-version: 13\r\n");
        if let Some(origin) = &self.origin {
            out.extend_from_slice(b"origin: ");
            out.extend_from_slice(origin.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if !self.protocols.is_empty() {
            out.extend_from_slice(b"sec-websocket-protocol: ");
            for (i, p) in self.protocols.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                out.extend_from_slice(p.as_bytes());
            }
            out.extend_from_slice(b"\r\n");
        }
        for (name, value) in &self.headers {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        Ok(())
    }

    /// The client [`Connection`] for a verified response, with this
    /// handshake's limits and keepalive, and masking keys from the operating
    /// system.
    ///
    /// # Errors
    ///
    /// [`WsError::RandomUnavailable`](crate::WsError::RandomUnavailable).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ClientHandshake;
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce");
    /// let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    ///     Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    /// let (verified, _) = client.verify_head(response)?.expect("complete");
    /// assert_eq!(verified.protocol, None);
    /// let mut conn = client.connection()?;
    /// conn.send_text("hi")?;
    /// assert_eq!(conn.output()[1] & 0x80, 0x80); // masked
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn connection(&self) -> Result<Connection, crate::WsError> {
        Ok(Connection::try_client()?
            .with_limits(self.limits)
            .with_keepalive(self.keepalive))
    }

    /// Makes a client connection using the caller's cryptographic source
    /// for masking keys.
    pub fn connection_with_entropy(
        &self,
        fill: impl Fn(&mut [u8]) -> Result<(), crate::WsError> + Send + Sync + 'static,
    ) -> Result<Connection, crate::WsError> {
        Ok(Connection::try_client_with_entropy(fill)?
            .with_limits(self.limits)
            .with_keepalive(self.keepalive))
    }

    /// As [`connection`](Self::connection) with a caller seed, for
    /// reproducible tests; a real connection's seed must come from a
    /// cryptographic source.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, Role};
    ///
    /// let conn = ClientHandshake::with_nonce([0; 16]).connection_with_seed([3; 32]);
    /// assert_eq!(conn.role(), Role::Client);
    /// ```
    #[must_use]
    pub fn connection_with_seed(&self, seed: [u8; 32]) -> Connection {
        Connection::client_with_seed(seed)
            .with_limits(self.limits)
            .with_keepalive(self.keepalive)
    }

    /// Checks the server's response (RFC 6455 section 4.1, the client's
    /// side) from its status and header fields, as an HTTP layer parsed
    /// them, and returns what was verified: the subprotocol the server
    /// selected, if any.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::NotSwitching`] for a status other than 101,
    /// [`MissingUpgrade`](HandshakeError::MissingUpgrade),
    /// [`MissingConnectionUpgrade`](HandshakeError::MissingConnectionUpgrade),
    /// [`AcceptMismatch`](HandshakeError::AcceptMismatch),
    /// [`UnexpectedExtension`](HandshakeError::UnexpectedExtension) for any
    /// `Sec-WebSocket-Extensions` field (this client offers no extension),
    /// [`InvalidProtocol`](HandshakeError::InvalidProtocol) for a protocol
    /// that was not offered, or more than one `Sec-WebSocket-Protocol`.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, HandshakeError};
    ///
    /// let client = ClientHandshake::with_nonce([1; 16]);
    /// let bad = [("Upgrade", &b"websocket"[..]), ("Connection", b"upgrade"),
    ///            ("Sec-WebSocket-Accept", b"AAAAAAAAAAAAAAAAAAAAAAAAAAA=")];
    /// assert_eq!(client.verify(101, bad), Err(HandshakeError::AcceptMismatch));
    /// assert_eq!(client.verify(403, []), Err(HandshakeError::NotSwitching(403)));
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce").with_protocols(&["chat"]);
    /// let good = [
    ///     ("Upgrade", &b"websocket"[..]), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), ("Sec-WebSocket-Protocol", b"chat"),
    /// ];
    /// let verified = client.verify(101, good)?;
    /// assert_eq!(verified.protocol, Some("chat"));
    /// # Ok::<(), HandshakeError>(())
    /// ```
    pub fn verify<'h, I>(&self, status: u16, headers: I) -> Result<Verified<'_>, HandshakeError>
    where
        I: IntoIterator<Item = (&'h str, &'h [u8])>,
    {
        let (_, expected) = self
            .opening
            .as_ref()
            .ok_or(HandshakeError::RandomUnavailable)?;
        if status != 101 {
            return Err(HandshakeError::NotSwitching(status));
        }
        let mut upgrade = false;
        let mut connection = Listed::default();
        let mut accepts = 0usize;
        let mut accept_ok = false;
        let mut selected: Option<&str> = None;
        let mut protocol_fields = 0usize;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("upgrade") {
                if !only_websocket(value) {
                    return Err(HandshakeError::MissingUpgrade);
                }
                upgrade = true;
            } else if name.eq_ignore_ascii_case("connection") {
                connection.read(value, b"upgrade", is_token);
            } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
                accepts += 1;
                accept_ok = value == expected.as_bytes();
            } else if name.eq_ignore_ascii_case("sec-websocket-extensions") {
                // None was offered, so the field itself is a violation.
                return Err(HandshakeError::UnexpectedExtension);
            } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
                protocol_fields += 1;
                selected = self
                    .protocols
                    .iter()
                    .find(|p| p.as_bytes() == value)
                    .map(String::as_str);
                if selected.is_none() {
                    return Err(HandshakeError::InvalidProtocol);
                }
            }
        }
        if !upgrade {
            return Err(HandshakeError::MissingUpgrade);
        }
        if !connection.ok() {
            return Err(HandshakeError::MissingConnectionUpgrade);
        }
        if accepts != 1 || !accept_ok {
            return Err(HandshakeError::AcceptMismatch);
        }
        if protocol_fields > 1 {
            return Err(HandshakeError::InvalidProtocol);
        }
        Ok(Verified { protocol: selected })
    }

    /// Checks the server's response from its raw head bytes, for use
    /// without an HTTP layer: `Ok(None)` until the blank line ending the
    /// head has arrived, then what was verified (as
    /// [`verify`](Self::verify)) and the head's length in bytes. Bytes after the head are the connection's first
    /// frames. The head is read as strictly as
    /// [`ServerHandshake::from_head`] reads a request (status line
    /// `HTTP/1.1 SP 3DIGIT [SP reason]`), within
    /// [`ServerHandshake::MAX_HEAD`] bytes.
    ///
    /// # Errors
    ///
    /// [`HandshakeError::MalformedHead`], [`HeadTooLarge`](HandshakeError::HeadTooLarge),
    /// and everything [`verify`](Self::verify) reports.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    pub fn verify_head(
        &self,
        bytes: &[u8],
    ) -> Result<Option<(Verified<'_>, usize)>, HandshakeError> {
        let Some(head) = head::split(bytes)? else {
            return Ok(None);
        };
        let status = head::status_line(head.first).ok_or(HandshakeError::MalformedHead)?;
        let verified = self.verify(status, head.fields())?;
        Ok(Some((verified, head.len)))
    }
}

/// Header names only: extra headers carry credentials (`Authorization`,
/// `Cookie`). The key is public on the wire.
impl fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // budget: caller: the header names the caller configured
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("ClientHandshake")
            .field("key", &self.key())
            .field("protocols", &self.protocols)
            .field("origin", &self.origin)
            .field("headers", &names)
            .finish_non_exhaustive()
    }
}

/// What a client learns from a verified `101` response.
///
/// # Examples
///
/// See [`HeadReader::client`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Verified<'a> {
    /// The subprotocol the server selected, one the client offered.
    pub protocol: Option<&'a str>,
}

/// A resumable reader for the raw handshake head, for a server or a client
/// reading from a socket in pieces.
///
/// [`ServerHandshake::from_head`] and [`ClientHandshake::verify_head`] scan
/// the whole buffer on every call, so a peer that sends its head one byte
/// per read makes them do quadratic work (up to about 134 million byte
/// visits for a 16 KiB head; the class of CVE-2023-43669). A `HeadReader`
/// remembers how far it scanned: pass it the same buffer each time, grown
/// at the end, and the total work is linear in the head however it is cut.
/// The rules are those of `from_head` and `verify_head`.
///
/// After it returns a head or an error, call [`reset`](Self::reset) before
/// reading another head.
///
/// # Examples
///
/// ```
/// use straumr_ws::HeadReader;
///
/// let request = b"GET /chat HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\n\
///     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
///     Sec-WebSocket-Version: 13\r\n\r\n";
/// let mut reader = HeadReader::new();
/// let mut buffer = Vec::new();
/// let mut done = None;
/// for &byte in request.iter() {
///     buffer.push(byte); // one byte per read, the worst case
///     if let Some(found) = reader.server(&buffer)? {
///         done = Some(found);
///     }
/// }
/// let (handshake, len) = done.expect("complete");
/// assert_eq!((handshake.target(), len), ("/chat", request.len()));
/// # Ok::<(), straumr_ws::HandshakeError>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HeadReader {
    scan: head::Scan,
    interim: usize,
    /// The error the last read ended with: repeated until `reset`.
    failed: Option<HandshakeError>,
}

impl HeadReader {
    /// A reader at the start of a head.
    ///
    /// # Examples
    ///
    /// See [`HeadReader`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads a client's request head from `bytes` (the same buffer as on
    /// the previous call, grown at the end): `Ok(None)` until the head is
    /// complete, then the handshake and the head's length, as
    /// [`ServerHandshake::from_head`].
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::from_head`]; [`HandshakeError::BufferShrank`]
    /// when `bytes` is shorter than what was already scanned.
    ///
    /// # Examples
    ///
    /// See [`HeadReader`].
    pub fn server(
        &mut self,
        bytes: &[u8],
    ) -> Result<Option<(ServerHandshake, usize)>, HandshakeError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let r = Self::read_server(&mut self.scan, bytes);
        if let Err(e) = r {
            self.failed = Some(e);
        }
        r
    }

    fn read_server(
        scan: &mut head::Scan,
        bytes: &[u8],
    ) -> Result<Option<(ServerHandshake, usize)>, HandshakeError> {
        let Some(head) = head::split_resume(scan, bytes)? else {
            return Ok(None);
        };
        let (method, target) =
            head::request_line(head.first).ok_or(HandshakeError::MalformedHead)?;
        let handshake = ServerHandshake::from_request(method, target, head.fields())?;
        Ok(Some((handshake, head.len)))
    }

    /// Reads a server's response head from `bytes` (the same buffer as on
    /// the previous call, grown at the end) and verifies it against
    /// `handshake`: `Ok(None)` until the head is complete, then what was
    /// verified and the total length including informational responses.
    ///
    /// # Errors
    ///
    /// As [`ClientHandshake::verify_head`];
    /// [`HandshakeError::BufferShrank`] when `bytes` is shorter than what
    /// was already scanned.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, HeadReader};
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce");
    /// let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    ///     Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    /// let mut reader = HeadReader::new();
    /// assert_eq!(reader.client(&client, &response[..20])?, None);
    /// let (verified, len) = reader.client(&client, response)?.expect("complete");
    /// assert_eq!((verified.protocol, len), (None, response.len()));
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    pub fn client<'c>(
        &mut self,
        handshake: &'c ClientHandshake,
        bytes: &[u8],
    ) -> Result<Option<(Verified<'c>, usize)>, HandshakeError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let r = (|| {
            let Some((status, head)) = self.response(bytes)? else {
                return Ok(None);
            };
            let verified = handshake.verify(status, head.fields())?;
            Ok(Some((verified, self.interim + head.len)))
        })();
        if let Err(e) = r {
            self.failed = Some(e);
        }
        r
    }

    pub(crate) fn response<'a>(
        &mut self,
        bytes: &'a [u8],
    ) -> Result<Option<(u16, head::Head<'a>)>, HandshakeError> {
        loop {
            let remaining = bytes
                .get(self.interim..)
                .ok_or(HandshakeError::BufferShrank)?;
            let budget = head::MAX_HEAD - self.interim;
            let Some(head) = head::split_with_limit(&mut self.scan, remaining, budget)? else {
                return Ok(None);
            };
            let status = head::status_line(head.first).ok_or(HandshakeError::MalformedHead)?;
            if status == 101 || !(100..=199).contains(&status) {
                return Ok(Some((status, head)));
            }
            self.interim += head.len;
            self.scan = head::Scan::default();
        }
    }

    pub(crate) fn upgrade<'c>(
        &mut self,
        handshake: &'c ClientHandshake,
        bytes: &[u8],
    ) -> Result<Option<(Verified<'c>, usize)>, crate::Error> {
        let Some((status, head)) = self.response(bytes)? else {
            return Ok(None);
        };
        let end = self.interim + head.len;
        if status != 101 {
            return Err(crate::Error::Refused(head::Refusal::new(
                status,
                bytes,
                self.interim,
                end,
            )));
        }
        Ok(Some((handshake.verify(status, head.fields())?, end)))
    }

    /// Starts over, for the next head.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut reader = straumr_ws::HeadReader::new();
    /// assert_eq!(reader.server(b"GET / HTTP/1.1\r\n")?, None);
    /// reader.reset();
    /// assert_eq!(reader, straumr_ws::HeadReader::new());
    /// # Ok::<(), straumr_ws::HandshakeError>(())
    /// ```
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}
impl Default for ClientHandshake {
    fn default() -> Self {
        Self::new()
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
        assert!(ServerHandshake::from_request("GET", "/", ok).is_ok());
        assert_eq!(
            ServerHandshake::from_request("POST", "/", ok),
            Err(HandshakeError::NotGet)
        );
        assert_eq!(
            ServerHandshake::from_request("get", "/", ok),
            Err(HandshakeError::NotGet)
        );
        assert_eq!(
            ServerHandshake::from_request("GET", "/a b", ok),
            Err(HandshakeError::MalformedHead)
        );
        let expect = [
            HandshakeError::InvalidHost,
            HandshakeError::MissingUpgrade,
            HandshakeError::MissingConnectionUpgrade,
            HandshakeError::UnsupportedVersion,
            HandshakeError::MissingKey,
        ];
        for (i, e) in expect.into_iter().enumerate() {
            assert_eq!(
                ServerHandshake::from_request("GET", "/", without(i)),
                Err(e)
            );
        }
        let mut twice: Vec<(&str, &[u8])> = ok.to_vec();
        twice.push(("sec-websocket-key", b"dGhlIHNhbXBsZSBub25jZQ=="));
        assert_eq!(
            ServerHandshake::from_request("GET", "/", twice),
            Err(HandshakeError::MissingKey)
        );
        let mut two_versions: Vec<(&str, &[u8])> = ok.to_vec();
        two_versions.push(("sec-websocket-version", b"13"));
        assert_eq!(
            ServerHandshake::from_request("GET", "/", two_versions),
            Err(HandshakeError::UnsupportedVersion)
        );
        for bad_version in [&b"8"[..], b"13, 8", b"013", b""] {
            let mut h = without(3);
            h.push(("Sec-WebSocket-Version", bad_version));
            assert_eq!(
                ServerHandshake::from_request("GET", "/", h),
                Err(HandshakeError::UnsupportedVersion),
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
                ServerHandshake::from_request("GET", "/", h),
                Err(HandshakeError::InvalidKey),
                "{bad_key:?}"
            );
        }
        let mut proto: Vec<(&str, &[u8])> = ok.to_vec();
        proto.push(("Sec-WebSocket-Protocol", b"a b"));
        assert_eq!(
            ServerHandshake::from_request("GET", "/", proto),
            Err(HandshakeError::InvalidProtocol)
        );
        // More than 64 offered protocols are refused rather than stored.
        let list: Vec<u8> = b"a,".repeat(65);
        let mut proto: Vec<(&str, &[u8])> = ok.to_vec();
        proto.push(("Sec-WebSocket-Protocol", &list));
        assert_eq!(
            ServerHandshake::from_request("GET", "/", proto),
            Err(HandshakeError::InvalidProtocol)
        );
        // Offers across several fields accumulate, in order.
        let mut proto: Vec<(&str, &[u8])> = ok.to_vec();
        proto.push(("Sec-WebSocket-Protocol", b"a, , b"));
        proto.push(("sec-websocket-protocol", b"c"));
        let h = ServerHandshake::from_request("GET", "/", proto).unwrap();
        assert_eq!(h.protocols().collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(h.origin(), None);
    }

    #[test]
    fn test_server_lists_rfc9110_quote_aware() {
        let with = |name: &'static str, value: &'static [u8]| {
            let mut h: Vec<(&str, &[u8])> = rfc_headers().to_vec();
            h.push((name, value));
            ServerHandshake::from_request("GET", "/", h)
        };
        // A comma inside a quoted string does not split, and a quoted
        // string is not a token.
        assert_eq!(
            with("Sec-WebSocket-Protocol", b"\"a,b\""),
            Err(HandshakeError::InvalidProtocol)
        );
        // An unterminated quote or a control byte is not a list at all.
        assert_eq!(
            with("Sec-WebSocket-Protocol", b"chat, \"x"),
            Err(HandshakeError::InvalidProtocol)
        );
        assert_eq!(
            with("Sec-WebSocket-Protocol", b"chat\x00"),
            Err(HandshakeError::InvalidProtocol)
        );
        // `upgrade` inside quotes or a comment is not the token.
        let mut h = without(2);
        h.push(("Connection", b"\"upgrade\""));
        assert_eq!(
            ServerHandshake::from_request("GET", "/", h),
            Err(HandshakeError::MissingConnectionUpgrade)
        );
        let mut h = without(1);
        h.push(("Upgrade", b"(websocket) h2c"));
        assert_eq!(
            ServerHandshake::from_request("GET", "/", h),
            Err(HandshakeError::MissingUpgrade)
        );
        // A list that does not parse holds nothing (fail closed).
        let mut h = without(1);
        h.push(("Upgrade", b"websocket, \"x"));
        assert_eq!(
            ServerHandshake::from_request("GET", "/", h),
            Err(HandshakeError::MissingUpgrade)
        );
        // Empty elements are fine; a member that is no token spoils the
        // field, and the whole request, whatever another field says.
        let mut h = without(2);
        h.push(("Connection", b"keep-alive, , Upgrade"));
        assert!(ServerHandshake::from_request("GET", "/", h.clone()).is_ok());
        for bad in [&b"keep-alive (legacy), Upgrade"[..], b"a b", b"\"x"] {
            let mut h = h.clone();
            h.push(("Connection", bad));
            assert_eq!(
                ServerHandshake::from_request("GET", "/", h),
                Err(HandshakeError::MissingConnectionUpgrade)
            );
        }
        for (value, ok) in [
            (&b"HTTP/2.0, websocket"[..], true),
            (b"websocket, a b", false),
        ] {
            let mut h = without(1);
            h.push(("Upgrade", value));
            assert_eq!(ServerHandshake::from_request("GET", "/", h).is_ok(), ok);
        }
        for host in [&b"a/b"[..], b"u@a", b"a b", b"", b"a:99999"] {
            let mut h = without(0);
            h.push(("Host", host));
            assert_eq!(
                ServerHandshake::from_request("GET", "/", h),
                Err(HandshakeError::InvalidHost)
            );
        }
        assert_eq!(
            ServerHandshake::from_request("GET", "/a#b", rfc_headers()),
            Err(HandshakeError::MalformedHead)
        );
    }

    #[test]
    fn test_client_verify_each_rule_enforced() {
        let client = ClientHandshake::with_nonce(*b"the sample nonce").with_protocols(&["chat"]);
        let good: [(&str, &[u8]); 4] = [
            ("Upgrade", b"WebSocket"),
            ("Connection", b"Upgrade"),
            ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            ("Sec-WebSocket-Protocol", b"chat"),
        ];
        assert_eq!(
            client.verify(101, good).map(|v| v.protocol),
            Ok(Some("chat"))
        );
        let mut ext = good.to_vec();
        ext.push(("Sec-WebSocket-Extensions", b"permessage-deflate"));
        assert_eq!(
            client.verify(101, ext),
            Err(HandshakeError::UnexpectedExtension)
        );
        let mut empty_ext = good.to_vec();
        empty_ext.push(("Sec-WebSocket-Extensions", b" , "));
        assert_eq!(
            client.verify(101, empty_ext),
            Err(HandshakeError::UnexpectedExtension)
        );
        // A value that is not a list is refused, not read as empty.
        let mut broken_ext = good.to_vec();
        broken_ext.push(("Sec-WebSocket-Extensions", b"\"x"));
        assert_eq!(
            client.verify(101, broken_ext),
            Err(HandshakeError::UnexpectedExtension)
        );
        let mut other = good.to_vec();
        other[3] = ("Sec-WebSocket-Protocol", b"superchat");
        assert_eq!(
            client.verify(101, other),
            Err(HandshakeError::InvalidProtocol)
        );
        let mut twice = good.to_vec();
        twice.push(("Sec-WebSocket-Protocol", b"chat"));
        assert_eq!(
            client.verify(101, twice),
            Err(HandshakeError::InvalidProtocol)
        );
        let mut two_accepts = good.to_vec();
        two_accepts.push(("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert_eq!(
            client.verify(101, two_accepts),
            Err(HandshakeError::AcceptMismatch)
        );
        assert_eq!(
            client.verify(101, good[1..].to_vec()),
            Err(HandshakeError::MissingUpgrade)
        );
        let mut no_conn = good.to_vec();
        let _removed = no_conn.remove(1);
        assert_eq!(
            client.verify(101, no_conn),
            Err(HandshakeError::MissingConnectionUpgrade)
        );
        let mut out = Vec::new();
        for (host, path) in [("a b", "/"), ("a", "x"), ("", "/"), ("a", "")] {
            assert_eq!(
                client.write_request(host, path, &mut out),
                Err(HandshakeError::InvalidRequest),
                "{host:?} {path:?}"
            );
        }
        assert_eq!(
            ClientHandshake::with_nonce([0; 16])
                .with_protocols(&["a b"])
                .write_request("a", "/", &mut out),
            Err(HandshakeError::InvalidProtocol)
        );
        assert!(out.is_empty());
    }
}
