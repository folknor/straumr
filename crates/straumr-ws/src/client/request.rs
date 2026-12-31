use crate::fields;
use crate::limits::HeadBudget;
use core::fmt;
use std::sync::Arc;
use straumr_base::entropy::{EntropySource, OsRng};

use crate::{
    AcceptKey, ConfigError, Connection, Destination, InvalidLimit, Keepalive, Limits, accept_key,
    conn::settings::ConnectionSettings,
    grammar::{self, Subprotocol, check_extra},
    keys::{EncodedNonce, Nonce, opening_nonce},
    memory::WipedVec,
};

/// Reusable settings. A template cannot emit or verify an opening.
///
/// ```compile_fail
/// let options = straumr_ws::ClientHandshake::template();
/// options.write_request("localhost", "/", &mut Vec::new()).unwrap();
/// ```
pub type ClientOptions = ClientRequest<()>;

/// One request challenge. It cannot be cloned into a second opening.
#[derive(PartialEq, Eq)]
pub struct Challenge(pub(super) EncodedNonce, pub(super) AcceptKey);

#[derive(Clone)]
struct Source(Arc<dyn EntropySource>);
impl PartialEq for Source {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Source {}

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
/// straumr_ws::AcceptPolicy::new().check(&server)?.write_response(&mut response);
/// let (answer, len) = client.verify_head(&response)?.expect("complete");
/// let straumr_ws::OpeningResponse::Opened { protocol } = answer else { panic!("refused") };
/// assert_eq!((protocol, len), (None, response.len()));
/// let conn = client.connection().unwrap();
/// assert_eq!(conn.role(), straumr_ws::Role::Client);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type ClientHandshake = ClientRequest<Challenge>;

/// Request settings with either no challenge or one prepared challenge.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientRequest<K> {
    pub(super) opening: K,
    source: Option<Source>,
    pub(super) protocols: Vec<Subprotocol>,
    origin: Option<ClientOrigin>,
    headers: Vec<ExtraHeader>,
    max_request_head: usize,
    max_response_head: usize,
    /// What the resulting connection starts with.
    settings: ConnectionSettings,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClientOrigin(String);

#[derive(Clone, PartialEq, Eq)]
struct ExtraHeader {
    name: String,
    value: WipedVec,
}

impl ClientHandshake {
    /// The most bytes of a request by default: 16 KiB, which a server of this crate reads.
    pub const DEFAULT_MAX_REQUEST_HEAD: usize = crate::tuning::REQUEST_HEAD;
    /// The most bytes of all response heads together by default: 64 KiB.
    pub const DEFAULT_MAX_RESPONSE_HEAD: usize = crate::tuning::RESPONSE_HEADS;

    /// A handshake with a fresh nonce from the operating system's
    /// cryptographic random source, or an error when that source fails.
    ///
    /// # Errors
    ///
    /// [`straumr_base::entropy::EntropyError`].
    ///
    /// # Examples
    ///
    /// ```
    /// let client = straumr_ws::ClientHandshake::try_new()?;
    /// assert_eq!(client.key().len(), 24);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new() -> Result<Self, straumr_base::entropy::EntropyError> {
        Ok(Self::with_nonce(opening_nonce(&OsRng)?))
    }

    /// A handshake with a fresh nonce from a caller's cryptographically secure source.
    ///
    /// # Errors
    ///
    /// Returns [`straumr_base::entropy::EntropyError`] with the entropy source's error.
    pub fn try_with_entropy(
        source: Arc<dyn EntropySource>,
    ) -> Result<Self, straumr_base::entropy::EntropyError> {
        Self::template().renewed(source)
    }

    /// Reusable options for a stream or dial. Each attempt draws a fresh nonce.
    #[must_use]
    pub const fn template() -> ClientOptions {
        ClientOptions {
            opening: (),
            source: None,
            protocols: Vec::new(),
            origin: None,
            headers: Vec::new(),
            max_request_head: Self::DEFAULT_MAX_REQUEST_HEAD,
            max_response_head: Self::DEFAULT_MAX_RESPONSE_HEAD,
            settings: ConnectionSettings::new(),
        }
    }

    /// A handshake with a caller-chosen 16-byte nonce. RFC 6455 requires
    /// the nonce to be randomly selected for each connection.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    #[must_use]
    pub fn with_nonce(nonce: Nonce) -> Self {
        Self::template().prepare(nonce)
    }
}

impl ClientOptions {
    /// Select a cryptographic source for both the nonce and masking keys.
    /// This overrides the dialer's default source.
    #[must_use]
    pub fn with_entropy(mut self, source: Arc<dyn EntropySource>) -> Self {
        self.source = Some(Source(source));
        self
    }

    pub(crate) fn renewed(
        &self,
        fallback: Arc<dyn EntropySource>,
    ) -> Result<ClientHandshake, straumr_base::entropy::EntropyError> {
        let source = self
            .source
            .as_ref()
            .map_or(fallback, |s| std::sync::Arc::clone(&s.0));
        let nonce = opening_nonce(&*source)?;
        Ok(self.clone().with_entropy(source).prepare(nonce))
    }

    fn prepare(self, nonce: Nonce) -> ClientHandshake {
        let key = EncodedNonce::new(nonce);
        let expected = accept_key(key.bytes());
        ClientHandshake {
            opening: Challenge(key, expected),
            source: self.source,
            protocols: self.protocols,
            origin: self.origin,
            headers: self.headers,
            max_request_head: self.max_request_head,
            max_response_head: self.max_response_head,
            settings: self.settings,
        }
    }
}

impl<K> ClientRequest<K> {
    /// Sets how large the request may be. A larger one is not sent, but
    /// [`ConfigError::RequestTooLarge`]. Raise it for long credentials or cookies, if the server
    /// takes them: what is too large for it, it answers with a `431` at best.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Limit`] outside 256 bytes through 16 MiB, or [`ConfigError::RequestTooLarge`] for existing fields.
    ///
    /// # Examples
    ///
    /// ```
    /// let cookie = [b'c'; 20 * 1024];
    /// let request = straumr_ws::ClientHandshake::template();
    /// assert!(request.clone().with_header("cookie", &cookie).is_err());
    /// let request = request.try_with_max_request_head(32 * 1024)?.with_header("cookie", &cookie)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_with_max_request_head(mut self, bytes: usize) -> Result<Self, ConfigError> {
        self.max_request_head = HeadBudget::Request
            .head(bytes)
            .map_err(ConfigError::Limit)?;
        self.minimum_size()?;
        Ok(self)
    }

    /// The most bytes of the request.
    #[must_use]
    pub const fn max_request_head(&self) -> usize {
        self.max_request_head
    }

    /// Sets how many bytes the answer to the request may have, status line and fields, with all
    /// informational responses before it. More is
    /// [`ResponseRejected::HeadTooLarge`](crate::ResponseRejected::HeadTooLarge), whatever the
    /// status. The body of a refusal does not count.
    ///
    /// # Errors
    ///
    /// [`InvalidLimit`] outside 256 bytes through 16 MiB.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, OpeningResponse};
    ///
    /// let mut response = b"HTTP/1.1 403 Forbidden\r\nX-Policy: ".to_vec();
    /// response.resize(100 * 1024, b'p');
    /// response.extend_from_slice(b"\r\n\r\n");
    /// let client = ClientHandshake::with_nonce([0; 16]);
    /// assert!(client.verify_head(&response).is_err());
    /// let client = client.try_with_max_response_head(128 * 1024)?;
    /// let (answer, _) = client.verify_head(&response)?.expect("complete");
    /// assert!(matches!(answer, OpeningResponse::Refused(refusal) if refusal.status() == 403));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_with_max_response_head(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        self.max_response_head = HeadBudget::Response.head(bytes)?;
        Ok(self)
    }

    /// The most bytes of all response heads together.
    #[must_use]
    pub const fn max_response_head(&self) -> usize {
        self.max_response_head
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
    /// assert_eq!(h.connection().unwrap().limits().max_message(), 1 << 30);
    /// ```
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.settings.limits = limits;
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
    /// let k = Keepalive::new().with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap());
    /// let h = ClientHandshake::with_nonce([0; 16]).with_keepalive(k);
    /// # let _ = h;
    /// ```
    #[must_use]
    pub fn with_keepalive(mut self, keepalive: Keepalive) -> Self {
        self.settings.keepalive = keepalive;
        self
    }

    /// Sets the write timeout of the resulting connection, which is off otherwise: see
    /// [`Connection::with_write_timeout`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// let request = straumr_ws::ClientHandshake::template().with_write_timeout(Duration::from_secs(10).into());
    /// # let _ = request;
    /// ```
    #[must_use]
    pub fn with_write_timeout(mut self, timeout: straumr_base::time::Timeout) -> Self {
        self.settings.write_timeout = timeout;
        self
    }

    /// Offers subprotocols in order of preference.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidProtocol`] for a non-token, [`ConfigError::DuplicateProtocol`] for a duplicate, or [`ConfigError::TooManyProtocols`] for an excessive offer.
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::ClientHandshake::with_nonce([0; 16]).with_protocols(&["jsonrpc", "v2.rpc"])?;
    /// let mut out = Vec::new();
    /// h.write_request("a", "/", &mut out)?;
    /// assert!(out.windows(39).any(|w| w == b"sec-websocket-protocol: jsonrpc, v2.rpc"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_protocols(mut self, protocols: &[&str]) -> Result<Self, ConfigError> {
        self.protocols = Subprotocol::offer(protocols)?;
        self.minimum_size()?;
        Ok(self)
    }

    /// Sends a serialized origin or the opaque origin `null`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidOrigin`] for a malformed value.
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::ClientHandshake::with_nonce([0; 16]).with_origin("http://127.0.0.1:8080")?;
    /// let mut out = Vec::new();
    /// h.write_request("127.0.0.1:8080", "/rpc", &mut out)?;
    /// assert!(out.windows(30).any(|w| w == b"origin: http://127.0.0.1:8080\r"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_origin(mut self, origin: &str) -> Result<Self, ConfigError> {
        if origin != "null" && grammar::Origin::parse(origin.as_bytes()).is_none() {
            return Err(ConfigError::InvalidOrigin);
        }
        self.origin = None;
        self.check_size(
            self.minimum_size()?
                .saturating_add(fields::ORIGIN.len() + 4 + origin.len()),
        )?;
        // budget: caller
        self.origin = Some(ClientOrigin(origin.to_owned()));
        Ok(self)
    }

    /// Adds a request header: `Authorization`, `Cookie`, a back-channel
    /// credential.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidExtraHeader`] for an invalid name or value,
    /// including surrounding whitespace. [`ConfigError::ReservedHeader`] covers `Host`,
    /// `Origin`, `Expect`, `Proxy-Authorization`, `Sec-WebSocket-*`, framing
    /// fields and hop-by-hop fields.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, ConfigError};
    ///
    /// let h = ClientHandshake::with_nonce([0; 16]).with_header("authorization", b"Bearer t0k3n")?;
    /// let mut out = Vec::new();
    /// h.write_request("a", "/", &mut out)?;
    /// assert!(out.ends_with(b"authorization: Bearer t0k3n\r\n\r\n"));
    ///
    /// let bad = ClientHandshake::with_nonce([0; 16]).with_header("Sec-WebSocket-Key", b"x");
    /// assert_eq!(bad, Err(ConfigError::ReservedHeader));
    /// # Ok::<(), ConfigError>(())
    /// ```
    pub fn with_header(mut self, name: &str, value: &[u8]) -> Result<Self, ConfigError> {
        check_extra(name, value)?;
        self.check_size(
            self.minimum_size()?
                .saturating_add(name.len() + 4)
                .saturating_add(value.len()),
        )?;
        // budget: caller
        self.headers.push(ExtraHeader {
            // budget: caller
            name: name.to_owned(),
            // budget: caller
            value: value.to_vec().into(),
        });
        Ok(self)
    }
}

impl ClientHandshake {
    /// The encoded challenge.
    #[must_use]
    pub fn key(&self) -> &str {
        core::str::from_utf8(self.opening.0.bytes()).expect("base64 is ASCII")
    }

    /// Writes the opening request for `path` on `host` (the `Host` value,
    /// with the port if it is not the default), as [`Destination::new`] takes them.
    ///
    /// # Errors
    ///
    /// A [`ConfigError`]
    /// naming the invalid host or request target. [`ConfigError::RequestTooLarge`]
    /// if the request exceeds [`max_request_head`](Self::max_request_head). On error
    /// the original contents of the destination are preserved.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    pub fn write_request(
        &self,
        host: &str,
        path: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), ConfigError> {
        self.write_to(Destination::new(host, path)?, out)
    }

    pub(crate) fn write_to(
        &self,
        to: Destination<'_>,
        out: &mut Vec<u8>,
    ) -> Result<(), ConfigError> {
        let key = self.opening.0.bytes();
        let size = self.request_size(to)?;
        // budget: caller: size checked before copying any credentials
        out.reserve_exact(size);
        self.emit_request(to.authority(), to.target(), key, out)
    }
}
impl<K> ClientRequest<K> {
    fn minimum_size(&self) -> Result<usize, ConfigError> {
        self.size("a", "/")
    }
    pub(crate) fn request_size(&self, to: Destination<'_>) -> Result<usize, ConfigError> {
        self.size(to.authority(), to.target())
    }
    fn size(&self, host: &str, path: &str) -> Result<usize, ConfigError> {
        // The nonce always encodes to exactly 24 visible bytes.
        let key = b"AAAAAAAAAAAAAAAAAAAAAA==";
        // The same code counts and writes, so the two cannot differ, and the second pass fails for
        // nothing that the first let through. That checks each field twice, which is a small part
        // of an opening. One pass would have to undo what it wrote when it fails, and could let the
        // destination grow with the credentials of this request in it.
        let mut size = fields::Size(0);
        self.emit_request(host, path, key, &mut size)?;
        self.check_size(size.0)
    }
    fn check_size(&self, bytes: usize) -> Result<usize, ConfigError> {
        if bytes > self.max_request_head {
            return Err(ConfigError::RequestTooLarge {
                bytes,
                limit: self.max_request_head,
            });
        }
        Ok(bytes)
    }
    fn emit_request(
        &self,
        host: &str,
        path: &str,
        key: &[u8],
        out: &mut impl straumr_http_core::Output,
    ) -> Result<(), ConfigError> {
        use straumr_http_core::wire::{upgrade_field, upgrade_get, upgrade_tokens};

        upgrade_get(out, path).map_err(|_| ConfigError::InvalidTarget)?;
        for (name, value) in [
            ("host", host.as_bytes()),
            fields::SWITCH[0],
            fields::SWITCH[1],
            (fields::KEY_FIELD, key),
            (fields::VERSION_FIELD, fields::VERSION.as_bytes()),
        ] {
            upgrade_field(out, name, value).map_err(|_| ConfigError::InvalidExtraHeader)?;
        }
        if let Some(origin) = &self.origin {
            upgrade_field(out, fields::ORIGIN, origin.0.as_bytes())
                .map_err(|_| ConfigError::InvalidExtraHeader)?;
        }
        if !self.protocols.is_empty() {
            let mut tokens = [""; crate::ServerHandshake::MAX_PROTOCOLS];
            for (index, protocol) in self.protocols.iter().enumerate() {
                tokens[index] = protocol.as_str();
            }
            upgrade_tokens(out, fields::PROTOCOL_FIELD, &tokens[..self.protocols.len()])
                .map_err(|_| ConfigError::InvalidExtraHeader)?;
        }
        for ExtraHeader { name, value } in &self.headers {
            upgrade_field(out, name, value).map_err(|_| ConfigError::InvalidExtraHeader)?;
        }
        out.put(b"\r\n");
        Ok(())
    }

    /// The client [`Connection`] for a verified response, with this
    /// handshake's limits and timeouts, and masks from the request's source.
    ///
    /// # Errors
    ///
    /// [`straumr_base::entropy::EntropyError`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ClientHandshake;
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce");
    /// let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    ///     Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    /// let (answer, _) = client.verify_head(response)?.expect("complete");
    /// let straumr_ws::OpeningResponse::Opened { protocol } = answer else { panic!("refused") };
    /// assert_eq!(protocol, None);
    /// let mut conn = client.connection()?;
    /// conn.send_text("hi")?;
    /// assert_eq!(conn.output()[1] & 0x80, 0x80); // masked
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn connection(&self) -> Result<Connection, straumr_base::entropy::EntropyError> {
        self.numbered_connection(crate::conn::fresh_id())
    }

    pub(crate) fn numbered_connection(
        &self,
        id: crate::conn::Id,
    ) -> Result<Connection, straumr_base::entropy::EntropyError> {
        let source = self.source.as_ref().map_or_else(
            // budget: fixed
            || Arc::new(OsRng) as Arc<dyn EntropySource>,
            |s| std::sync::Arc::clone(&s.0),
        );
        let connection = Connection::numbered_client(source, id)?;
        Ok(self.settings.apply(connection))
    }
}
/// Header names only: extra headers carry credentials (`Authorization`,
/// `Cookie`).
impl<K> fmt::Debug for ClientRequest<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientHandshake")
            // Their number: some servers take a token that way.
            .field("protocols", &self.protocols.len())
            .field("origin_bytes", &self.origin.as_ref().map(|o| o.0.len()))
            .field("headers", &self.headers.len())
            .field(
                "names",
                &fmt::from_fn(|f| {
                    f.debug_list()
                        .entries(self.headers.iter().take(8).map(|h| {
                            if h.name.len() <= 64 {
                                h.name.as_str()
                            } else {
                                ".."
                            }
                        }))
                        .finish()
                }),
            )
            .finish_non_exhaustive()
    }
}
