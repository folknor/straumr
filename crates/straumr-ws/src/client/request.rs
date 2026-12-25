use crate::fields;
use core::fmt;

use crate::{
    AcceptKey, ConfigError, Connection, Keepalive, Limits, WsError, accept_key,
    grammar::{self, Subprotocol, check_extra, is_target},
    keys::{Entropy, encode_base64, opening_nonce},
};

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
/// // The client connection. The seed must come from a cryptographic source;
/// // `connection` draws one from the OS.
/// let conn = client.connection_with_seed([7; 32]);
/// assert_eq!(conn.role(), straumr_ws::Role::Client);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ClientHandshake {
    pub(super) opening: Option<([u8; 24], AcceptKey)>,
    pub(super) protocols: Vec<Subprotocol>,
    origin: Option<ClientOrigin>,
    headers: Vec<ExtraHeader>,
    /// What the resulting connection starts with.
    limits: Limits,
    keepalive: Keepalive,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClientOrigin(String);

#[derive(Clone, PartialEq, Eq)]
struct ExtraHeader {
    name: String,
    value: Vec<u8>,
}

impl ClientHandshake {
    /// A handshake with a fresh 16-byte nonce from the operating system's
    /// cryptographic random source.
    ///
    /// The OS source can fail (a sandbox that filters the system call). This
    /// constructor then fails closed: [`write_request`](Self::write_request)
    /// returns [`ConfigError::MissingNonce`] and writes nothing; it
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
    /// [`WsError::RandomUnavailable`].
    ///
    /// # Examples
    ///
    /// ```
    /// let client = straumr_ws::ClientHandshake::try_new()?;
    /// assert_eq!(client.key().len(), 24);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new() -> Result<Self, WsError> {
        Ok(Self::with_nonce(opening_nonce(None)?))
    }

    /// A handshake with a fresh nonce from a caller's cryptographically secure source.
    ///
    /// # Errors
    ///
    /// Propagates the error returned by the supplied entropy source.
    pub fn try_with_entropy(fill: &Entropy) -> Result<Self, WsError> {
        Ok(Self::with_nonce(opening_nonce(Some(fill))?))
    }

    /// Request options for a dialer, which draws a fresh nonce on each opening.
    ///
    /// Calling [`Self::write_request`] or [`Self::verify`] directly on a template
    /// returns [`ConfigError::MissingNonce`] or [`crate::ResponseRejected::MissingNonce`].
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
    pub(crate) fn renewed(&self, source: Option<&Entropy>) -> Result<Self, WsError> {
        let fresh = Self::with_nonce(opening_nonce(source)?);
        Ok(Self {
            opening: fresh.opening,
            ..self.clone()
        })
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
    /// let k = Keepalive::new().with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap());
    /// let h = ClientHandshake::with_nonce([0; 16]).with_keepalive(k);
    /// # let _ = h;
    /// ```
    #[must_use]
    pub fn with_keepalive(mut self, keepalive: Keepalive) -> Self {
        self.keepalive = keepalive;
        self
    }

    /// Offers subprotocols in order of preference.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidProtocol`] for a non-token, duplicate or excessive offer.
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
        if protocols.len() > crate::ServerHandshake::MAX_PROTOCOLS {
            return Err(ConfigError::InvalidProtocol);
        }
        self.protocols = Subprotocol::list(protocols)?;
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
        if origin != "null"
            && (!crate::head::is_visible(origin.as_bytes())
                || grammar::Origin::parse(origin.as_bytes()).is_none())
        {
            return Err(ConfigError::InvalidOrigin);
        }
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
    /// including surrounding whitespace. Reserved names include `Host`,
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
    /// assert_eq!(bad, Err(ConfigError::InvalidExtraHeader));
    /// # Ok::<(), ConfigError>(())
    /// ```
    pub fn with_header(mut self, name: &str, value: &[u8]) -> Result<Self, ConfigError> {
        check_extra(name, value)?;
        // budget: caller
        self.headers.push(ExtraHeader {
            name: name.to_owned(),
            value: value.to_vec(),
        });
        Ok(self)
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
    /// [`ConfigError::MissingNonce`] for a template, or a [`ConfigError`]
    /// naming the invalid host or request target. [`ConfigError::RequestTooLarge`]
    /// if the request exceeds [`crate::ServerHandshake::MAX_HEAD`]. On error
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
        let (key, _) = self.opening.as_ref().ok_or(ConfigError::MissingNonce)?;
        if grammar::HostPort::parse(host.as_bytes()).is_none() {
            return Err(ConfigError::InvalidHost);
        }
        if !is_target(path) {
            return Err(ConfigError::InvalidTarget);
        }
        let start = out.len();
        let mut append = |bytes: &[u8]| {
            if bytes.len() > crate::ServerHandshake::MAX_HEAD - (out.len() - start) {
                out.truncate(start);
                return Err(ConfigError::RequestTooLarge);
            }
            // budget: max_head: per request, checked above
            out.extend_from_slice(bytes);
            Ok(())
        };
        append(b"GET ")?;
        append(path.as_bytes())?;
        append(b" HTTP/1.1\r\nhost: ")?;
        append(host.as_bytes())?;
        for (name, value) in [
            (fields::UPGRADE, fields::WEBSOCKET),
            (fields::CONNECTION, fields::UPGRADE),
        ] {
            append(b"\r\n")?;
            append(name.as_bytes())?;
            append(b": ")?;
            append(value.as_bytes())?;
        }
        append(b"\r\n")?;
        append(fields::KEY_FIELD.as_bytes())?;
        append(b": ")?;
        append(key)?;
        append(b"\r\n")?;
        append(fields::VERSION_FIELD.as_bytes())?;
        append(b": ")?;
        append(fields::VERSION.as_bytes())?;
        append(b"\r\n")?;
        if let Some(origin) = &self.origin {
            append(b"origin: ")?;
            append(origin.0.as_bytes())?;
            append(b"\r\n")?;
        }
        if !self.protocols.is_empty() {
            append(fields::PROTOCOL_FIELD.as_bytes())?;
            append(b": ")?;
            for (i, p) in self.protocols.iter().enumerate() {
                if i > 0 {
                    append(b", ")?;
                }
                append(p.as_str().as_bytes())?;
            }
            append(b"\r\n")?;
        }
        for ExtraHeader { name, value } in &self.headers {
            append(name.as_bytes())?;
            append(b": ")?;
            append(value)?;
            append(b"\r\n")?;
        }
        append(b"\r\n")?;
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
    /// let (answer, _) = client.verify_head(response)?.expect("complete");
    /// let straumr_ws::OpeningResponse::Opened { protocol } = answer else { panic!("refused") };
    /// assert_eq!(protocol, None);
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
}
/// Header names only: extra headers carry credentials (`Authorization`,
/// `Cookie`).
impl fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // budget: caller: the header names the caller configured
        let names: Vec<&str> = self.headers.iter().map(|h| h.name.as_str()).collect();
        f.debug_struct("ClientHandshake")
            .field("has_nonce", &self.opening.is_some())
            // Their number: some servers take a token that way.
            .field("protocols", &self.protocols.len())
            .field("origin_bytes", &self.origin.as_ref().map(|o| o.0.len()))
            .field("headers", &names)
            .finish_non_exhaustive()
    }
}

impl Default for ClientHandshake {
    fn default() -> Self {
        Self::new()
    }
}
