use crate::fields;
use core::{fmt, time::Duration};

use crate::{
    AcceptKey, ConfigError, Connection, Keepalive, Limits, WsError, accept_key,
    grammar::{self, Subprotocol, check_extra},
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
/// let conn = client.connection().unwrap();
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
    write_timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClientOrigin(String);

#[derive(Clone, PartialEq, Eq)]
struct ExtraHeader {
    name: String,
    value: Vec<u8>,
}

impl Drop for ExtraHeader {
    fn drop(&mut self) {
        crate::conn::memory::wipe_vec(&mut self.value);
    }
}

impl ClientHandshake {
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
    /// Returns [`WsError::RandomUnavailable`] with the entropy source's error.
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
            write_timeout: Duration::MAX,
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
    /// assert_eq!(h.connection().unwrap().limits().max_message(), 1 << 30);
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

    /// Sets the write timeout of the resulting connection, which is off otherwise: see
    /// [`Connection::with_write_timeout`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// let request = straumr_ws::ClientHandshake::template().with_write_timeout(Duration::from_secs(10));
    /// # let _ = request;
    /// ```
    #[must_use]
    pub fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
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
        struct Size(usize);
        impl straumr_http_core::Output for Size {
            fn put(&mut self, bytes: &[u8]) {
                self.0 = self.0.saturating_add(bytes.len());
            }
        }

        let mut size = Size(0);
        self.emit_request(host, path, key, &mut size)?;
        if size.0 > crate::ServerHandshake::MAX_HEAD {
            return Err(ConfigError::RequestTooLarge);
        }
        // budget: max_head: size checked before copying any credentials
        out.reserve_exact(size.0);
        self.emit_request(host, path, key, out)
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
            (fields::UPGRADE, fields::WEBSOCKET.as_bytes()),
            (fields::CONNECTION, fields::UPGRADE.as_bytes()),
            (fields::KEY_FIELD, key),
            (fields::VERSION_FIELD, fields::VERSION.as_bytes()),
        ] {
            upgrade_field(out, name, value).map_err(|_| ConfigError::InvalidExtraHeader)?;
        }
        if let Some(origin) = &self.origin {
            upgrade_field(out, "origin", origin.0.as_bytes())
                .map_err(|_| ConfigError::InvalidExtraHeader)?;
        }
        if !self.protocols.is_empty() {
            let mut tokens = [""; crate::ServerHandshake::MAX_PROTOCOLS];
            for (slot, protocol) in tokens.iter_mut().zip(&self.protocols) {
                *slot = protocol.as_str();
            }
            upgrade_tokens(out, fields::PROTOCOL_FIELD, &tokens[..self.protocols.len()])
                .map_err(|_| ConfigError::InvalidProtocol)?;
        }
        for ExtraHeader { name, value } in &self.headers {
            upgrade_field(out, name, value).map_err(|_| ConfigError::InvalidExtraHeader)?;
        }
        out.put(b"\r\n");
        Ok(())
    }

    /// The client [`Connection`] for a verified response, with this
    /// handshake's limits and timeouts, and masking keys from the operating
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
        Ok(self.configure(Connection::try_client()?))
    }

    /// Makes a client connection using the caller's cryptographic source
    /// for masking keys.
    pub fn connection_with_entropy(
        &self,
        fill: impl Fn(&mut [u8]) -> Result<(), crate::EntropyError> + Send + Sync + 'static,
    ) -> Result<Connection, crate::WsError> {
        Ok(self.configure(Connection::try_client_with_entropy(fill)?))
    }

    fn configure(&self, connection: Connection) -> Connection {
        connection
            .with_limits(self.limits)
            .with_keepalive(self.keepalive)
            .with_write_timeout(self.write_timeout)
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
