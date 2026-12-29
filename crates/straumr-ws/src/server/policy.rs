//! Server policy for the opening handshake: which pages may connect
//! ([`OriginPolicy`]), which subprotocols are spoken ([`AcceptPolicy`]), and
//! the one-call entry points that apply it ([`crate::accept`], [`crate::Acceptor`]).
//!
//! A browser attaches the user's cookies to a WebSocket request from any
//! page, on any site. Without an Origin check, a page on another site can
//! open a socket to this server as the user (cross-site WebSocket
//! hijacking, CWE-1385). Browsers always send `Origin` and a page cannot
//! change it, so the check is the defense. The same-origin rule applies by
//! default.

use crate::fields;
use crate::{
    AcceptKey, ConfigError, Connection, InvalidLimit, Keepalive, Limits, PolicyRefusal,
    RequestRefusal, ServerHandshake,
    conn::settings::ConnectionSettings,
    grammar::{Host, HostPort, Origin, Subprotocol, check_extra, trim_ows},
    limits::HeadBudget,
    url::{Endpoint, Transport},
};

/// Which `Origin` values may open a connection.
///
/// [`Self::any_origin`] accepts every present value, including `null`.
/// The other rules compare RFC 6454 serialized origins: scheme and host
/// ASCII case-insensitively, IP literals by value, ports after the scheme's
/// default (80 for `http`, 443 for `https`) is filled in. Never by prefix,
/// suffix, or substring: `https://example.com.evil.net` is not
/// `https://example.com`. The opaque origin `null` never matches, and only
/// `http` and `https` origins match at all (a web page has one of those).
///
/// # Examples
///
/// ```
/// use straumr_ws::OriginPolicy;
///
/// let policy = OriginPolicy::allow(&["https://app.example.com"])?;
/// assert!(policy.permits(Some("HTTPS://APP.EXAMPLE.COM:443"), "ws.example.com"));
/// assert!(!policy.permits(Some("https://app.example.com.evil.net"), "ws.example.com"));
/// assert!(!policy.permits(Some("null"), "ws.example.com"));
///
/// // The default: the page's authority must be the Host it connects to.
/// let same = OriginPolicy::same_origin();
/// assert!(same.permits(Some("https://chat.example.com"), "chat.example.com"));
/// assert!(!same.permits(Some("https://evil.example"), "chat.example.com"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```compile_fail
/// use straumr_ws::OriginPolicy;
/// let policy = OriginPolicy::AllowList { origins: vec!["bad".into()], allow_missing: false };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginPolicy {
    rule: OriginRule,
    allow_missing: bool,
}

#[derive(Clone, PartialEq, Eq)]
enum OriginRule {
    SameOrigin,
    AllowList(std::sync::Arc<[WebOrigin<Vec<u8>>]>),
    Any,
}

impl core::fmt::Debug for OriginRule {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SameOrigin => f.write_str("SameOrigin"),
            Self::Any => f.write_str("Any"),
            Self::AllowList(origins) => f.debug_tuple("AllowList").field(&origins.len()).finish(),
        }
    }
}

impl Default for OriginPolicy {
    fn default() -> Self {
        Self::same_origin()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WebOrigin<T> {
    transport: Transport,
    host: Host<T>,
    port: u16,
}

impl<'a> WebOrigin<&'a [u8]> {
    fn parse(value: &'a str) -> Option<Self> {
        let origin = Origin::parse(value.as_bytes())?;
        use straumr_http_core::WebScheme;
        let scheme = WebScheme::parse(std::str::from_utf8(origin.scheme).ok()?)?;
        let transport = match scheme {
            WebScheme::Http | WebScheme::Https => scheme.transport(),
            WebScheme::Ws | WebScheme::Wss => return None,
        };
        Some(Self {
            transport,
            host: origin.host,
            port: origin.port.unwrap_or(transport.default_port()),
        })
    }

    fn into_owned(self) -> WebOrigin<Vec<u8>> {
        // budget: caller: a configured origin
        WebOrigin {
            transport: self.transport,
            port: self.port,
            host: self.host.map_name(<[u8]>::to_vec),
        }
    }

    fn matches(&self, allowed: &WebOrigin<Vec<u8>>) -> bool {
        self.transport == allowed.transport
            && self.port == allowed.port
            && self.host.eq_ignore_ascii_case(&allowed.host)
    }
}

impl OriginPolicy {
    /// The same-origin rule, accepting a missing `Origin`: the
    /// default.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::OriginPolicy;
    ///
    /// let p = OriginPolicy::same_origin();
    /// assert!(p.permits(Some("http://127.0.0.1:8080"), "127.0.0.1:8080"));
    /// assert!(!p.permits(Some("http://127.0.0.1:9090"), "127.0.0.1:8080"));
    /// assert!(p.permits(None, "127.0.0.1:8080"));
    /// ```
    #[must_use]
    pub const fn same_origin() -> Self {
        Self {
            rule: OriginRule::SameOrigin,
            allow_missing: true,
        }
    }

    /// An allowlist of serialized origins, each `http` or `https`, with a
    /// host and an optional port, and no path, query, userinfo, or trailing
    /// slash. A missing `Origin` is accepted (see
    /// [`allow_missing`](Self::allow_missing)).
    ///
    /// # Errors
    ///
    /// [`ConfigError::OriginEntry`] for an entry that is not such an
    /// origin; nothing is built.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ConfigError, OriginPolicy};
    ///
    /// assert!(OriginPolicy::allow(&["https://a.example", "http://[::1]:8080"]).is_ok());
    /// for bad in ["https://a.example/", "a.example", "null", "ftp://a.example", "https://u@a.example"] {
    ///     assert_eq!(OriginPolicy::allow(&[bad]), Err(ConfigError::OriginEntry(0)), "{bad}");
    /// }
    /// ```
    pub fn allow(origins: &[&str]) -> Result<Self, ConfigError> {
        // budget: caller
        let mut list = Vec::with_capacity(origins.len());
        for (index, entry) in origins.iter().enumerate() {
            if entry.trim() != *entry {
                return Err(ConfigError::OriginEntry(index));
            }
            list.push(
                WebOrigin::parse(entry)
                    .ok_or(ConfigError::OriginEntry(index))?
                    .into_owned(),
            );
        }
        Ok(Self {
            rule: OriginRule::AllowList(list.into()),
            allow_missing: true,
        })
    }

    /// Every Origin is accepted. The name is loud on purpose: grep for it.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(straumr_ws::OriginPolicy::any_origin().permits(Some("https://anyone.example"), "a"));
    /// ```
    #[must_use]
    pub const fn any_origin() -> Self {
        Self {
            rule: OriginRule::Any,
            allow_missing: true,
        }
    }

    /// Sets whether a request without `Origin` is accepted under any matching rule.
    ///
    /// # Examples
    ///
    /// ```
    /// let strict = straumr_ws::OriginPolicy::same_origin().allow_missing(false);
    /// assert!(!strict.permits(None, "a.example"));
    /// ```
    #[must_use]
    pub fn allow_missing(mut self, allow: bool) -> Self {
        self.allow_missing = allow;
        self
    }

    /// Whether a request with this `Origin` (or none) to this `Host` may
    /// connect. An invalid Host or empty port always fails. Only
    /// [`any_origin`](Self::any_origin) skips parsing the Origin.
    ///
    /// # Examples
    ///
    /// See [`OriginPolicy`].
    #[must_use]
    pub fn permits(&self, origin: Option<&str>, host: &str) -> bool {
        self.permits_at(origin, host, Endpoint::BehindProxy)
    }

    /// As [`Self::permits`], with the actual endpoint instead of assuming a proxy.
    #[must_use]
    pub fn permits_at(&self, origin: Option<&str>, host: &str, endpoint: Endpoint) -> bool {
        self.permits_on_transport(origin, HostPort::parse(trim_ows(host.as_bytes())), endpoint)
    }

    fn permits_on_transport(
        &self,
        origin: Option<&str>,
        host: Option<HostPort<'_>>,
        endpoint: Endpoint,
    ) -> bool {
        let Some(host) = host.filter(|h| !h.empty_port()) else {
            return false;
        };
        let Some(origin) = origin else {
            return self.allow_missing;
        };
        match &self.rule {
            OriginRule::Any => true,
            OriginRule::SameOrigin => WebOrigin::parse(origin).is_some_and(|o| {
                !matches!(endpoint, Endpoint::Known(t) if t != o.transport)
                    && o.host.eq_ignore_ascii_case(&host.host)
                    && o.port == host.port().unwrap_or(o.transport.default_port())
            }),
            OriginRule::AllowList(origins) => WebOrigin::parse(origin)
                .is_some_and(|o| origins.iter().any(|allowed| o.matches(allowed))),
        }
    }
}

/// A server's handshake policy: who may connect, which subprotocol is
/// spoken, and the limits of the connection that results.
///
/// The default policy: the same-origin rule (a missing
/// `Origin` accepted), no subprotocol, default [`Limits`].
///
/// # Examples
///
/// ```
/// use straumr_ws::{AcceptPolicy, Limits, OriginPolicy};
///
/// let policy = AcceptPolicy::new()
///     .with_origins(OriginPolicy::allow(&["https://app.example.com"])?)
///     .with_required_protocols(&["v2.rpc", "v1.rpc"])?
///     .with_limits(Limits::new().with_max_message(1 << 20));
/// assert_eq!(policy.limits().max_message(), 1 << 20);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct AcceptPolicy {
    origins: OriginPolicy,
    // Opening a connection clones the policy. Share all validated lists.
    protocols: std::sync::Arc<[Subprotocol]>,
    require_protocol: bool,
    max_request_head: usize,
    settings: ConnectionSettings,
    /// Allowed `Host` authorities, validated; empty means any.
    hosts: std::sync::Arc<[straumr_http_core::grammar::OwnedAuthority]>,
    /// Whether the endpoint is reached over TLS, when known.
    endpoint: Endpoint,
}

/// A subprotocol can carry a token, including one selected from a request.
impl core::fmt::Debug for AcceptPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AcceptPolicy")
            .field("origins", &self.origins)
            .field("protocols", &self.protocols.len())
            .field("require_protocol", &self.require_protocol)
            .field("max_request_head", &self.max_request_head)
            .field("settings", &self.settings)
            .field("hosts", &self.hosts.len())
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

/// Proof that a particular opening request passed an acceptance policy.
///
/// # Examples
///
/// See [`AcceptPolicy::check`].
///
/// ```compile_fail
/// use straumr_ws::ServerHandshake;
///
/// fn respond(request: &ServerHandshake, out: &mut Vec<u8>) {
///     request.write_response(None, out);
/// }
/// ```
#[non_exhaustive]
#[derive(PartialEq, Eq)]
pub struct Decision<'a> {
    settings: ConnectionSettings,
    connection: crate::conn::Id,
    accept: &'a AcceptKey,
    protocol: Option<&'a str>,
}

impl core::fmt::Debug for Decision<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Decision")
            .field("protocol_bytes", &self.protocol.map(str::len))
            .finish_non_exhaustive()
    }
}

impl<'a> Decision<'a> {
    /// The server [`Connection`] of a request, with this policy's limits and timeouts: for
    /// an HTTP server that wrote the `101` itself, after
    /// [`AcceptPolicy::check`]. It has the [number](ServerHandshake::connection) of the request.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, Limits, ServerHandshake};
    ///
    /// let request = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let policy = AcceptPolicy::new().with_limits(Limits::new().with_max_message(64 * 1024));
    /// let connection = policy.check(&request)?.into_connection();
    /// assert_eq!(connection.limits().max_message(), 64 * 1024);
    /// assert_eq!(connection.id(), request.connection());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn into_connection(self) -> Connection {
        let connection = Connection::numbered_server(self.connection);
        self.settings.apply(connection)
    }

    /// The first preferred subprotocol the client offered, if any.
    ///
    /// See [`AcceptPolicy::check`] for an example.
    #[must_use]
    pub fn protocol(&self) -> Option<&'a str> {
        self.protocol
    }

    /// Writes the `101` with the negotiated subprotocol and `extra` response
    /// headers (a `Set-Cookie`, a server name). Extra headers are validated: a token name that is not
    /// one the handshake writes itself (`upgrade`, `connection`,
    /// `sec-websocket-*`, ...), and a value with no control bytes and no
    /// surrounding whitespace.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidExtraHeader`] for a bad extra header.
    /// Nothing is written then.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ConfigError, ServerHandshake};
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let decision = straumr_ws::AcceptPolicy::new().check(&h)?;
    /// let mut out = Vec::new();
    /// decision.write_response_with(&[("x-served-by", b"edge-1")], &mut out)?;
    /// assert!(out.ends_with(b"x-served-by: edge-1\r\n\r\n"));
    /// let bad = decision.write_response_with(&[("Upgrade", b"h2c")], &mut out);
    /// assert_eq!(bad, Err(ConfigError::ReservedHeader));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn write_response_with(
        &self,
        extra: &[(&str, &[u8])],
        out: &mut Vec<u8>,
    ) -> Result<(), ConfigError> {
        for (name, value) in extra {
            check_extra(name, value)?;
        }
        self.write_fields(out, extra);
        Ok(())
    }

    /// Append a response of at most `limit` bytes, excluding the existing prefix.
    ///
    /// # Errors
    ///
    /// Invalid extra fields or [`ConfigError::ResponseTooLarge`] leave `out` unchanged.
    pub fn write_bounded(
        &self,
        extra: &[(&str, &[u8])],
        limit: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), ConfigError> {
        for (name, value) in extra {
            check_extra(name, value)?;
        }
        let mut size = fields::Size(0);
        self.write_fields(&mut size, extra);
        if size.0 > limit {
            return Err(ConfigError::ResponseTooLarge {
                bytes: size.0,
                limit,
            });
        }
        self.write_fields(out, extra);
        Ok(())
    }

    fn write_fields(&self, out: &mut impl straumr_http_core::Output, extra: &[(&str, &[u8])]) {
        // budget: max_head: status, fixed headers, accept and one protocol
        straumr_http_core::status::write_status_line(
            out,
            straumr_http_core::status::SWITCHING_PROTOCOLS,
        );
        for (name, value) in self.response_fields() {
            straumr_http_core::wire::upgrade_field(out, name, value)
                .expect("validated handshake field");
        }
        for (name, value) in extra {
            // budget: caller: extra fields beyond the fixed handshake
            straumr_http_core::wire::upgrade_field(out, name, value).expect("checked extra field");
        }
        out.put(b"\r\n");
    }

    /// The `101` response's header fields as `(name, value)` pairs, for an
    /// HTTP server that writes the status line itself: `upgrade`, `connection`,
    /// `sec-websocket-accept`, and `sec-websocket-protocol` when one is
    /// selected. For straumr-server use [`AcceptPolicy::upgrade`], which
    /// leaves both hop-by-hop fields to the HTTP writer.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, ServerHandshake};
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ///     ("Sec-WebSocket-Protocol", b"chat"), ("Origin", b"http://a"),
    /// ])?;
    /// let decision = AcceptPolicy::new().with_protocols(&["chat"])?.check(&h)?;
    /// let fields: Vec<_> = decision.response_fields().collect();
    /// assert_eq!(fields, [
    ///     ("upgrade", &b"websocket"[..]),
    ///     ("connection", b"upgrade"),
    ///     ("sec-websocket-accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    ///     ("sec-websocket-protocol", b"chat"),
    /// ]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn response_fields(&self) -> ResponseFields<'a> {
        ResponseFields {
            accept: self.accept.as_bytes(),
            protocol: self.protocol,
            next: 0,
        }
    }

    pub(crate) fn end_to_end(&self) -> ResponseFields<'a> {
        ResponseFields {
            next: 2,
            ..self.response_fields()
        }
    }

    /// Writes the complete `101 Switching Protocols` response, using
    /// the negotiated subprotocol. No
    /// extension is ever accepted. An HTTP server that writes the status line
    /// itself sends [`response_fields`](Self::response_fields) instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ServerHandshake;
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let decision = straumr_ws::AcceptPolicy::new().check(&h)?;
    /// let mut out = Vec::new();
    /// decision.write_response(&mut out);
    /// assert_eq!(out, b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\
    ///     connection: upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn write_response(&self, out: &mut Vec<u8>) {
        self.write_fields(out, &[]);
    }
}

/// The header fields of a `101` response, from
/// [`Decision::response_fields`].
///
/// # Examples
///
/// See [`Decision::response_fields`].
#[derive(Clone)]
pub struct ResponseFields<'s> {
    accept: &'s [u8],
    protocol: Option<&'s str>,
    next: u8,
}

impl core::fmt::Debug for ResponseFields<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponseFields")
            .field("protocol_bytes", &self.protocol.map(str::len))
            .finish_non_exhaustive()
    }
}

impl<'s> Iterator for ResponseFields<'s> {
    type Item = (&'static str, &'s [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let item = match self.next {
                0 | 1 => Some(fields::SWITCH[usize::from(self.next)]),
                2 => Some((fields::ACCEPT_FIELD, self.accept)),
                3 => self
                    .protocol
                    .map(|p| (fields::PROTOCOL_FIELD, p.as_bytes())),
                _ => return None,
            };
            self.next += 1;
            if item.is_some() {
                return item;
            }
        }
    }
}

impl Default for AcceptPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl AcceptPolicy {
    /// The most bytes of a request by default: 16 KiB.
    pub const DEFAULT_MAX_REQUEST_HEAD: usize = crate::tuning::REQUEST_HEAD;

    /// The default policy.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::AcceptPolicy::new(), straumr_ws::AcceptPolicy::default());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            origins: OriginPolicy::same_origin(),
            protocols: Default::default(),
            require_protocol: false,
            max_request_head: Self::DEFAULT_MAX_REQUEST_HEAD,
            settings: ConnectionSettings::new(),
            hosts: Default::default(),
            endpoint: Endpoint::default(),
        }
    }

    /// Sets how large the request may be that an [`Acceptor`](crate::Acceptor) or a driver
    /// reads, request line and fields, with the empty lines that may precede them. More is
    /// [`RequestRefusal::HeadTooLarge`]. A client that nobody knows yet can make the server
    /// hold that much, and an index of its fields that can be several times as large.
    ///
    /// Behind an HTTP server this counts for nothing: [`upgrade`](Self::upgrade) takes
    /// whatever head that server has let through.
    ///
    /// # Errors
    ///
    /// [`InvalidLimit`] outside 256 bytes through 16 MiB.
    ///
    /// # Examples
    ///
    /// ```
    /// let policy = straumr_ws::AcceptPolicy::new().try_with_max_request_head(32 * 1024)?;
    /// assert_eq!(policy.max_request_head(), 32 * 1024);
    /// # Ok::<(), straumr_ws::InvalidLimit>(())
    /// ```
    pub fn try_with_max_request_head(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        self.max_request_head = HeadBudget::Request.head(bytes)?;
        Ok(self)
    }

    /// The most bytes of a request that is read under this policy.
    #[must_use]
    pub const fn max_request_head(&self) -> usize {
        self.max_request_head
    }

    /// Sets the Origin rule.
    ///
    /// # Examples
    ///
    /// See [`AcceptPolicy`].
    #[must_use]
    pub fn with_origins(mut self, origins: OriginPolicy) -> Self {
        self.origins = origins;
        self
    }

    /// Sets the subprotocols this server speaks, in its order of
    /// preference. The first one the client offered is selected, and a client
    /// that offers none of them is accepted without one, also after
    /// [`with_required_protocols`](Self::with_required_protocols).
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidProtocol`] for a non-token, [`ConfigError::DuplicateProtocol`] for a repeated entry.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, ConfigError};
    ///
    /// assert!(AcceptPolicy::new().with_protocols(&["chat"]).is_ok());
    /// assert_eq!(AcceptPolicy::new().with_protocols(&["a b"]), Err(ConfigError::InvalidProtocol(0)));
    /// ```
    pub fn with_protocols(mut self, preference: &[&str]) -> Result<Self, ConfigError> {
        self.protocols = Subprotocol::list(preference)?.into();
        self.require_protocol = false;
        Ok(self)
    }

    /// As [`with_protocols`](Self::with_protocols), but refuses a client that
    /// offers none of these subprotocols
    /// ([`crate::PolicyRefusal::ProtocolRequired`]), instead of accepting it with
    /// no subprotocol.
    ///
    /// # Examples
    ///
    /// See [`AcceptPolicy::check`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::EmptyProtocols`] for an empty list, [`ConfigError::DuplicateProtocol`] for a duplicate or [`ConfigError::InvalidProtocol`] for an invalid token.
    pub fn with_required_protocols(self, preference: &[&str]) -> Result<Self, ConfigError> {
        if preference.is_empty() {
            return Err(ConfigError::EmptyProtocols);
        }
        let mut policy = self.with_protocols(preference)?;
        policy.require_protocol = true;
        Ok(policy)
    }

    /// Sets the limits of accepted connections.
    ///
    /// # Examples
    ///
    /// See [`AcceptPolicy`].
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.settings.limits = limits;
        self
    }

    /// Sets the keepalive and timeouts of accepted connections.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// use straumr_ws::{AcceptPolicy, Keepalive};
    ///
    /// let k = Keepalive::new().with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap());
    /// assert_eq!(AcceptPolicy::new().with_keepalive(k).keepalive(), &k);
    /// ```
    #[must_use]
    pub fn with_keepalive(mut self, keepalive: Keepalive) -> Self {
        self.settings.keepalive = keepalive;
        self
    }

    /// Sets the write timeout of accepted connections, which is off otherwise: see
    /// [`Connection::with_write_timeout`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// let policy = straumr_ws::AcceptPolicy::new().with_write_timeout(Duration::from_secs(10));
    /// # let _ = policy;
    /// ```
    #[must_use]
    pub fn with_write_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.settings.write_timeout = straumr_time::limit(timeout);
        self
    }

    /// Removes the Host restriction, restoring the default of accepting any valid Host.
    #[must_use]
    pub fn any_host(mut self) -> Self {
        self.hosts = Default::default();
        self
    }

    /// Sets the `Host` values this server answers to (the DNS-rebinding
    /// defense: a page on the attacker's domain, resolved to this server's
    /// address, sends the attacker's name as `Host`). Each entry is an RFC
    /// 3986 authority, a host and an optional port, compared ASCII
    /// case-insensitively, IP literals by value. An entry without a port
    /// matches the default port for the public transport selected by
    /// [`with_endpoint`](Self::with_endpoint). With [`Endpoint::BehindProxy`]
    /// it only matches a request without a port.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidHost`] for an empty list or [`ConfigError::HostEntry`] for an entry that is not an
    /// authority (userinfo, an empty or invalid port, a path).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, ConfigError};
    ///
    /// let p = AcceptPolicy::new().with_hosts(&["chat.example.com", "[::1]:8080"])?;
    /// assert_eq!(p.hosts().count(), 2);
    /// assert_eq!(p.with_hosts(&[]), Err(ConfigError::InvalidHost));
    /// for bad in ["u@chat.example", "chat.example:", "chat.example:65536", "chat.example/x", ""] {
    ///     assert_eq!(AcceptPolicy::new().with_hosts(&[bad]), Err(ConfigError::HostEntry(0)));
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_hosts(mut self, hosts: &[&str]) -> Result<Self, ConfigError> {
        if hosts.is_empty() {
            return Err(ConfigError::InvalidHost);
        }
        // budget: caller
        let mut list = Vec::with_capacity(hosts.len());
        for (index, entry) in hosts.iter().enumerate() {
            match straumr_http_core::grammar::OwnedAuthority::parse(entry.to_string()) {
                Some(host) if !host.view().endpoint().empty_port() => list.push(host),
                _ => return Err(ConfigError::HostEntry(index)),
            }
        }
        self.hosts = list.into();
        Ok(self)
    }

    /// Sets the public endpoint. With a known transport, same-origin
    /// requires an HTTPS page for TLS or an HTTP page for plain WebSocket.
    /// Use [`Endpoint::BehindProxy`] when the public scheme is unknown
    /// and same-origin can only compare authorities.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, Endpoint, RequestRefusal, ServerHandshake, Transport};
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"chat.example"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ///     ("Origin", b"http://chat.example"),
    /// ])?;
    /// assert!(AcceptPolicy::new().check(&h).is_ok()); // scheme not compared
    /// let wss = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Tls));
    /// assert_eq!(wss.check(&h), Err(RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin))); // an http page
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: Endpoint) -> Self {
        self.endpoint = endpoint;
        self
    }

    /// The public transport used for same-origin and default-port checks.
    /// Defaults to [`Endpoint::BehindProxy`] when no transport was specified.
    #[must_use]
    pub fn endpoint(&self) -> Endpoint {
        self.endpoint
    }

    /// The keepalive of accepted connections.
    ///
    /// # Examples
    ///
    /// See [`with_keepalive`](Self::with_keepalive).
    #[must_use]
    pub fn keepalive(&self) -> &Keepalive {
        &self.settings.keepalive
    }

    /// The `Host` allowlist (empty: any).
    ///
    /// # Examples
    ///
    /// See [`with_hosts`](Self::with_hosts).
    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.hosts.iter().map(|host| host.view().as_str())
    }

    /// Whether `host` is allowed by the `Host` list (always, when empty).
    fn host_allowed(&self, got: HostPort<'_>) -> bool {
        if self.hosts.is_empty() {
            return true;
        }
        if got.empty_port() {
            return false;
        }
        let default = match self.endpoint {
            Endpoint::Known(transport) => Some(transport.default_port()),
            Endpoint::BehindProxy => None,
        };
        self.hosts.iter().any(|entry| {
            let want = entry.view().endpoint();
            want.host.eq_ignore_ascii_case(&got.host)
                && want.port().or(default) == got.port().or(default)
        })
    }

    /// The Origin rule.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::AcceptPolicy::new().origins(), &straumr_ws::OriginPolicy::same_origin());
    /// ```
    #[must_use]
    pub fn origins(&self) -> &OriginPolicy {
        &self.origins
    }

    /// The limits of accepted connections.
    ///
    /// # Examples
    ///
    /// See [`AcceptPolicy`].
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.settings.limits
    }

    /// Decides on a validated request without writing anything: for an
    /// HTTP layer that writes its own `101`. Each negative check reports
    /// `WsRefused`, even when checking the same request again.
    ///
    /// # Errors
    ///
    /// [`RequestRefusal::Policy`] with [`crate::PolicyRefusal::Host`] or [`crate::PolicyRefusal::Origin`] (answer 403),
    /// [`crate::PolicyRefusal::ProtocolRequired`] (answer 400).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, RequestRefusal, ServerHandshake};
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"chat.example"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ///     ("Origin", b"https://chat.example"), ("Sec-WebSocket-Protocol", b"v1, v2"),
    /// ])?;
    /// let policy = AcceptPolicy::new().with_protocols(&["v2", "v1"])?;
    /// assert_eq!(policy.check(&h)?.protocol(), Some("v2"));
    ///
    /// let strict = AcceptPolicy::new().with_required_protocols(&["v3"])?;
    /// assert_eq!(strict.check(&h), Err(RequestRefusal::Policy(straumr_ws::PolicyRefusal::ProtocolRequired)));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn check<'h>(
        &self,
        handshake: &'h ServerHandshake,
    ) -> Result<Decision<'h>, RequestRefusal> {
        self.judge(handshake).map_err(|cause| {
            crate::reports::Report::Refused(cause).send(handshake.connection());
            RequestRefusal::Policy(cause)
        })
    }

    fn judge<'h>(&self, handshake: &'h ServerHandshake) -> Result<Decision<'h>, PolicyRefusal> {
        let authority = handshake.authority();
        if !self.host_allowed(authority) {
            return Err(PolicyRefusal::Host);
        }
        if !self
            .origins
            .permits_on_transport(handshake.origin(), Some(authority), self.endpoint)
        {
            return Err(PolicyRefusal::Origin);
        }
        let protocol = handshake.select_protocol(self.protocols.iter().map(Subprotocol::as_str));
        if protocol.is_none() && self.require_protocol {
            return Err(PolicyRefusal::ProtocolRequired);
        }
        Ok(Decision {
            settings: self.settings,
            connection: handshake.connection,
            accept: handshake.accept_key(),
            protocol,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::write_refusal;

    #[test]
    fn policy_and_acceptor_debug_omit_subprotocol_tokens() {
        let policy = AcceptPolicy::new()
            .with_required_protocols(&["private-token"])
            .unwrap();
        assert!(!format!("{policy:?}").contains("private-token"));
        let acceptor = crate::Acceptor::with_policy(policy);
        assert!(!format!("{acceptor:#?}").contains("private-token"));
    }

    #[test]
    fn test_origin_allowlist_bypass_attempts_refused() {
        let p = OriginPolicy::allow(&["https://example.com"]).unwrap();
        for evil in [
            "https://example.com.evil.net",
            "https://evilexample.com",
            "https://example.com@evil.net",
            "http://example.com",
            "https://example.com:8443",
            "null",
            "https://example.com/",
            "https://example.com/path",
            "",
            "https://",
        ] {
            assert!(!p.permits(Some(evil), "example.com"), "{evil}");
        }
        for same in [
            "https://example.com",
            "HTTPS://EXAMPLE.COM",
            "https://example.com:443",
            "https://EXAMPLE.com:443",
        ] {
            assert!(p.permits(Some(same), "example.com"), "{same}");
        }
    }

    #[test]
    fn test_same_origin_ports_and_literals_compared() {
        let p = OriginPolicy::same_origin();
        assert!(p.permits(Some("http://example.com"), "example.com"));
        assert!(p.permits(Some("https://example.com"), "example.com"));
        assert!(p.permits(Some("http://example.com"), "example.com:80"));
        assert!(p.permits(Some("https://example.com"), "example.com:443"));
        assert!(p.permits(Some("http://example.com:8080"), "example.com:8080"));
        assert!(!p.permits(Some("http://example.com:8080"), "example.com"));
        assert!(!p.permits(Some("http://example.com"), "example.com:8080"));
        assert!(!p.permits(Some("http://example.com"), "example.com:443"));
        assert!(p.permits(Some("http://[::1]:9000"), "[0:0::1]:9000"));
        assert!(p.permits(Some("http://127.0.0.1"), "127.0.0.1"));
        // Not a web page, or a Host that does not parse: refused.
        assert!(!p.permits(Some("chrome-extension://abc"), "abc"));
        assert!(!p.permits(Some("null"), "example.com"));
        assert!(!p.permits(Some("http://example.com"), "example.com:"));
        assert!(!p.permits(Some("http://example.com"), "u@example.com"));
        assert!(!p.permits(Some("http://example.com"), ""));
    }

    #[test]
    fn test_origin_policy_missing_origin_follows_flag() {
        assert!(OriginPolicy::same_origin().permits(None, "a"));
        assert!(
            !OriginPolicy::same_origin()
                .allow_missing(false)
                .permits(None, "a")
        );
        let list = OriginPolicy::allow(&["https://a.example"])
            .unwrap()
            .allow_missing(false);
        assert!(!list.permits(None, "a.example"));
        let any = OriginPolicy::any_origin();
        assert!(any.permits(None, "a"));
        assert!(!any.clone().allow_missing(false).permits(None, "a"));
        assert!(any.allow_missing(false).permits(Some("null"), "a"));
        assert!(!OriginPolicy::same_origin().permits_at(
            Some("https://a"),
            "a",
            Endpoint::Known(Transport::Plain)
        ));
        assert_eq!(
            OriginPolicy::allow(&["not an origin"]),
            Err(ConfigError::OriginEntry(0))
        );
    }

    fn handshake(host: &str, origin: Option<&str>) -> ServerHandshake {
        let mut fields: Vec<(&str, &[u8])> = std::vec![
            ("Host", host.as_bytes()),
            ("Upgrade", b"websocket"),
            ("Connection", b"Upgrade"),
            ("Sec-WebSocket-Version", b"13"),
            ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
        ];
        if let Some(o) = origin {
            fields.push(("Origin", o.as_bytes()));
        }
        ServerHandshake::from_request(&crate::Method::GET, "/", fields).unwrap()
    }

    #[test]
    fn test_host_allowlist_dns_rebinding_refused_403() {
        let p = AcceptPolicy::new()
            .with_origins(OriginPolicy::any_origin())
            .with_hosts(&["chat.example", "[::1]:8080", "10.0.0.1:9000"])
            .unwrap();
        for ok in [
            "chat.example",
            "CHAT.EXAMPLE",
            "[0::1]:8080",
            "10.0.0.1:9000",
        ] {
            assert!(p.check(&handshake(ok, None)).is_ok(), "{ok}");
        }
        for bad in [
            "attacker.example",
            "chat.example:8080",
            "[::1]",
            "10.0.0.1",
            "chat.example.evil",
        ] {
            assert_eq!(
                p.check(&handshake(bad, None)),
                Err(RequestRefusal::Policy(PolicyRefusal::Host)),
                "{bad}"
            );
        }
        assert_eq!(RequestRefusal::Policy(PolicyRefusal::Host).status(), 403);
        // With the endpoint's scheme known, a port-less entry means its default.
        let tls = p.clone().with_endpoint(Endpoint::Known(Transport::Tls));
        assert!(tls.check(&handshake("chat.example:443", None)).is_ok());
        assert!(tls.check(&handshake("chat.example:80", None)).is_err());
        let plain = p.with_endpoint(Endpoint::Known(Transport::Plain));
        assert!(plain.check(&handshake("chat.example:80", None)).is_ok());
    }

    #[test]
    fn test_secure_same_origin_pins_scheme() {
        assert_eq!(AcceptPolicy::new().endpoint(), Endpoint::BehindProxy);
        assert_eq!(
            AcceptPolicy::new()
                .with_endpoint(Endpoint::Known(Transport::Tls))
                .endpoint(),
            Endpoint::Known(Transport::Tls)
        );
        assert_eq!(
            AcceptPolicy::new()
                .with_endpoint(Endpoint::Known(Transport::Plain))
                .endpoint(),
            Endpoint::Known(Transport::Plain)
        );
        let wss = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Tls));
        assert!(
            wss.check(&handshake("a.example", Some("HTTPS://a.example")))
                .is_ok()
        );
        assert_eq!(
            wss.check(&handshake("a.example", Some("http://a.example"))),
            Err(RequestRefusal::Policy(PolicyRefusal::Origin))
        );
        let proxy = wss.clone().with_endpoint(Endpoint::BehindProxy);
        assert_eq!(proxy.endpoint(), Endpoint::BehindProxy);
        assert!(
            proxy
                .check(&handshake("a.example", Some("http://a.example")))
                .is_ok()
        );
        let ws = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
        assert!(
            ws.check(&handshake("a.example", Some("http://a.example")))
                .is_ok()
        );
        // Missing Origin is still governed by allow_missing.
        assert!(wss.check(&handshake("a.example", None)).is_ok());
    }

    #[test]
    fn test_allow_list_pins_its_own_scheme() {
        let policy = AcceptPolicy::new()
            .with_endpoint(Endpoint::Known(Transport::Tls))
            .with_origins(OriginPolicy::allow(&["http://a.example"]).unwrap());
        assert!(
            policy
                .check(&handshake("a.example", Some("http://a.example")))
                .is_ok()
        );
        assert_eq!(
            policy.check(&handshake("a.example", Some("https://a.example"))),
            Err(RequestRefusal::Policy(PolicyRefusal::Origin))
        );
    }

    #[test]
    fn test_write_refusal_statuses() {
        let mut out = Vec::new();
        write_refusal(
            straumr_http_core::RefusalStatus::TOO_MANY_REQUESTS,
            None,
            &mut out,
        );
        assert!(out.starts_with(b"HTTP/1.1 429 Too Many Requests\r\n"));
        out.clear();
        write_refusal(
            straumr_http_core::RefusalStatus::new(499).unwrap(),
            None,
            &mut out,
        );
        assert!(out.starts_with(b"HTTP/1.1 499 \r\n"));
        for error in [
            RequestRefusal::MissingUpgrade,
            RequestRefusal::Policy(PolicyRefusal::Origin),
            RequestRefusal::UnsupportedVersion,
            RequestRefusal::HeadTooLarge(crate::head::test_limit()),
            RequestRefusal::InvalidKey,
        ] {
            let mut out = Vec::new();
            error.write_response(&mut out);
            let status = error.status();
            let reason = status.as_status().reason();
            assert!(out.starts_with(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes()));
        }
        for bad in [0, 101, 399, 600] {
            assert!(straumr_http_core::RefusalStatus::new(bad).is_none());
        }
    }

    #[test]
    fn test_origin_allow_entry_with_whitespace_refused() {
        assert_eq!(
            OriginPolicy::allow(&[" https://a.example"]),
            Err(ConfigError::OriginEntry(0))
        );
    }
}
