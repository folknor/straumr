//! Server policy for the opening handshake: which pages may connect
//! ([`OriginPolicy`]), which subprotocols are spoken ([`AcceptPolicy`]), and
//! the public endpoint that both go by.
//!
//! A browser attaches the user's cookies to a WebSocket request from any
//! page, on any site. Without an Origin check, a page on another site can
//! open a socket to this server as the user (cross-site WebSocket
//! hijacking, CWE-1385). Browsers always send `Origin` and a page cannot
//! change it, so the check is the defense. The same-origin rule applies by
//! default.

use crate::engine::ConnectionOptions;
use crate::model::PolicyRefusal;
use crate::opening::ConfigError;
use crate::opening::SubprotocolFault;
use crate::opening::grammar::Subprotocol;
use crate::opening::server::{RequestRefusal, ServerHandshake};
use straumr_http_core::Transport;

mod origin;
mod reply;
use origin::Authorities;
pub use origin::OriginPolicy;
pub use reply::{Decision, ResponseFields};

/// What the server knows about its public endpoint.
///
/// Even a raw TCP or TLS listener sees only the last hop. A proxy can terminate
/// TLS or open a new TLS connection. Only the deployment knows the public
/// scheme and allowed hosts, so neither driver infers them from its stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Endpoint {
    /// Pin the same-origin check to the public transport.
    Known(Transport),
    /// The external scheme is unknown. Compare authorities only.
    #[default]
    BehindProxy,
}

/// A server's handshake policy: who may connect, which subprotocol is
/// spoken, and the limits of the connection that results.
///
/// The default policy: the same-origin rule (a missing
/// `Origin` accepted), no subprotocol, default [`Limits`](crate::Limits).
///
/// # Examples
///
/// ```
/// use straumr_ws::{AcceptPolicy, ConnectionOptions, Limits, OriginPolicy};
///
/// let policy = AcceptPolicy::new()
///     .with_origins(OriginPolicy::allow(&["https://app.example.com"])?)
///     .with_required_protocols(&["v2.rpc", "v1.rpc"])?
///     .with_connection(ConnectionOptions::new().with_limits(Limits::new().with_max_message(1 << 20)));
/// assert_eq!(policy.connection_options().limits().max_message(), 1 << 20);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct AcceptPolicy {
    origins: OriginPolicy,
    // Opening a connection clones the policy. Share all validated lists.
    protocols: std::sync::Arc<[Subprotocol]>,
    require_protocol: bool,
    connection: ConnectionOptions,
    /// Allowed `Host` authorities, validated; empty means any.
    hosts: Authorities,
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
            .field("connection", &self.connection)
            .field("hosts", &self.hosts.0.len())
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl Default for AcceptPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl AcceptPolicy {
    /// The default policy.
    ///
    /// It accepts any `Host`. A service on a private address
    /// (a development daemon on `127.0.0.1`, an agent RPC) is open to DNS
    /// rebinding with it: a page on the attacker's domain, resolved to that address,
    /// sends a matching `Host` and `Origin` of its own choosing. Such a
    /// service needs [`with_hosts`](Self::with_hosts).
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
            connection: ConnectionOptions::new(),
            hosts: Default::default(),
            endpoint: Endpoint::default(),
        }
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
    /// [`ConfigError::InvalidProtocol`] for a non-token or a repeated entry.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, ConfigError, SubprotocolFault};
    ///
    /// assert!(AcceptPolicy::new().with_protocols(&["chat"]).is_ok());
    /// let bad = AcceptPolicy::new().with_protocols(&["a b"]);
    /// assert_eq!(bad, Err(ConfigError::InvalidProtocol(SubprotocolFault::Malformed(0))));
    /// ```
    pub fn with_protocols(mut self, preference: &[&str]) -> Result<Self, ConfigError> {
        self.protocols = Subprotocol::list(preference)
            .map_err(ConfigError::InvalidProtocol)?
            .into();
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
    /// As [`with_protocols`](Self::with_protocols), and for an empty list.
    pub fn with_required_protocols(self, preference: &[&str]) -> Result<Self, ConfigError> {
        if preference.is_empty() {
            return Err(ConfigError::InvalidProtocol(SubprotocolFault::Empty));
        }
        let mut policy = self.with_protocols(preference)?;
        policy.require_protocol = true;
        Ok(policy)
    }

    /// Sets what accepted connections start with: their limits, keepalive and timeouts.
    ///
    /// # Examples
    ///
    /// See [`AcceptPolicy`].
    #[must_use]
    pub fn with_connection(mut self, options: ConnectionOptions) -> Self {
        self.connection = options;
        self
    }

    /// What accepted connections start with.
    #[must_use]
    pub const fn connection_options(&self) -> &ConnectionOptions {
        &self.connection
    }

    /// Removes the Host restriction, restoring the default of accepting any valid Host.
    /// A request without one is refused before a policy sees it, with
    /// [`RequestRefusal::MissingHost`].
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
    /// [`ConfigError::EmptyHosts`] for an empty list or [`ConfigError::HostEntry`] for an entry that is not an
    /// authority that can be opened (userinfo, a port that is empty, zero or invalid, a path,
    /// more than one dot at the end).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, ConfigError};
    ///
    /// let p = AcceptPolicy::new().with_hosts(&["chat.example.com", "[::1]:8080"])?;
    /// assert_eq!(p.hosts().count(), 2);
    /// assert_eq!(p.with_hosts(&[]), Err(ConfigError::EmptyHosts));
    /// for bad in ["u@chat.example", "chat.example:", "chat.example:0", "chat.example..", "chat.example/x", ""] {
    ///     assert_eq!(AcceptPolicy::new().with_hosts(&[bad]), Err(ConfigError::HostEntry(0)));
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_hosts(mut self, hosts: &[&str]) -> Result<Self, ConfigError> {
        self.hosts = Authorities::parse(hosts)?;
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

    /// The `Host` allowlist (empty: any).
    ///
    /// # Examples
    ///
    /// See [`with_hosts`](Self::with_hosts).
    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.hosts.0.iter().map(|host| host.view().as_str())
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
        let place = handshake.place();
        if !self.hosts.allows(place, self.endpoint) {
            return Err(PolicyRefusal::Host);
        }
        if !self
            .origins
            .permits_on_transport(handshake.origin(), place, self.endpoint)
        {
            return Err(PolicyRefusal::Origin);
        }
        let protocol = handshake
            .selection(self.protocols.iter())
            .map(|(entry, _)| entry.clone());
        if protocol.is_none() && self.require_protocol {
            return Err(PolicyRefusal::ProtocolRequired);
        }
        Ok(Decision {
            options: self.connection,
            connection: handshake.connection,
            accept: handshake.accept_key(),
            protocol,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opening::server::RefusalHead;

    #[test]
    fn policy_debug_omits_subprotocol_tokens() {
        let policy = AcceptPolicy::new()
            .with_required_protocols(&["private-token"])
            .unwrap();
        assert!(!format!("{policy:?}").contains("private-token"));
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
        received(host, origin).unwrap()
    }

    fn received(host: &str, origin: Option<&str>) -> Result<ServerHandshake, RequestRefusal> {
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
        ServerHandshake::from_request(&straumr_http_core::Method::GET, "/", fields)
    }

    #[test]
    fn an_empty_port_is_the_default_in_a_url() {
        for host in ["chat.example:", "[::1]:"] {
            let url = crate::opening::WsUrl::parse(&format!("wss://{host}/")).unwrap();
            assert_eq!(url.authority(), host.trim_end_matches(':'));
            assert_eq!(url.port(), 443);
        }
    }

    /// Whoever is asked about an authority for an opening gives the same answer, and a
    /// request with another one never gets to a policy.
    #[test]
    fn every_way_in_refuses_the_same_hosts() {
        for host in ["a:", "[::1]:", "a:0", "[::1]:000", ".", "a..", "a..:80"] {
            assert!(matches!(
                crate::opening::Destination::new(host, "/"),
                Err(ConfigError::InvalidHost)
            ));
            assert_eq!(
                AcceptPolicy::new().with_hosts(&[host]),
                Err(ConfigError::HostEntry(0))
            );
            assert!(!OriginPolicy::any_origin().permits(None, host), "{host}");
            assert_eq!(received(host, None), Err(RequestRefusal::InvalidHost));
        }
        assert_eq!(RequestRefusal::InvalidHost.status(), 400);
    }

    #[test]
    fn a_policy_compares_the_host_and_shows_it_as_sent() {
        for (sent, listed) in [
            ("Example.COM:00080", "example.com:80"),
            ("[0:0::1]:080", "[::1]:80"),
            ("127.0.0.1", "127.0.0.1"),
        ] {
            let request = handshake(sent, None);
            assert_eq!(request.host(), sent);
            let policy = AcceptPolicy::new().with_hosts(&[listed]).unwrap();
            assert!(policy.check(&request).is_ok(), "{sent}");
        }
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
    fn refusal_statuses_fit_even_with_the_longest_delay() {
        use straumr_http_core::RefusalStatus;
        for code in 400..=599 {
            let status = RefusalStatus::new(code).unwrap();
            for seconds in [0, u32::MAX] {
                let head = RefusalHead::new(status, Some(seconds));
                let reason = status.as_status().reason();
                assert!(
                    head.as_slice()
                        .starts_with(format!("HTTP/1.1 {code} {reason}\r\n").as_bytes())
                );
                assert!(
                    head.as_slice()
                        .ends_with(format!("retry-after: {seconds}\r\n\r\n").as_bytes())
                );
            }
        }
        assert!(
            RefusalHead::new(RefusalStatus::TOO_MANY_REQUESTS, None)
                .as_slice()
                .starts_with(b"HTTP/1.1 429 Too Many Requests\r\n")
        );
        assert!(
            RefusalHead::new(RefusalStatus::new(499).unwrap(), None)
                .as_slice()
                .starts_with(b"HTTP/1.1 499 \r\n")
        );
        for error in [
            RequestRefusal::MissingUpgrade,
            RequestRefusal::Policy(PolicyRefusal::Origin),
            RequestRefusal::MissingVersion,
            RequestRefusal::RepeatedVersion,
            RequestRefusal::UnsupportedVersion,
            RequestRefusal::HeadTooLarge(crate::opening::head::test_limit()),
            RequestRefusal::InvalidKey,
        ] {
            let out = error.head();
            let status = error.status();
            let reason = status.as_status().reason();
            assert!(
                out.as_slice()
                    .starts_with(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes())
            );
        }
        for bad in [0, 101, 399, 600] {
            assert!(straumr_http_core::RefusalStatus::new(bad).is_none());
        }
    }

    #[test]
    fn test_origin_allow_entry_with_whitespace_refused() {
        for entry in [
            " https://a",
            "https://a\t",
            "\u{2003}https://a",
            "https://a\u{b}",
        ] {
            assert_eq!(
                OriginPolicy::allow(&[entry]),
                Err(ConfigError::OriginEntry(0))
            );
            assert!(!OriginPolicy::same_origin().permits(Some(entry), "a"));
            // This one does not read it.
            assert!(OriginPolicy::any_origin().permits(Some(entry), "a"));
        }
        for host in [" a", "a ", "a\t"] {
            assert!(!OriginPolicy::any_origin().permits(None, host));
        }
        // An origin says who asks. Nobody connects to it.
        assert!(OriginPolicy::allow(&["https://a:0"]).is_ok());
    }
}
