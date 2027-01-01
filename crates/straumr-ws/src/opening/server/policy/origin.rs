//! Which pages and which names a server takes.

use straumr_http_core::Transport;

use crate::opening::ConfigError;
use crate::opening::grammar::{Host, Origin, Place, WebAuthority};
use crate::opening::server::Endpoint;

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
        WebOrigin {
            transport: self.transport,
            port: self.port,
            // configured: one host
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
    /// [`ConfigError::EmptyOrigins`] for an empty list or
    /// [`ConfigError::OriginEntry`] for an entry that is not such an
    /// origin; nothing is built.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ConfigError, OriginPolicy};
    ///
    /// assert_eq!(OriginPolicy::allow(&[]), Err(ConfigError::EmptyOrigins));
    /// assert!(OriginPolicy::allow(&["https://a.example", "http://[::1]:8080"]).is_ok());
    /// for bad in ["https://a.example/", "a.example", "null", "ftp://a.example", "https://u@a.example"] {
    ///     assert_eq!(OriginPolicy::allow(&[bad]), Err(ConfigError::OriginEntry(0)), "{bad}");
    /// }
    /// ```
    pub fn allow(origins: &[&str]) -> Result<Self, ConfigError> {
        if origins.is_empty() {
            return Err(ConfigError::EmptyOrigins);
        }
        // configured: the allowlist
        let mut list = Vec::with_capacity(origins.len());
        for (index, entry) in origins.iter().enumerate() {
            // configured: one entry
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
    /// connect. Always fails for a Host that no request can open a WebSocket with, such as one
    /// with an empty port. Only [`any_origin`](Self::any_origin) skips parsing the Origin.
    /// Both are the values of their fields, with the whitespace around them already removed.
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
        WebAuthority::parse(host)
            .is_some_and(|host| self.permits_on_transport(origin, host.into(), endpoint))
    }

    pub(super) fn permits_on_transport(
        &self,
        origin: Option<&str>,
        host: Place<&[u8]>,
        endpoint: Endpoint,
    ) -> bool {
        let Some(origin) = origin else {
            return self.allow_missing;
        };
        match &self.rule {
            OriginRule::Any => true,
            OriginRule::SameOrigin => WebOrigin::parse(origin).is_some_and(|o| {
                !matches!(endpoint, Endpoint::Known(t) if t != o.transport)
                    && o.host.eq_ignore_ascii_case(&host.host)
                    && o.port == host.port.unwrap_or(o.transport.default_port())
            }),
            OriginRule::AllowList(origins) => WebOrigin::parse(origin)
                .is_some_and(|o| origins.iter().any(|allowed| o.matches(allowed))),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Authorities(pub(super) std::sync::Arc<[WebAuthority<String>]>);
impl Authorities {
    pub(super) fn parse(hosts: &[&str]) -> Result<Self, ConfigError> {
        if hosts.is_empty() {
            return Err(ConfigError::EmptyHosts);
        }
        // configured: the allowlist
        let mut list = Vec::with_capacity(hosts.len());
        for (index, entry) in hosts.iter().enumerate() {
            // configured: one entry
            let host = WebAuthority::parse_owned(entry.to_string());
            // configured: one entry
            list.push(host.ok_or(ConfigError::HostEntry(index))?);
        }
        Ok(Self(list.into()))
    }
    /// Only compares: whether a request names a usable host is settled when it is read.
    pub(super) fn allows(&self, got: Place<&[u8]>, endpoint: Endpoint) -> bool {
        if self.0.is_empty() {
            return true;
        }
        let default = match endpoint {
            Endpoint::Known(transport) => Some(transport.default_port()),
            Endpoint::BehindProxy => None,
        };
        self.0.iter().any(|entry| {
            let want = Place::from(entry.view());
            want.host.eq_ignore_ascii_case(&got.host)
                && want.port.or(default) == got.port.or(default)
        })
    }
}
