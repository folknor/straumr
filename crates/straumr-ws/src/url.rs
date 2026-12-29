//! `ws:` and `wss:` URLs (RFC 6455 section 3).

use crate::{
    error::UrlError,
    grammar::{Host, HostPort},
};

/// A validated HTTP opening destination. A socket address override cannot
/// alter either of the two values sent to the server.
#[derive(Clone, Copy)]
pub struct Destination<'a> {
    authority: &'a str,
    target: &'a str,
}
impl<'a> Destination<'a> {
    /// Preserve explicit ports and the exact path and query supplied for a stream.
    /// A literal authority ending in a colon lacks the required port digits.
    ///
    /// # Errors
    ///
    /// Reject malformed authorities and request targets before drawing entropy.
    pub fn new(authority: &'a str, target: &'a str) -> Result<Self, crate::ConfigError> {
        crate::grammar::opening_host(authority.as_bytes())
            .ok_or(crate::ConfigError::InvalidHost)?;
        straumr_http_core::grammar::PathAndQuery::parse(target)
            .ok_or(crate::ConfigError::InvalidTarget)?;
        Ok(Self { authority, target })
    }
    /// The value of Host.
    #[must_use]
    pub fn authority(self) -> &'a str {
        self.authority
    }
    /// The exact origin-form request target.
    #[must_use]
    pub fn target(self) -> &'a str {
        self.target
    }
}
impl core::fmt::Debug for Destination<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Destination")
            .field("target_bytes", &self.target.len())
            .finish_non_exhaustive()
    }
}
impl WsUrl {
    /// Use the validated wire form, independently of the connector's routing URL.
    #[must_use]
    pub fn destination(&self) -> Destination<'_> {
        Destination {
            authority: self.authority(),
            target: self.target(),
        }
    }
}

pub use straumr_http_core::Transport;
use straumr_http_core::WebScheme;

/// What the server knows about its public endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Endpoint {
    /// Pin the same-origin check to the public transport.
    Known(Transport),
    /// The external scheme is unknown. Compare authorities only.
    #[default]
    BehindProxy,
}

/// A WebSocket URL scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// `ws://`
    Ws,
    /// `wss://`
    Wss,
}

impl Scheme {
    /// The transport required by the scheme.
    #[must_use]
    pub const fn transport(self) -> Transport {
        match self {
            Self::Ws => WebScheme::Ws.transport(),
            Self::Wss => WebScheme::Wss.transport(),
        }
    }

    /// Port to use in the absence of an explicit port.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        self.transport().default_port()
    }
}

/// A parsed WebSocket URL: where to connect, whether to use TLS, and what
/// the opening request says.
///
/// The `dial` feature opens the connection from the URL itself. To bring a
/// stream of your own, open it to [`host`](Self::host) and
/// [`port`](Self::port), wrap it in TLS when [`scheme`](Self::scheme)
/// is [`Scheme::Wss`], and pass [`authority`](Self::authority) and
/// [`target`](Self::target) to `connect`.
///
/// # Examples
///
/// ```
/// use straumr_ws::WsUrl;
///
/// let url = WsUrl::parse("wss://mail.example/jmap/ws?v=1")?;
/// assert_eq!(url.scheme(), straumr_ws::Scheme::Wss);
/// assert_eq!((url.host(), url.port()), ("mail.example", 443));
/// assert_eq!((url.authority(), url.target()), ("mail.example", "/jmap/ws?v=1"));
///
/// let local = WsUrl::parse("ws://[::1]:9222")?;
/// assert_eq!((local.host(), local.port()), ("::1", 9222));
/// assert_eq!((local.authority(), local.target()), ("[::1]:9222", "/"));
/// # Ok::<(), straumr_ws::UrlError>(())
/// ```
#[derive(Clone)]
pub struct WsUrl {
    scheme: Scheme,
    host_len: usize,
    port: u16,
    authority: String,
    target: String,
}

// Identity follows the wire spelling, including path segments that the
// connector's URL normalizes away. The authority already includes the
// port whenever the scheme does not imply it.
impl PartialEq for WsUrl {
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.authority == other.authority
            && self.target == other.target
    }
}

impl Eq for WsUrl {}

impl std::hash::Hash for WsUrl {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (self.scheme, &self.authority, &self.target).hash(state);
    }
}

/// Shows how long the target is: its path and its query can carry a token.
impl std::fmt::Debug for WsUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsUrl")
            .field("scheme", &self.scheme)
            .field("target_bytes", &self.target.len())
            .finish()
    }
}

impl WsUrl {
    /// Parses `url`. An empty port takes the scheme default, so the
    /// resulting Host omits the colon.
    ///
    /// Refused: a scheme other than `ws` and `wss`, an empty host, a lone root dot,
    /// multiple trailing dots, userinfo
    /// (send credentials with
    /// [`ClientHandshake::with_header`](crate::ClientHandshake::with_header)),
    /// a fragment (RFC 6455 section 3), a `%` without two hex digits, and any
    /// byte that is not visible
    /// ASCII: percent-encode the rest first.
    ///
    /// # Errors
    ///
    /// [`UrlError::InvalidScheme`] for a scheme other than `ws` and `wss`,
    /// [`UrlError::MalformedScheme`] for a malformed scheme before `://`,
    /// [`UrlError::MissingSeparator`] if the first colon is absent or
    /// lacks the two following slashes, and
    /// a field-specific error for other malformed URLs. Connector-specific
    /// checks run when preparing a dial.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::WsUrl;
    ///
    /// for bad in ["http://a/", "ws://", "ws://u:p@a/", "ws://a/#x", "ws://a b/", "ws://a:99999/"] {
    ///     assert!(WsUrl::parse(bad).is_err(), "{bad}");
    /// }
    /// ```
    ///
    /// ```
    /// use straumr_ws::{UrlError, WsUrl};
    /// assert_eq!(WsUrl::parse("http://a/"), Err(UrlError::InvalidScheme));
    /// ```
    pub fn parse(url: &str) -> Result<Self, UrlError> {
        let (name, rest) = url.split_once(':').ok_or(UrlError::MissingSeparator)?;
        let rest = rest.strip_prefix("//").ok_or(UrlError::MissingSeparator)?;
        let scheme = match WebScheme::parse(name) {
            Some(WebScheme::Ws) => Scheme::Ws,
            Some(WebScheme::Wss) => Scheme::Wss,
            Some(WebScheme::Http | WebScheme::Https) => return Err(UrlError::InvalidScheme),
            None if crate::grammar::is_scheme(name.as_bytes()) => {
                return Err(UrlError::InvalidScheme);
            }
            None => return Err(UrlError::MalformedScheme),
        };
        Self::read(scheme, rest)
    }

    fn read(scheme: Scheme, rest: &str) -> Result<Self, UrlError> {
        if !rest.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(UrlError::NonVisible);
        }
        if rest.contains('#') {
            return Err(UrlError::Fragment);
        }
        let (authority, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if authority.contains('@') {
            return Err(UrlError::UserInfo);
        }
        // One colon can only lead to a port. With more it is an IPv6 address
        // without its brackets.
        if authority.is_empty()
            || authority
                .strip_prefix(':')
                .is_some_and(|port| !port.contains(':'))
        {
            return Err(UrlError::MissingHost);
        }
        use straumr_http_core::grammar::{AuthorityIssue, TargetIssue, check_target_chars};
        check_target_chars(target.as_bytes()).map_err(|e| match e {
            TargetIssue::Character => UrlError::InvalidTarget,
            TargetIssue::Escape => UrlError::InvalidEscape,
        })?;
        let parsed = HostPort::checked(authority.as_bytes()).map_err(|e| match e {
            AuthorityIssue::Host => UrlError::InvalidAuthority,
            AuthorityIssue::Port => UrlError::InvalidPort,
        })?;
        let default = scheme.default_port();
        // budget: caller: parts of the URL the caller passes
        let port = parsed.port().unwrap_or(default);
        if !parsed.host.is_web_host() {
            return Err(UrlError::InvalidAuthority);
        }
        let name = match parsed.host {
            Host::Name(name) => std::str::from_utf8(name)
                .map_err(|_| UrlError::InvalidAuthority)?
                .to_owned(),
            // budget: caller
            Host::V4(a) => a.to_string(),
            // budget: caller
            Host::V6(a) => format!("[{a}]"),
        };
        let host_len = name.len();
        // RFC 6455 section 4.1: the port only when it is not the default.
        let authority = if port == default {
            name
        } else {
            // budget: caller
            format!("{name}:{port}")
        };
        let target = if target.starts_with('/') {
            // budget: caller
            target.to_owned()
        } else {
            // budget: caller
            format!("/{target}")
        };
        Ok(Self {
            scheme,
            host_len,
            port,
            authority,
            target,
        })
    }

    /// The WebSocket scheme.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The host to connect to and to verify a certificate against, an IPv6
    /// address without its brackets.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn host(&self) -> &str {
        self.authority[..self.host_len].trim_matches(['[', ']'])
    }

    /// The port, 80 or 443 when the URL has none.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The `Host` value: the host, and the port when it is not the default.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The request target: the path and the query.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }
}

impl std::str::FromStr for WsUrl {
    type Err = UrlError;

    fn from_str(url: &str) -> Result<Self, UrlError> {
        Self::parse(url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_parts() {
        for (url, secure, host, port, authority, target) in [
            ("ws://a", false, "a", 80, "a", "/"),
            (
                "WSS://A.example:443/x",
                true,
                "A.example",
                443,
                "A.example",
                "/x",
            ),
            ("ws://a:443/x", false, "a", 443, "a:443", "/x"),
            ("ws://a?q=1", false, "a", 80, "a", "/?q=1"),
            ("ws://a/p?q=/?", false, "a", 80, "a", "/p?q=/?"),
            (
                "ws://127.0.0.1:9222/d/1",
                false,
                "127.0.0.1",
                9222,
                "127.0.0.1:9222",
                "/d/1",
            ),
            ("ws://[0:0::1]:80", false, "::1", 80, "[::1]", "/"),
            ("ws://a:/x", false, "a", 80, "a", "/x"),
            ("ws://a//x%20y", false, "a", 80, "a", "//x%20y"),
        ] {
            let u = WsUrl::parse(url).unwrap();
            assert_eq!(
                (
                    u.scheme() == Scheme::Wss,
                    u.host(),
                    u.port(),
                    u.authority(),
                    u.target()
                ),
                (secure, host, port, authority, target),
                "{url}"
            );
        }
    }

    #[test]
    fn debug_shows_no_target() {
        for target in ["/s3cret", "/a?s3cret=s3cret", "?s3cret?x", "/%3Fs3cret"] {
            let url = WsUrl::parse(&format!("wss://a.example:8443{target}")).unwrap();
            let bytes = url.target().len();
            assert_eq!(
                format!("{url:?}"),
                format!("WsUrl {{ scheme: Wss, target_bytes: {bytes} }}")
            );
            let text = format!("{url:#?}");
            assert!(
                !text.contains("s3cret") && !text.contains("a.example") && !text.contains("8443")
            );
        }
    }

    #[test]
    fn nested_url_does_not_supply_the_scheme_separator() {
        assert_eq!(
            WsUrl::parse("wss:/chat?next=https://a.example"),
            Err(UrlError::MissingSeparator)
        );
        let url = WsUrl::parse("wss://chat.example/?next=https://a.example").unwrap();
        assert_eq!(url.target(), "/?next=https://a.example");
    }

    #[test]
    fn test_url_refused() {
        for (bad, error) in [
            ("", UrlError::MissingSeparator),
            ("ws", UrlError::MissingSeparator),
            ("ws:", UrlError::MissingSeparator),
            ("ws:/a", UrlError::MissingSeparator),
            ("ws:///x", UrlError::MissingHost),
            ("ws://:80/", UrlError::MissingHost),
            (" ws://a", UrlError::MalformedScheme),
            ("1ws://a", UrlError::MalformedScheme),
            ("a!://a", UrlError::MalformedScheme),
            ("a+b-c.1://a", UrlError::InvalidScheme),
            ("ws://a\r\nx: y", UrlError::NonVisible),
            ("ws://a/\u{e6}", UrlError::NonVisible),
            ("ws://user@a", UrlError::UserInfo),
            ("ws://user:pw@a/", UrlError::UserInfo),
            ("ws://a/x#frag", UrlError::Fragment),
            ("ws://a:65536", UrlError::InvalidPort),
            ("ws://a:8x", UrlError::InvalidPort),
            ("ws://a:+80", UrlError::InvalidPort),
            ("ws://a:80:1", UrlError::InvalidAuthority),
            ("ws://[::1]:65536", UrlError::InvalidPort),
            ("ws://[::1", UrlError::InvalidAuthority),
            ("ws://::1/", UrlError::InvalidAuthority),
            ("ws://a../", UrlError::InvalidAuthority),
            ("ws://./", UrlError::InvalidAuthority),
            ("ws://127.1/", UrlError::InvalidAuthority),
            ("ws://%61/", UrlError::InvalidAuthority),
            ("ws://a/[x]", UrlError::InvalidTarget),
            ("ws://a/%zz", UrlError::InvalidEscape),
            ("ws://a/%4", UrlError::InvalidEscape),
        ] {
            assert_eq!(WsUrl::parse(bad), Err(error), "{bad:?}");
        }
    }
}

#[test]
fn test_stream_destination_keeps_explicit_port_and_target() {
    let d = Destination::new("Server.example:80", "//room/%2f?key=secret").unwrap();
    assert_eq!(d.authority(), "Server.example:80");
    assert_eq!(d.target(), "//room/%2f?key=secret");
    assert!(!format!("{d:?}").contains("secret"));
    assert!(Destination::new("bad host", "/").is_err());
    assert!(Destination::new("a", "/%x").is_err());
}
