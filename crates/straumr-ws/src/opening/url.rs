//! `ws:` and `wss:` URLs (RFC 6455 section 3), and what they say of a request.

use crate::opening::grammar::WebAuthority;
use core::fmt;
use straumr_http_core::grammar::PathAndQuery;

/// A validated HTTP opening destination. A socket address override cannot
/// alter either of the two values sent to the server.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Destination<'a> {
    authority: WebAuthority<&'a str>,
    target: PathAndQuery<'a>,
}
impl<'a> Destination<'a> {
    /// Preserve explicit ports and the exact path and query supplied for a stream.
    /// The authority goes by the rules of a [`WsUrl`], but an empty port is refused here:
    /// it would be sent as it is.
    ///
    /// # Errors
    ///
    /// Reject malformed authorities and request targets before drawing entropy.
    pub fn new(authority: &'a str, target: &'a str) -> Result<Self, crate::opening::ConfigError> {
        let authority =
            WebAuthority::parse(authority).ok_or(crate::opening::ConfigError::InvalidHost)?;
        let target =
            PathAndQuery::parse(target).ok_or(crate::opening::ConfigError::InvalidTarget)?;
        Ok(Self { authority, target })
    }
    /// The value of Host.
    #[must_use]
    pub fn authority(self) -> &'a str {
        self.authority.as_str()
    }
    /// The exact origin-form request target.
    #[must_use]
    pub fn target(self) -> &'a str {
        self.target.as_str()
    }
    pub(crate) fn parts(self) -> (WebAuthority<&'a str>, PathAndQuery<'a>) {
        (self.authority, self.target)
    }
}
impl core::fmt::Debug for Destination<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Destination")
            .field("target_bytes", &self.target().len())
            .finish_non_exhaustive()
    }
}
impl WsUrl {
    /// What to ask for over a stream of the caller's own, which is of this kind: for
    /// [`blocking::connect`](crate::blocking::connect) and the like.
    ///
    /// Nobody can see in a stream whether it runs TLS, so say it here. Both ways around another
    /// one than the URL means is refused. `wss` over a plain stream would send in the clear what
    /// is meant to be secret, and `ws` over TLS would ask for another origin than the URL does, with
    /// another default port. For the rare stream where that is right, as in a tunnel, take
    /// [`Destination::new`]. Opening a stream of the kind that was said stays up to the caller.
    /// The `Dialer` of the `dial` feature does both.
    ///
    /// # Errors
    ///
    /// [`UrlError::Transport`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Transport, UrlError, WsUrl};
    ///
    /// let url = WsUrl::parse("wss://a.example:443/chat")?;
    /// assert_eq!(url.over(Transport::Tls)?.authority(), "a.example");
    /// assert_eq!(url.over(Transport::Plain).err(), Some(UrlError::Transport));
    /// # Ok::<(), UrlError>(())
    /// ```
    pub fn over(&self, transport: Transport) -> Result<Destination<'_>, UrlError> {
        if transport != self.transport {
            return Err(UrlError::Transport);
        }
        Ok(self.destination())
    }

    /// For a stream that is made out of this URL.
    pub(crate) fn destination(&self) -> Destination<'_> {
        Destination {
            authority: self.authority.view(),
            target: PathAndQuery::parse(&self.target).expect("checked when it was read"),
        }
    }
}

use straumr_http_core::{Transport, WebScheme};

/// A parsed WebSocket URL: where to connect, whether to use TLS, and what
/// the opening request says.
///
/// The `dial` feature opens the connection from the URL itself. To bring a
/// stream of your own, open it to [`host`](Self::host) and
/// [`port`](Self::port), wrap it in TLS when [`transport`](Self::transport)
/// is [`Transport::Tls`], and pass what [`over`](Self::over) makes of the URL to `connect`.
///
/// # Examples
///
/// ```
/// use straumr_ws::WsUrl;
///
/// let url = WsUrl::parse("wss://mail.example/jmap/ws?v=1")?;
/// assert_eq!(url.transport(), straumr_ws::Transport::Tls);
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
    transport: Transport,
    /// In the form that `Host` has it in.
    authority: WebAuthority<String>,
    target: String,
}

// Identity follows the wire spelling, including path segments that the
// connector's URL normalizes away. The authority already includes the
// port whenever the scheme does not imply it.
impl PartialEq for WsUrl {
    fn eq(&self, other: &Self) -> bool {
        self.transport == other.transport
            && self.authority == other.authority
            && self.target == other.target
    }
}

impl Eq for WsUrl {}

impl std::hash::Hash for WsUrl {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (self.transport, self.authority(), &self.target).hash(state);
    }
}

/// Shows how long the target is: its path and its query can carry a token.
impl std::fmt::Debug for WsUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsUrl")
            .field("transport", &self.transport)
            .field("target_bytes", &self.target.len())
            .finish()
    }
}

impl WsUrl {
    /// Parses `url`. An empty port takes the scheme default, so the
    /// resulting Host omits the colon.
    ///
    /// Refused: a scheme other than `ws` and `wss`, an empty host, a lone root dot,
    /// multiple trailing dots, port zero, userinfo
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
        let transport = match WebScheme::parse(name) {
            Some(scheme @ (WebScheme::Ws | WebScheme::Wss)) => scheme.transport(),
            Some(WebScheme::Http | WebScheme::Https) => return Err(UrlError::InvalidScheme),
            None if crate::opening::grammar::is_scheme(name.as_bytes()) => {
                return Err(UrlError::InvalidScheme);
            }
            None => return Err(UrlError::MalformedScheme),
        };
        Self::read(transport, rest)
    }

    fn read(transport: Transport, rest: &str) -> Result<Self, UrlError> {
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
        // RFC 6455 section 4.1: the port only when it is not the default.
        let authority =
            WebAuthority::from_url_authority(authority, transport).map_err(|e| match e {
                AuthorityIssue::Host => UrlError::InvalidAuthority,
                AuthorityIssue::Port => UrlError::InvalidPort,
            })?;
        let target = if target.starts_with('/') {
            // configured: a part of the URL
            target.to_owned()
        } else {
            // configured: a part of the URL
            format!("/{target}")
        };
        Ok(Self {
            transport,
            authority,
            target,
        })
    }

    /// What the scheme asks for: TLS for `wss`, and none for `ws`.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// The host to connect to and to verify a certificate against, an IPv6
    /// address without its brackets.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn host(&self) -> &str {
        self.authority.view().bare_host()
    }

    /// The port, 80 or 443 when the URL has none.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn port(&self) -> u16 {
        self.authority
            .view()
            .port()
            .unwrap_or(self.transport.default_port())
    }

    /// The `Host` value: the host, and the port when it is not the default.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn authority(&self) -> &str {
        self.authority.view().as_str()
    }

    #[cfg(feature = "dial")]
    pub(crate) fn web_authority(&self) -> WebAuthority<&str> {
        self.authority.view()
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

/// Why a WebSocket URL could not be used.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UrlError {
    /// URL scheme must be ws or wss.
    InvalidScheme,
    /// Expected `://` after the WebSocket scheme.
    MissingSeparator,
    /// Invalid characters in the WebSocket scheme.
    MalformedScheme,
    /// Percent-encode spaces, controls and non-ASCII bytes.
    NonVisible,
    /// WebSocket URLs cannot contain a fragment.
    Fragment,
    /// Send credentials in a request header instead of URL userinfo.
    UserInfo,
    /// WebSocket URL requires a host.
    MissingHost,
    /// Invalid host or IP literal.
    InvalidAuthority,
    /// A nonempty port must be decimal, not zero, and fit in 16 bits.
    InvalidPort,
    /// Invalid WebSocket path or query.
    InvalidTarget,
    /// Expected two hexadecimal digits after %.
    InvalidEscape,
    /// The URL is not for a stream of this kind: `wss` needs TLS, and `ws` none.
    Transport,
    /// The URL cannot be put to a connector, which takes an `http` or `https` one: the URL
    /// standard refuses the host, such as `xn--a`, or makes another one of it. Only dialing
    /// asks for that.
    Connector,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScheme => f.write_str("URL scheme must be ws or wss"),
            Self::MissingSeparator => f.write_str("expected :// after the WebSocket scheme"),
            Self::MalformedScheme => f.write_str("invalid characters in the WebSocket scheme"),
            Self::NonVisible => f.write_str("percent-encode spaces, controls and non-ASCII bytes"),
            Self::Fragment => f.write_str("WebSocket URLs cannot contain a fragment"),
            Self::UserInfo => {
                f.write_str("send credentials in a request header instead of URL userinfo")
            }
            Self::MissingHost => f.write_str("WebSocket URL requires a host"),
            Self::InvalidAuthority => f.write_str("invalid WebSocket host or IP literal"),
            Self::InvalidPort => f.write_str("expected a decimal port from 1 to 65535"),
            Self::InvalidTarget => f.write_str("invalid WebSocket path or query"),
            Self::InvalidEscape => f.write_str("expected two hexadecimal digits after %"),
            Self::Transport => f.write_str("the URL is not for this kind of stream"),
            Self::Connector => f.write_str("could not construct the HTTP connector URL"),
        }
    }
}

impl core::error::Error for UrlError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for UrlError {}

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
                    u.transport() == Transport::Tls,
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
                format!("WsUrl {{ transport: Tls, target_bytes: {bytes} }}")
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
            ("ws://a:80:/", UrlError::InvalidAuthority),
            ("wss://[::1]:443:/", UrlError::InvalidAuthority),
            ("ws://a:0/", UrlError::InvalidPort),
            ("wss://[::]:000", UrlError::InvalidPort),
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

    #[test]
    fn test_stream_destination_keeps_explicit_port_and_target() {
        let d = Destination::new("Server.example:80", "//room/%2f?key=secret").unwrap();
        assert_eq!(d.authority(), "Server.example:80");
        assert_eq!(d.target(), "//room/%2f?key=secret");
        assert!(!format!("{d:?}").contains("secret"));
        for bad in ["bad host", "", "a:", "a:0", ".", "a..", "a..:80", "a:80:"] {
            let refused = Destination::new(bad, "/").err();
            assert_eq!(
                refused,
                Some(crate::opening::ConfigError::InvalidHost),
                "{bad}"
            );
        }
        assert!(Destination::new("a", "/%x").is_err());
    }

    /// The port of the other kind is written out, so the two never name one place.
    #[test]
    fn a_url_goes_over_its_own_kind_of_stream_only() {
        for (url, kind, other) in [
            ("ws://a/x", Transport::Plain, Transport::Tls),
            ("ws://a:80/x", Transport::Plain, Transport::Tls),
            ("ws://a:443/x", Transport::Plain, Transport::Tls),
            ("wss://a/x", Transport::Tls, Transport::Plain),
            ("wss://a:443/x", Transport::Tls, Transport::Plain),
            ("wss://a:80/x", Transport::Tls, Transport::Plain),
        ] {
            let url = WsUrl::parse(url).unwrap();
            assert_eq!(url.over(other).err(), Some(UrlError::Transport));
            let destination = url.over(kind).unwrap();
            assert_eq!(destination.authority(), url.authority());
            assert_eq!(destination.target(), "/x");
        }
    }
}
