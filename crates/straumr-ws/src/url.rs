//! `ws:` and `wss:` URLs (RFC 6455 section 3).

use crate::{
    error::UrlError,
    grammar::{Host, HostPort},
};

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
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WsUrl {
    scheme: Scheme,
    host_len: usize,
    port: u16,
    authority: String,
    target: String,
}

/// Shows how long the target is: its path and its query can carry a token.
impl std::fmt::Debug for WsUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsUrl")
            .field("scheme", &self.scheme)
            .field("host", &self.host())
            .field("port", &self.port)
            .field("target_bytes", &self.target.len())
            .finish()
    }
}

impl WsUrl {
    /// Parses `url`.
    ///
    /// Refused: a scheme other than `ws` and `wss`, an empty host, userinfo
    /// (send credentials with
    /// [`ClientHandshake::with_header`](crate::ClientHandshake::with_header)),
    /// a fragment (RFC 6455 section 3), a `%` without two hex digits, and any
    /// byte that is not visible
    /// ASCII: percent-encode the rest first.
    ///
    /// # Errors
    ///
    /// [`UrlError::InvalidScheme`] for an unsupported scheme and
    /// [`UrlError::InvalidUrl`] for other malformed URLs.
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
        let (name, rest) = url.split_once("://").ok_or(UrlError::InvalidUrl)?;
        let scheme = if name.eq_ignore_ascii_case("wss") {
            Scheme::Wss
        } else if name.eq_ignore_ascii_case("ws") {
            Scheme::Ws
        } else if crate::grammar::is_token(name.as_bytes()) {
            return Err(UrlError::InvalidScheme);
        } else {
            return Err(UrlError::InvalidUrl);
        };
        Self::read(scheme, rest).ok_or(UrlError::InvalidUrl)
    }

    fn read(scheme: Scheme, rest: &str) -> Option<Self> {
        let (authority, target) =
            rest.split_at_checked(rest.find(['/', '?']).unwrap_or(rest.len()))?;
        if !straumr_http_core::grammar::is_target_chars(target.as_bytes()) {
            return None;
        }
        let parsed = HostPort::parse(authority.as_bytes())?;
        let default = scheme.default_port();
        // budget: caller: parts of the URL the caller passes
        let port = parsed.port.unwrap_or(default);
        let name = match parsed.host {
            Host::Name(name) => std::str::from_utf8(name).ok()?.to_owned(),
            Host::V4(a) => a.to_string(),
            Host::V6(a) => format!("[{a}]"),
        };
        Some(Self {
            scheme,
            host_len: name.len(),
            port,
            // RFC 6455 section 4.1: the port only when it is not the default.
            authority: if port == default {
                name
            } else {
                format!("{name}:{port}")
            },
            target: if target.starts_with('/') {
                target.to_owned()
            } else {
                format!("/{target}")
            },
        })
    }

    /// Project the validated components into the connector's HTTP URL.
    /// HostPort excludes escaped names and noncanonical numeric hosts.
    /// Set the port separately so no path or query can change the authority.
    /// Only the routing view normalizes dot segments and query escapes.
    #[cfg(feature = "dial")]
    pub(crate) fn connector_url(&self) -> Result<straumr_http::Url, UrlError> {
        let base = match self.scheme {
            Scheme::Ws => "http://example.invalid/",
            Scheme::Wss => "https://example.invalid/",
        };
        let mut url = straumr_http::Url::parse(base).map_err(|_| UrlError::InvalidUrl)?;
        url.set_host(Some(&self.authority[..self.host_len]))
            .map_err(|_| UrlError::InvalidUrl)?;
        url.set_port(Some(self.port))
            .map_err(|()| UrlError::InvalidUrl)?;
        let (path, query) = self
            .target
            .split_once('?')
            .map_or((self.target.as_str(), None), |(path, query)| {
                (path, Some(query))
            });
        url.set_path(path);
        url.set_query(query);
        Ok(url)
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
                format!(
                    "WsUrl {{ scheme: Wss, host: \"a.example\", port: 8443, target_bytes: {bytes} }}"
                )
            );
            assert!(!format!("{url:#?}").contains("s3cret"));
        }
    }

    #[test]
    fn test_url_refused() {
        for bad in [
            "",
            "ws",
            "ws:",
            "ws:/a",
            "ws:///x",
            " ws://a",
            "ws://a\r\nx: y",
            "ws://a/\u{e6}",
            "ws://user@a",
            "ws://user:pw@a/",
            "ws://a/x#frag",
            "ws://a:65536",
            "ws://a:8x",
            "ws://[::1",
            "ws://::1/",
            "ws://127.1/",
            "ws://%61/",
            "ws://a/%zz",
            "ws://a/%4",
        ] {
            assert_eq!(WsUrl::parse(bad), Err(UrlError::InvalidUrl), "{bad:?}");
        }
    }
}
