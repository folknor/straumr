//! `ws:` and `wss:` URLs (RFC 6455 section 3).

use crate::{
    error::HandshakeError,
    grammar::{Host, HostPort},
    head::is_visible,
};

/// A parsed WebSocket URL: where to connect, whether to use TLS, and what
/// the opening request says.
///
/// The `dial` feature opens the connection from the URL itself. To bring a
/// stream of your own, open it to [`host`](Self::host) and
/// [`port`](Self::port), wrap it in TLS when [`is_secure`](Self::is_secure)
/// says so, and pass [`authority`](Self::authority) and
/// [`target`](Self::target) to `connect`.
///
/// # Examples
///
/// ```
/// use straumr_ws::WsUrl;
///
/// let url = WsUrl::parse("wss://mail.example/jmap/ws?v=1")?;
/// assert!(url.is_secure());
/// assert_eq!((url.host(), url.port()), ("mail.example", 443));
/// assert_eq!((url.authority(), url.target()), ("mail.example", "/jmap/ws?v=1"));
///
/// let local = WsUrl::parse("ws://[::1]:9222")?;
/// assert_eq!((local.host(), local.port()), ("::1", 9222));
/// assert_eq!((local.authority(), local.target()), ("[::1]:9222", "/"));
/// # Ok::<(), straumr_ws::HandshakeError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WsUrl {
    secure: bool,
    host: String,
    port: u16,
    authority: String,
    target: String,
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
    /// [`HandshakeError::InvalidScheme`] for an unsupported scheme and
    /// [`HandshakeError::InvalidUrl`] for other malformed URLs.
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
    /// use straumr_ws::{HandshakeError, WsUrl};
    /// assert_eq!(WsUrl::parse("http://a/"), Err(HandshakeError::InvalidScheme));
    /// ```
    pub fn parse(url: &str) -> Result<Self, HandshakeError> {
        if let Some((scheme, _)) = url.split_once("://")
            && crate::grammar::is_token(scheme.as_bytes())
            && !scheme.eq_ignore_ascii_case("ws")
            && !scheme.eq_ignore_ascii_case("wss")
        {
            return Err(HandshakeError::InvalidScheme);
        }
        Self::read(url).ok_or(HandshakeError::InvalidUrl)
    }

    fn read(url: &str) -> Option<Self> {
        if !is_visible(url.as_bytes()) || url.contains('#') {
            return None;
        }
        let (scheme, rest) = url.split_once("://")?;
        let secure = scheme.eq_ignore_ascii_case("wss");
        if !secure && !scheme.eq_ignore_ascii_case("ws") {
            return None;
        }
        let (authority, target) =
            rest.split_at_checked(rest.find(['/', '?']).unwrap_or(rest.len()))?;
        let escaped = |e: &str| {
            e.as_bytes()
                .get(..2)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
        };
        if !target.split('%').skip(1).all(escaped) {
            return None;
        }
        let parsed = HostPort::parse(authority.as_bytes())?;
        let default = if secure { 443 } else { 80 };
        // budget: caller: parts of the URL the caller passes
        let port = parsed.port.unwrap_or(default);
        let (host, name) = match parsed.host {
            Host::Name(name) => {
                let name = std::str::from_utf8(name).ok()?.to_owned();
                (name.clone(), name)
            }
            Host::V4(a) => (a.to_string(), a.to_string()),
            Host::V6(a) => (a.to_string(), format!("[{a}]")),
        };
        Some(Self {
            secure,
            host,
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

    /// Whether the scheme is `wss`.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn is_secure(&self) -> bool {
        self.secure
    }

    /// The host to connect to and to verify a certificate against, an IPv6
    /// address without its brackets.
    ///
    /// # Examples
    ///
    /// See [`WsUrl`].
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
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
    type Err = HandshakeError;

    fn from_str(url: &str) -> Result<Self, HandshakeError> {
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
                (u.is_secure(), u.host(), u.port(), u.authority(), u.target()),
                (secure, host, port, authority, target),
                "{url}"
            );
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
            assert_eq!(
                WsUrl::parse(bad),
                Err(HandshakeError::InvalidUrl),
                "{bad:?}"
            );
        }
    }
}
