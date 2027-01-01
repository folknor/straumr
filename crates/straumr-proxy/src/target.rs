//! Destination schemes, routing slots and the URL exposed to PAC.
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::host::{HostName, parse_host};
use std::{fmt, net::IpAddr};
use url::Url;

/// A normalized scheme outside the four web schemes. Only constructed
/// through the same validation used for targets and bypass rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherScheme(String);
impl OtherScheme {
    /// `name` is in lower case, as `TargetScheme::parse` leaves it.
    pub(crate) fn is(&self, name: &str) -> bool {
        self.0 == name
    }
}

/// The destination scheme, independent of the protocol spoken by the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetScheme {
    Web(straumr_http_core::WebScheme),
    Other(OtherScheme),
}
pub(crate) fn valid_scheme(scheme: &str) -> bool {
    scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

impl TargetScheme {
    pub(crate) fn parse(scheme: &str) -> Result<Self> {
        if !valid_scheme(scheme) {
            return Err(Error::Invalid(crate::error::InvalidInput::TargetScheme));
        }
        let scheme = scheme.to_ascii_lowercase();
        Ok(straumr_http_core::WebScheme::parse(&scheme)
            .map_or(Self::Other(OtherScheme(scheme)), Self::Web))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Web(scheme) => scheme.as_str(),
            Self::Other(scheme) => &scheme.0,
        }
    }
}

#[cfg(any(
    test,
    windows,
    target_os = "macos",
    feature = "pac",
    feature = "http-connector"
))]
fn in_the_open(scheme: straumr_http_core::WebScheme) -> bool {
    scheme.transport() == straumr_http_core::Transport::Plain
}

/// What a route is chosen for: a scheme, a host and a port.
///
/// An IPv4 address and its IPv4-mapped IPv6 form are the same host, as in a
/// [`ProxyAddress`](crate::ProxyAddress). A PAC script and a proxy are told of it in the form
/// in which it was given.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    scheme: TargetScheme,
    pub(crate) host: HostName,
    port: std::num::NonZeroU16,
    pub(crate) path: String,
}
impl Target {
    /// A target with no URL, such as `("imap", "mail.example", 143)`.
    pub fn new(scheme: &str, host: &str, port: u16) -> Result<Self> {
        Self::at_path(scheme, host, port, "/")
    }
    fn at_path(scheme: &str, host: &str, port: u16, path: &str) -> Result<Self> {
        Self::checked(TargetScheme::parse(scheme)?, host, port, path)
    }
    fn checked(scheme: TargetScheme, host: &str, port: u16, path: &str) -> Result<Self> {
        let port = std::num::NonZeroU16::new(port)
            .ok_or(Error::Invalid(crate::error::InvalidInput::TargetPort))?;
        Ok(Self {
            scheme,
            host: parse_host(host).ok_or(Error::Invalid(crate::error::InvalidInput::TargetHost))?,
            port,
            path: path.into(),
        })
    }
    pub fn from_url(url: &Url) -> Result<Self> {
        Self::of_url(url, url.path())
    }
    // HTTP admits names that proxy routing rejects. Keep the proxy host
    // check and normalization even when the authority was checked by HTTP.
    #[cfg(feature = "http-connector")]
    pub(crate) fn for_http(origin: straumr_dial::RouteOrigin<'_>, path: &str) -> Result<Self> {
        use straumr_http_core::{Transport, WebScheme};
        let scheme = match origin.scheme().transport() {
            Transport::Plain => WebScheme::Http,
            Transport::Tls => WebScheme::Https,
        };
        Self::checked(
            TargetScheme::Web(scheme),
            origin.host_str(),
            origin.port(),
            path,
        )
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn for_path(path: straumr_dial::RoutePath<'_>) -> Result<Self> {
        Self::for_http(path.origin(), path.path())
    }
    fn of_url(url: &Url, path: &str) -> Result<Self> {
        Self::at_path(
            url.scheme(),
            url.host_str()
                .ok_or(Error::Invalid(crate::error::InvalidInput::TargetHost))?,
            match straumr_http_core::WebScheme::parse(url.scheme()) {
                Some(web) => url.port().unwrap_or(web.transport().default_port()),
                None => url
                    .port_or_known_default()
                    .ok_or(Error::Invalid(crate::error::InvalidInput::TargetPort))?,
            },
            path,
        )
    }
    pub fn parse(url: &str) -> Result<Self> {
        Self::from_url(
            &Url::parse(url).map_err(|_| Error::Invalid(crate::error::InvalidInput::TargetUrl))?,
        )
    }
    pub fn scheme(&self) -> &TargetScheme {
        &self.scheme
    }
    /// The host without brackets.
    pub fn host(&self) -> String {
        self.host.bare()
    }
    pub fn port(&self) -> u16 {
        self.port.get()
    }
    pub(crate) fn ip(&self) -> Option<IpAddr> {
        self.host.ip()
    }
    pub(crate) fn at_ip(&self, ip: IpAddr) -> Self {
        Self {
            host: ip.into(),
            ..self.clone()
        }
    }
    pub(crate) fn at_address(&self, address: std::net::SocketAddr) -> Result<Self> {
        let port = std::num::NonZeroU16::new(address.port())
            .ok_or(Error::Invalid(crate::error::InvalidInput::TargetPort))?;
        Ok(Self {
            host: address.ip().into(),
            port,
            ..self.clone()
        })
    }

    /// What a PAC script may see. Never userinfo, a query or a fragment, and
    /// only the origin of a secure URL.
    #[cfg(any(test, feature = "pac"))]
    pub(crate) fn pac_url(&self) -> String {
        let default = match self.scheme {
            TargetScheme::Web(scheme) => scheme.transport().default_port(),
            TargetScheme::Other(_) => 0,
        };
        self.shown_as(self.scheme.as_str(), default)
    }
    /// The same for the engines of the system, which take web pages only: for
    /// other schemes CFNetwork answers with an empty list, and WinHTTP is
    /// known to refuse them. As in Chromium a WebSocket is shown as `http` or
    /// `https`. Every other protocol is `https`, which a proxy has to tunnel
    /// too.
    #[cfg(any(test, windows, target_os = "macos"))]
    pub(crate) fn native_pac_url(&self) -> String {
        let transport = match self.scheme {
            TargetScheme::Web(scheme) => scheme.transport(),
            TargetScheme::Other(_) => straumr_http_core::Transport::Tls,
        };
        let scheme = match transport {
            straumr_http_core::Transport::Plain => straumr_http_core::WebScheme::Http.as_str(),
            straumr_http_core::Transport::Tls => straumr_http_core::WebScheme::Https.as_str(),
        };
        self.shown_as(scheme, transport.default_port())
    }
    /// The same without the path. A path that is none to Core Foundation, such as one with a `|`,
    /// must not end the connection, and CFNetwork keeps the path from the script anyway.
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn native_pac_origin(&self) -> String {
        let path = "/".into();
        Self {
            path,
            ..self.clone()
        }
        .native_pac_url()
    }
    /// Whether the engine of a PAC script is given more of the URL than its origin. CFNetwork shows
    /// the script no more than that all the same.
    #[cfg(any(
        test,
        windows,
        target_os = "macos",
        feature = "pac",
        feature = "http-connector"
    ))]
    pub(crate) fn shows_path(&self) -> bool {
        matches!(self.scheme, TargetScheme::Web(web) if in_the_open(web))
    }
    #[cfg(any(test, windows, target_os = "macos", feature = "pac"))]
    fn shown_as(&self, scheme: &str, default_port: u16) -> String {
        let path = if self.shows_path() {
            self.path.as_str()
        } else {
            "/"
        };
        if self.port() == default_port {
            format!("{scheme}://{}{path}", self.host)
        } else {
            format!("{scheme}://{}:{}{path}", self.host, self.port)
        }
    }
}
impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Target(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(feature = "http-connector")]
    fn checked_http_origins_preserve_proxy_identity_and_only_the_path() {
        for url in [
            "http://example.test./p?q",
            "https://[::1]:444/a%2Fb?x",
            "http://[::ffff:127.0.0.1]/",
        ] {
            let origin = straumr_dial::OriginHost::from_url(Url::parse(url).unwrap()).unwrap();
            let target = Target::for_path(origin.route_path()).unwrap();
            assert_eq!(target, Target::from_url(origin.url()).unwrap());
            assert_eq!(target.path, origin.url().path());
            assert_eq!(
                Target::for_http(origin.routing_origin(), "/").unwrap().path,
                "/"
            );
        }
    }
    #[test]
    fn discovery_schemes_follow_url_syntax() {
        let target = Target::parse("git+ssh://repo.test:22/path").unwrap();
        assert_eq!(target.pac_url(), "git+ssh://repo.test:22/");
        assert_eq!(
            Target::new("A.B-c", "h", 1).unwrap().scheme().as_str(),
            "a.b-c"
        );
        assert!(Target::new("1bad", "h", 1).is_err());
    }

    #[test]
    fn a_mapped_address_is_the_same_target_and_keeps_its_spelling() {
        let of = |url| Target::parse(url).unwrap();
        let (plain, mapped) = (of("http://10.0.0.1/"), of("http://[::ffff:10.0.0.1]/"));
        assert!(plain == mapped && plain != of("http://[::10.0.0.1]/"));
        assert_eq!(plain.ip(), mapped.ip());
        assert_eq!(mapped.host(), "::ffff:10.0.0.1");
        assert_eq!(mapped.pac_url(), "http://[::ffff:a00:1]/");
    }

    #[test]
    fn scripts_see_no_secrets() {
        let see = |u| Target::parse(u).unwrap().pac_url();
        assert_eq!(see("https://u:p@h.x/secret?token=1"), "https://h.x/");
        assert_eq!(
            see("http://u:p@h.x:81/path?token=1#f"),
            "http://h.x:81/path"
        );
        assert_eq!(see("wss://[::1]/x"), "wss://[::1]/");
        assert_eq!(
            Target::new("imap", "mail.x", 143).unwrap().pac_url(),
            "imap://mail.x:143/"
        );
        assert!(Target::new("imap", "a\r\nb", 143).is_err());
        assert!(Target::new("imap", "a\0b", 143).is_err());
    }
    #[test]
    fn the_engines_of_the_system_see_a_web_page() {
        for (url, expected) in [
            ("http://u:p@a.x:81/path?token=1#f", "http://a.x:81/path"),
            ("http://a.x/ws://", "http://a.x/ws://"),
            ("https://a.x/secret", "https://a.x/"),
            ("ws://a.x/chat?token=1", "http://a.x/chat"),
            ("ws://a.x:443/", "http://a.x:443/"),
            ("wss://[::1]:8443/secret", "https://[::1]:8443/"),
            ("wss://a.x:80/", "https://a.x:80/"),
            ("imap://a.x:143/secret", "https://a.x:143/"),
            ("imap://a.x:443/", "https://a.x/"),
            ("ftp://[::1]/secret", "https://[::1]:21/"),
        ] {
            assert_eq!(Target::parse(url).unwrap().native_pac_url(), expected);
        }
        let barred = Target::parse("ws://a.x:81/a|b").unwrap();
        assert_eq!(barred.native_pac_url(), "http://a.x:81/a|b");
        assert_eq!(barred.native_pac_origin(), "http://a.x:81/");
    }
}
