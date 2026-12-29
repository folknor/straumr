//! Destination schemes, routing slots and the URL exposed to PAC.
use crate::{
    Error, Result,
    host::{bare, ip, parse_host},
};
use std::{fmt, net::IpAddr};
use url::{Host, Url};

// FTP can be selected by desktop settings. Giving it an environment
// variable would suppress desktop discovery for every other destination.
macro_rules! slots {
    ($($slot:ident => $field:ident, $variable:expr, $($explicit:ident)?;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub(crate) enum RouteSlot { $($slot,)+ }
        impl RouteSlot {
            pub const ALL: &'static [Self] = &[$(Self::$slot,)+];
            pub const fn variable(self) -> Option<&'static str> {
                match self { $(Self::$slot => $variable,)+ }
            }
            pub fn field(self) -> &'static str {
                match self { $(Self::$slot => stringify!($field),)+ }
            }
            pub fn explicit(self, config: &crate::ProxyConfig) -> Option<(&'static str, &str)> {
                match self { $(Self::$slot => slots!(@input config $($explicit)?),)+ }
            }
        }
        impl crate::ManualProxies {
            pub(crate) fn get(&self, key: RouteSlot) -> &crate::ProxySlot {
                match key { $(RouteSlot::$slot => &self.$field,)+ }
            }
            pub(crate) fn set(&mut self, key: RouteSlot, value: crate::ProxySlot) {
                match key { $(RouteSlot::$slot => self.$field = value,)+ }
            }
        }
    };
    (@input $config:ident $field:ident) => {Some((stringify!($field), &$config.$field))};
    (@input $config:ident) => {None};
}
slots! {
    Http => http, Some("HTTP_PROXY"), http;
    Https => https, Some("HTTPS_PROXY"), https;
    Ftp => ftp, None, ;
    Fallback => fallback, Some("ALL_PROXY"), all;
}

/// A normalized scheme outside the four web schemes. Only constructed
/// through the same validation used for targets and bypass rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherScheme(String);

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
            return Err(Error::Invalid(crate::InvalidInput::TargetScheme));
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

    pub(crate) fn slot(&self) -> RouteSlot {
        match self {
            Self::Web(scheme) => match scheme.transport() {
                straumr_http_core::Transport::Plain => RouteSlot::Http,
                straumr_http_core::Transport::Tls => RouteSlot::Https,
            },
            // In lower case, as `parse` leaves it. No system has a field for
            // `ftps`.
            Self::Other(scheme) if scheme.0 == "ftp" => RouteSlot::Ftp,
            Self::Other(_) => RouteSlot::Fallback,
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
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    scheme: TargetScheme,
    pub(crate) host: Host<String>,
    port: std::num::NonZeroU16,
    pub(crate) path: String,
}
impl Target {
    /// A target with no URL, such as `("imap", "mail.example", 143)`.
    pub fn new(scheme: &str, host: &str, port: u16) -> Result<Self> {
        Self::at_path(scheme, host, port, "/")
    }
    fn at_path(scheme: &str, host: &str, port: u16, path: &str) -> Result<Self> {
        let scheme = TargetScheme::parse(scheme)?;
        let port = std::num::NonZeroU16::new(port)
            .ok_or(Error::Invalid(crate::InvalidInput::TargetPort))?;
        Ok(Self {
            scheme,
            host: parse_host(host).ok_or(Error::Invalid(crate::InvalidInput::TargetHost))?,
            port,
            path: path.into(),
        })
    }
    pub fn from_url(url: &Url) -> Result<Self> {
        Self::of_url(url, url.path())
    }
    /// The same without the path, for what goes by the rest: the path can be long.
    #[cfg(feature = "http-connector")]
    pub(crate) fn of_origin(url: &Url) -> Result<Self> {
        Self::of_url(url, "/")
    }
    fn of_url(url: &Url, path: &str) -> Result<Self> {
        Self::at_path(
            url.scheme(),
            url.host_str()
                .ok_or(Error::Invalid(crate::InvalidInput::TargetHost))?,
            match straumr_http_core::WebScheme::parse(url.scheme()) {
                Some(web) => url.port().unwrap_or(web.transport().default_port()),
                None => url
                    .port_or_known_default()
                    .ok_or(Error::Invalid(crate::InvalidInput::TargetPort))?,
            },
            path,
        )
    }
    pub fn parse(url: &str) -> Result<Self> {
        Self::from_url(
            &Url::parse(url).map_err(|_| Error::Invalid(crate::InvalidInput::TargetUrl))?,
        )
    }
    pub fn scheme(&self) -> &TargetScheme {
        &self.scheme
    }
    /// The host without brackets.
    pub fn host(&self) -> String {
        bare(&self.host)
    }
    pub fn port(&self) -> u16 {
        self.port.get()
    }
    pub(crate) fn ip(&self) -> Option<IpAddr> {
        ip(&self.host)
    }
    pub(crate) fn at_address(&self, address: std::net::SocketAddr) -> Result<Self> {
        let port = std::num::NonZeroU16::new(address.port())
            .ok_or(Error::Invalid(crate::InvalidInput::TargetPort))?;
        let host = match address.ip() {
            IpAddr::V4(ip) => Host::Ipv4(ip),
            IpAddr::V6(ip) => Host::Ipv6(ip),
        };
        Ok(Self {
            host,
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
    /// Whether the engine of a PAC script is given more of the URL than its origin. CFNetwork shows
    /// the script no more than that all the same.
    #[cfg(any(test, windows, target_os = "macos", feature = "pac"))]
    fn shows_path(&self) -> bool {
        matches!(self.scheme, TargetScheme::Web(web) if in_the_open(web))
    }
    /// The same of the target of this URL, without making one.
    #[cfg(feature = "http-connector")]
    pub(crate) fn would_show_path(url: &Url) -> bool {
        straumr_http_core::WebScheme::parse(url.scheme()).is_some_and(in_the_open)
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
    fn isolated_tests_clear_every_route_variable() {
        let mut names: Vec<_> = super::RouteSlot::ALL
            .iter()
            .filter_map(|slot| slot.variable())
            .collect();
        names.extend(["NO_PROXY", "REQUEST_METHOD"]);
        assert_eq!(names, straumr_test_support::PROXY_VARIABLES);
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
    }
}
