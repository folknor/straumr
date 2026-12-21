//! Proxy endpoints, scheme vocabularies and manual routing tables.
use crate::{
    Credentials, Error, Result, Target,
    host::{bare, parse_host, split_port},
    target::RouteSlot,
};
use std::{fmt, str::FromStr};
use url::Host;
/// The protocol a proxy speaks, and who resolves the name of the origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
    Http,
    /// HTTP over TLS to the proxy.
    Https,
    /// The origin is resolved here and only its IPv4 address is sent.
    Socks4,
    /// The proxy resolves the origin.
    Socks4a,
    /// The origin is resolved here.
    Socks5,
    /// The proxy resolves the origin.
    Socks5h,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Vocabulary {
    Curl,
    Pac,
    WinInet,
    CfNetwork,
    MacOs,
    GSettings,
    Kde,
}

type SchemeRow = (&'static [Vocabulary], &'static str, Option<i32>, Scheme);

const SCHEME_VOCABULARIES: &[SchemeRow] = {
    use Scheme::*;
    use Vocabulary::*;
    // Numeric entries are WINHTTP_INTERNET_SCHEME values.
    &[
        (
            &[Curl, Pac, WinInet, CfNetwork, MacOs, GSettings, Kde],
            "http",
            Some(1),
            Http,
        ),
        // For system slots, HTTPS names the destination protocol. Explicit
        // proxy URLs are parsed separately and can request TLS to the proxy.
        (
            &[WinInet, CfNetwork, MacOs, GSettings, Kde],
            "https",
            None,
            Http,
        ),
        (&[Curl, Pac], "https", Some(2), Https),
        (&[Pac], "proxy", None, Http),
        (&[Curl, Pac, WinInet], "socks", Some(4), Socks4),
        (&[CfNetwork, MacOs, GSettings, Kde], "socks", None, Socks5h),
        (&[Curl, Pac], "socks4", None, Socks4),
        (&[Curl], "socks4a", None, Socks4a),
        (&[Curl], "socks5", None, Socks5),
        (&[Pac], "socks5", None, Socks5h),
        (&[Curl], "socks5h", None, Socks5h),
    ]
};

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks4 => "socks4",
            Self::Socks4a => "socks4a",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }
    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
            _ => 1080,
        }
    }
    pub fn is_socks(self) -> bool {
        !matches!(self, Self::Http | Self::Https)
    }
    /// Whether the origin is resolved on this machine, as curl reads the URL.
    pub fn resolves_locally(self) -> bool {
        matches!(self, Self::Socks4 | Self::Socks5)
    }
    pub(crate) fn from_vocabulary(word: &str, vocabulary: Vocabulary) -> Option<Self> {
        SCHEME_VOCABULARIES
            .iter()
            .find_map(|(sources, token, _, scheme)| {
                (sources.contains(&vocabulary) && token.eq_ignore_ascii_case(word))
                    .then_some(*scheme)
            })
    }

    #[cfg(any(windows, test))]
    pub(crate) fn from_winhttp(code: i32) -> Option<Self> {
        SCHEME_VOCABULARIES
            .iter()
            .find_map(|(_, _, number, scheme)| (*number == Some(code)).then_some(*scheme))
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct ProxyAddr(Scheme, Host<String>, u16);

impl ProxyAddr {
    pub(crate) fn matches(&self, proxy: &Proxy) -> bool {
        (self.0, &self.1, self.2) == (proxy.scheme, &proxy.host, proxy.port)
    }
}

/// Where a proxy is and how to log in to it. Display is `scheme://host:port`
/// and never holds credentials or header values. Neither does Debug.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    pub(crate) scheme: Scheme,
    pub(crate) host: Host<String>,
    pub(crate) port: u16,
    pub(crate) credentials: Option<Credentials>,
    pub(crate) headers: Vec<(http::HeaderName, http::HeaderValue)>,
}
impl Proxy {
    pub(crate) fn address(&self) -> ProxyAddr {
        ProxyAddr(self.scheme(), self.host.clone(), self.port)
    }

    pub fn new(scheme: Scheme, host: &str, port: u16) -> Result<Self> {
        if port == 0 {
            return Err(Error::Invalid(crate::InvalidInput::ProxyPort));
        }
        Ok(Self {
            scheme,
            host: parse_host(host).ok_or(Error::Invalid(crate::InvalidInput::ProxyHost))?,
            port,
            credentials: None,
            headers: Vec::new(),
        })
    }
    /// Reads `[scheme://][user[:password]@]host[:port]`. The scheme defaults
    /// to http. Credentials are percent-decoded. A path is ignored for HTTP
    /// proxies, as curl does, and refused for SOCKS, where it names a socket.
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_endpoint(text, Scheme::Http, Vocabulary::Curl)
    }

    pub(crate) fn parse_endpoint(
        text: &str,
        default: Scheme,
        vocabulary: Vocabulary,
    ) -> Result<Self> {
        let text = text.trim();
        let (scheme, rest) = match text.split_once("://") {
            Some((s, rest)) => (
                Scheme::from_vocabulary(
                    s,
                    if s.eq_ignore_ascii_case("socks") {
                        vocabulary
                    } else {
                        Vocabulary::Curl
                    },
                )
                .ok_or(Error::Invalid(crate::InvalidInput::ProxyScheme))?,
                rest,
            ),
            None => (default, text),
        };
        let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        if scheme.is_socks() && !matches!(path, "" | "/") {
            return Err(Error::Unsupported(crate::UnsupportedFeature::SocksPath));
        }
        let (login, host_port) = match authority.rsplit_once('@') {
            Some((login, host)) => (Some(login), host),
            None => (None, authority),
        };
        let (host, port) =
            split_port(host_port).ok_or(Error::Invalid(crate::InvalidInput::ProxyPort))?;
        let mut proxy = Self::new(scheme, host, port.unwrap_or(scheme.default_port()))?;
        if let Some(login) = login.filter(|s| !s.is_empty()) {
            let (user, password) = login.split_once(':').unwrap_or((login, ""));
            let decode = |s: &str| -> Vec<u8> { percent_encoding::percent_decode_str(s).collect() };
            proxy = proxy.with_credentials(Credentials::new(decode(user), decode(password)))?;
        }
        Ok(proxy)
    }
    /// Refuses a login the proxy's SOCKS version cannot carry. An HTTP login
    /// is checked when the proxy's challenge picks how it is sent.
    pub fn with_credentials(mut self, credentials: Credentials) -> Result<Self> {
        credentials.check(self.scheme)?;
        self.credentials = Some(credentials);
        Ok(self)
    }
    /// A header for the CONNECT request. It is never sent into the tunnel.
    /// A `Proxy-Authorization` given here replaces Basic credentials.
    pub fn with_header(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self> {
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Error::Invalid(crate::InvalidInput::ProxyHeader))?;
        if [
            http::header::HOST,
            http::header::CONTENT_LENGTH,
            http::header::TRANSFER_ENCODING,
        ]
        .contains(&name)
        {
            return Err(Error::Invalid(crate::InvalidInput::ProxyHeader));
        }
        let mut value = http::HeaderValue::from_bytes(value.as_ref())
            .map_err(|_| Error::Invalid(crate::InvalidInput::ProxyHeader))?;
        value.set_sensitive(true);
        self.headers.push((name, value));
        Ok(self)
    }
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }
    /// The host without brackets.
    pub fn host(&self) -> String {
        bare(&self.host)
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub(crate) fn has_custom_authorization(&self) -> bool {
        !self.scheme.is_socks()
            && self
                .headers
                .iter()
                .any(|(name, _)| *name == http::header::PROXY_AUTHORIZATION)
    }
    pub fn has_credentials(&self) -> bool {
        self.credentials.is_some()
    }
}
impl FromStr for Proxy {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}
impl fmt::Display for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}:{}", self.scheme.as_str(), self.host, self.port)
    }
}
impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Proxy({self}")?;
        if self.credentials.is_some() {
            f.write_str(", credentials ***")?;
        }
        f.write_str(")")
    }
}

/// One way to reach a target. A lookup returns them in the order to try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    Direct,
    Proxy(Proxy),
}

/// A configured but unreadable proxy must prevent fallback.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProxySlot {
    #[default]
    Unset,
    Set(Proxy),
    Unreadable,
}

#[cfg(test)]
impl ProxySlot {
    pub(crate) fn expect_proxy(&self) -> &Proxy {
        let Self::Set(proxy) = self else {
            panic!("expected a proxy, got {self:?}")
        };
        proxy
    }
}

/// Manual proxies by destination scheme.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManualProxies {
    /// HTTP and WebSocket destinations.
    pub http: ProxySlot,
    /// HTTPS and secure WebSocket destinations.
    pub https: ProxySlot,
    /// All other destinations and any unset scheme above.
    pub fallback: ProxySlot,
}

impl ManualProxies {
    pub(crate) fn get(&self, slot: RouteSlot) -> &ProxySlot {
        match slot {
            RouteSlot::Http => &self.http,
            RouteSlot::Https => &self.https,
            RouteSlot::Fallback => &self.fallback,
        }
    }

    pub(crate) fn set(&mut self, slot: RouteSlot, value: ProxySlot) {
        match slot {
            RouteSlot::Http => self.http = value,
            RouteSlot::Https => self.https = value,
            RouteSlot::Fallback => self.fallback = value,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub(crate) fn routes(
        &self,
        bypass: &crate::Bypass,
        target: &Target,
        unreadable: impl FnOnce(RouteSlot) -> Error,
    ) -> Result<Vec<Route>> {
        if bypass.matches(target) {
            return Ok(vec![Route::Direct]);
        }
        let mut slot = target.scheme().slot();
        if matches!(self.get(slot), ProxySlot::Unset) {
            slot = RouteSlot::Fallback;
        }
        match self.get(slot) {
            ProxySlot::Set(proxy) => Ok(vec![Route::Proxy(proxy.clone())]),
            ProxySlot::Unreadable => Err(unreadable(slot)),
            ProxySlot::Unset => Ok(vec![Route::Direct]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_proxy_schemes() {
        use Scheme::*;
        use Vocabulary::*;
        for (vocabulary, https, socks) in [
            (Curl, Https, Socks4),
            (Pac, Https, Socks4),
            (WinInet, Http, Socks4),
            (CfNetwork, Http, Socks5h),
            (MacOs, Http, Socks5h),
            (GSettings, Http, Socks5h),
            (Kde, Http, Socks5h),
        ] {
            for (word, scheme) in [("HTTP", Http), ("HTTPS", https), ("SoCkS", socks)] {
                assert_eq!(Scheme::from_vocabulary(word, vocabulary), Some(scheme));
            }
            assert_eq!(Scheme::from_vocabulary("unknown", vocabulary), None);
        }
        for (source, word, scheme) in [
            (Pac, "PROXY", Http),
            (Pac, "SOCKS4", Socks4),
            (Pac, "SOCKS5", Socks5h),
            (Curl, "SOCKS4", Socks4),
            (Curl, "SOCKS4A", Socks4a),
            (Curl, "SOCKS5", Socks5),
            (Curl, "SOCKS5H", Socks5h),
        ] {
            assert_eq!(Scheme::from_vocabulary(word, source), Some(scheme));
        }
        for (number, scheme) in [
            (0, None),
            (1, Some(Http)),
            (2, Some(Https)),
            (3, None),
            (4, Some(Socks4)),
        ] {
            assert_eq!(Scheme::from_winhttp(number), scheme);
        }
    }

    #[test]
    fn proxy_urls() {
        for (text, shown) in [
            ("proxy.corp", "http://proxy.corp:80"),
            ("proxy.corp:3128/ignored", "http://proxy.corp:3128"),
            ("HTTPS://Proxy.Corp", "https://proxy.corp:443"),
            ("SoCkS://proxy.corp", "socks4://proxy.corp:1080"),
            ("socks5h://[::1]", "socks5h://[::1]:1080"),
            ("::1", "http://[::1]:80"),
            ("[::1]:8080", "http://[::1]:8080"),
            ("socks4a://u@10.1", "socks4a://10.0.0.1:1080"),
        ] {
            assert_eq!(Proxy::parse(text).unwrap().to_string(), shown);
        }
        for bad in [
            "",
            "http://",
            "ftp://p",
            "http://p:0",
            "http://p:",
            "http://p:65536",
            "http://p:+80",
            "http://p q",
            "http://p\r\nx",
            "socks5://host/run/socket",
            "http://.",
        ] {
            assert!(Proxy::parse(bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn credentials_decode_and_stay_hidden() {
        let p = Proxy::parse("http://d%5Cuser:p%40s%C3%B8%25@proxy:3128").unwrap();
        assert_eq!(
            p.credentials,
            Some(Credentials::new("d\\user", "p@s\u{f8}%"))
        );
        let p = p.with_header("X-Token", "hunter2").unwrap();
        for shown in [
            format!("{p}"),
            format!("{p:?}"),
            format!("{:?}", p.credentials),
        ] {
            for secret in ["user", "p@s", "hunter2"] {
                assert!(!shown.contains(secret));
            }
        }
        assert!(p.clone().with_header("a b", "x").is_err());
        assert!(p.clone().with_header("a", "x\r\ny").is_err());
        assert!(p.with_header("Host", "x").is_err());
        let p = Proxy::parse("http://Aladdin:open%20sesame@p").unwrap();
        let basic = p.basic_authorization().unwrap().unwrap();
        assert_eq!(basic, "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        assert!(!format!("{basic:?}").contains("QWxh"));
        let colon = Proxy::parse("http://a%3Ab:c@p").unwrap();
        assert!(colon.basic_authorization().is_err());
        assert!(colon.preemptive_basic().is_none());
    }
    #[test]
    fn socks_logins_are_checked_when_named() {
        for bad in [
            "socks4://u:p@h",
            "socks4a://u%00x@h",
            "socks5://:p@h",
            format!("socks5h://{}@h", "u".repeat(256)).as_str(),
            format!("socks5://u:{}@h", "p".repeat(256)).as_str(),
        ] {
            assert!(Proxy::parse(bad).is_err(), "{bad:?}");
        }
        for good in [
            "socks4://u@h",
            "socks4a://u:@h",
            "socks5h://u@h",
            format!("socks5://{}:{}@h", "u".repeat(255), "p".repeat(255)).as_str(),
            // Basic cannot carry it, but Digest or NTLM may be offered.
            "http://a%3Ab%01:c@h",
        ] {
            assert!(Proxy::parse(good).is_ok(), "{good:?}");
        }
        let socks4 = Proxy::new(Scheme::Socks4, "h", 1080).unwrap();
        assert!(
            socks4
                .clone()
                .with_credentials(Credentials::new("u", "p"))
                .is_err()
        );
        assert!(socks4.with_credentials(Credentials::new("u", "")).is_ok());
    }
}
