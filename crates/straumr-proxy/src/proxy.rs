//! Proxies, routes and the targets they are chosen for.
use crate::{Error, Result};
use std::{fmt, net::IpAddr, str::FromStr};
use url::{Host, Url};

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

/// A user name and password as raw bytes. Debug shows neither.
#[derive(Clone)]
pub struct Credentials {
    pub(crate) user: Vec<u8>,
    pub(crate) password: straumr_tls::Zeroizing<Vec<u8>>,
}
impl PartialEq for Credentials {
    fn eq(&self, other: &Self) -> bool {
        self.user == other.user && *self.password == *other.password
    }
}
impl Eq for Credentials {}
impl Credentials {
    /// A Windows account is written `DOMAIN\user` or `user@REALM`.
    pub fn new(user: impl Into<Vec<u8>>, password: impl Into<Vec<u8>>) -> Self {
        Self {
            user: user.into(),
            password: straumr_tls::Zeroizing::new(password.into()),
        }
    }
}
impl Credentials {
    /// Whether the wire format `scheme` fixes can carry this login. SOCKS
    /// fixes it when the proxy is named, so a bad login is refused before any
    /// dial. HTTP does not: the proxy's challenge picks Basic, Digest or a
    /// Windows scheme, each with its own limits, so an HTTP login is checked
    /// by the scheme that is chosen, when it is chosen.
    fn check(&self, scheme: Scheme) -> Result<()> {
        match scheme {
            Scheme::Http | Scheme::Https => Ok(()),
            // SOCKS 4 carries a NUL-terminated user and no password, so a
            // configured password would never be sent.
            Scheme::Socks4 | Scheme::Socks4a if self.user.contains(&0) => {
                Err(Error::Invalid(crate::InvalidInput::SocksCredentials))
            }
            Scheme::Socks4 | Scheme::Socks4a if !self.password.is_empty() => Err(
                Error::Unsupported(crate::UnsupportedFeature::Socks4Password),
            ),
            Scheme::Socks4 | Scheme::Socks4a => Ok(()),
            // RFC 1929 gives each field one length octet. It asks for a
            // password of at least one byte, but curl sends an empty one for
            // `socks5h://user@host` and servers take it, so that is allowed.
            Scheme::Socks5 | Scheme::Socks5h => {
                if (1..=255).contains(&self.user.len()) && self.password.len() <= 255 {
                    Ok(())
                } else {
                    Err(Error::Invalid(crate::InvalidInput::SocksCredentials))
                }
            }
        }
    }
}
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(***)")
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
    /// The `Proxy-Authorization: Basic` value of these credentials, for a
    /// client that sends absolute-form requests to the proxy itself.
    pub fn basic_authorization(&self) -> Result<Option<http::HeaderValue>> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let Some(c) = &self.credentials else {
            return Ok(None);
        };
        // RFC 7617 cannot express these, so the proxy would read another login.
        if c.user.contains(&b':')
            || c.user
                .iter()
                .chain(c.password.iter())
                .any(u8::is_ascii_control)
        {
            return Err(Error::Invalid(crate::InvalidInput::BasicCredentials));
        }
        let mut pair =
            straumr_tls::Zeroizing::new(Vec::with_capacity(c.user.len() + 1 + c.password.len()));
        pair.extend_from_slice(&c.user);
        pair.push(b':');
        pair.extend_from_slice(&c.password);
        let mut value =
            http::HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(pair.as_slice())))
                .map_err(|_| Error::Invalid(crate::InvalidInput::BasicCredentials))?;
        value.set_sensitive(true);
        Ok(Some(value))
    }
    /// Basic to send before any challenge. A login Basic cannot express is
    /// held back, since the challenge may still offer Digest or NTLM.
    pub(crate) fn preemptive_basic(&self) -> Option<http::HeaderValue> {
        self.basic_authorization().ok().flatten()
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RouteSlot {
    Http,
    Https,
    Fallback,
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

/// The destination scheme, independent of the protocol spoken by the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetScheme {
    Http,
    Https,
    Ws,
    Wss,
    Other(String),
}
impl TargetScheme {
    pub(crate) fn parse(scheme: &str) -> Result<Self> {
        if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::Invalid(crate::InvalidInput::TargetScheme));
        }
        let scheme = scheme.to_ascii_lowercase();
        Ok(match scheme.as_str() {
            "http" => Self::Http,
            "https" => Self::Https,
            "ws" => Self::Ws,
            "wss" => Self::Wss,
            _ => Self::Other(scheme),
        })
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Ws => "ws",
            Self::Wss => "wss",
            Self::Other(scheme) => scheme,
        }
    }

    fn slot(&self) -> RouteSlot {
        match self {
            Self::Http | Self::Ws => RouteSlot::Http,
            Self::Https | Self::Wss => RouteSlot::Https,
            Self::Other(_) => RouteSlot::Fallback,
        }
    }
}

/// What a route is chosen for: a scheme, a host and a port.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    scheme: TargetScheme,
    pub(crate) host: Host<String>,
    pub(crate) port: u16,
    pub(crate) path: String,
}
impl Target {
    /// A target with no URL, such as `("imap", "mail.example", 143)`.
    pub fn new(scheme: &str, host: &str, port: u16) -> Result<Self> {
        let scheme = TargetScheme::parse(scheme)?;
        if port == 0 {
            return Err(Error::Invalid(crate::InvalidInput::TargetPort));
        }
        Ok(Self {
            scheme,
            host: parse_host(host).ok_or(Error::Invalid(crate::InvalidInput::TargetHost))?,
            port,
            path: "/".into(),
        })
    }
    pub fn from_url(url: &Url) -> Result<Self> {
        let mut target = Self::new(
            url.scheme(),
            url.host_str()
                .ok_or(Error::Invalid(crate::InvalidInput::TargetHost))?,
            url.port_or_known_default()
                .ok_or(Error::Invalid(crate::InvalidInput::TargetPort))?,
        )?;
        target.path = url.path().into();
        Ok(target)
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
        self.port
    }
    pub(crate) fn ip(&self) -> Option<IpAddr> {
        ip(&self.host)
    }
    pub(crate) fn at_address(&self, address: std::net::SocketAddr) -> Result<Self> {
        if address.port() == 0 {
            return Err(Error::Invalid(crate::InvalidInput::TargetPort));
        }
        let host = match address.ip() {
            IpAddr::V4(ip) => Host::Ipv4(ip),
            IpAddr::V6(ip) => Host::Ipv6(ip),
        };
        Ok(Self {
            host,
            port: address.port(),
            ..self.clone()
        })
    }

    /// What a PAC script may see. Never userinfo, a query or a fragment, and
    /// only the origin of a secure URL.
    #[cfg(any(
        test,
        windows,
        target_os = "macos",
        feature = "pac",
        straumr_check_macos
    ))]
    pub(crate) fn pac_url(&self) -> String {
        let (path, default) = match self.scheme {
            TargetScheme::Http | TargetScheme::Ws => (self.path.as_str(), 80),
            TargetScheme::Https | TargetScheme::Wss => ("/", 443),
            TargetScheme::Other(_) => ("/", 0),
        };
        if self.port == default {
            format!("{}://{}{path}", self.scheme().as_str(), self.host)
        } else {
            format!(
                "{}://{}:{}{path}",
                self.scheme().as_str(),
                self.host,
                self.port
            )
        }
    }
}
impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Target({}://{}:{})",
            self.scheme().as_str(),
            self.host,
            self.port
        )
    }
}

pub(crate) fn ip(host: &Host<String>) -> Option<IpAddr> {
    match host {
        Host::Ipv4(v4) => Some(IpAddr::V4(*v4)),
        // ::ffff:10.0.0.1 is the same peer as 10.0.0.1.
        Host::Ipv6(v6) => Some(IpAddr::V6(*v6).to_canonical()),
        Host::Domain(_) => None,
    }
}
pub(crate) fn bare(host: &Host<String>) -> String {
    match host {
        Host::Domain(d) => d.clone(),
        Host::Ipv4(v4) => v4.to_string(),
        Host::Ipv6(v6) => v6.to_string(),
    }
}
/// A bare or bracketed host. IDNA and IPv4 shorthand are normalized, so
/// nothing that could split a request line or a SOCKS field gets through.
pub(crate) fn parse_host(text: &str) -> Option<Host<String>> {
    if let Ok(v6) = text.parse::<std::net::Ipv6Addr>() {
        return Some(Host::Ipv6(v6));
    }
    match Host::parse(text).ok()? {
        Host::Domain(d) if d.trim_end_matches('.').is_empty() || d.len() > 255 => None,
        host => Some(host),
    }
}
/// `host`, `host:port`, `[v6]`, `[v6]:port` or a bare IPv6 address.
pub(crate) fn split_port(text: &str) -> Option<(&str, Option<u16>)> {
    if text.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((text, None));
    }
    let after_bracket = text.rfind(']').map_or(0, |i| i + 1);
    match text[after_bracket..].rfind(':') {
        None => Some((text, None)),
        Some(i) => {
            let (host, port) = text.split_at(after_bracket + i);
            let port = &port[1..];
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some((host, Some(port.parse().ok().filter(|p| *p != 0)?)))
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
}
