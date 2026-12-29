//! Proxy endpoints, scheme vocabularies and manual routing tables.
use crate::{
    Credentials, Error, Result, Target,
    host::{bare, parse_host, parse_port, split_port},
    secret::SecretBuf,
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
    ProxyUrl,
    Pac,
    #[cfg_attr(not(any(windows, test)), expect(dead_code))]
    WinInet,
    #[cfg_attr(not(any(target_os = "macos", test)), expect(dead_code))]
    CfNetwork,
    #[cfg_attr(not(any(target_os = "macos", test)), expect(dead_code))]
    MacOs,
    #[cfg_attr(not(any(all(unix, not(target_os = "macos")), test)), expect(dead_code))]
    GSettings,
    #[cfg_attr(not(any(all(unix, not(target_os = "macos")), test)), expect(dead_code))]
    Kde,
}

/// What the wire protocol permits, independently of the vocabulary
/// that selected it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Http(straumr_http_core::Transport),
    Socks4(Resolution),
    Socks5(Resolution),
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolution {
    Local,
    Remote,
}

macro_rules! schemes {
    ($($name:ident => $word:literal, $wire:expr;)*) => {
        impl Scheme {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$name => $word,)* }
            }
            pub(crate) fn protocol(self) -> Protocol {
                match self { $(Self::$name => $wire,)* }
            }
            fn canonical(word: &str) -> Option<Self> {
                $(if word.eq_ignore_ascii_case($word) { return Some(Self::$name); })*
                None
            }
        }
    };
}
schemes! {
    Http => "http", Protocol::Http(straumr_http_core::Transport::Plain);
    Https => "https", Protocol::Http(straumr_http_core::Transport::Tls);
    Socks4 => "socks4", Protocol::Socks4(Resolution::Local);
    Socks4a => "socks4a", Protocol::Socks4(Resolution::Remote);
    Socks5 => "socks5", Protocol::Socks5(Resolution::Local);
    Socks5h => "socks5h", Protocol::Socks5(Resolution::Remote);
}

impl From<Scheme> for straumr_diagnostics::ProxyScheme {
    fn from(scheme: Scheme) -> Self {
        match scheme {
            Scheme::Http => Self::Http,
            Scheme::Https => Self::Https,
            Scheme::Socks4 => Self::Socks4,
            Scheme::Socks4a => Self::Socks4a,
            Scheme::Socks5 => Self::Socks5,
            Scheme::Socks5h => Self::Socks5h,
        }
    }
}

impl Scheme {
    pub fn default_port(self) -> u16 {
        match self.protocol() {
            Protocol::Http(t) => t.default_port(),
            Protocol::Socks4(_) | Protocol::Socks5(_) => 1080,
        }
    }
    pub fn is_socks(self) -> bool {
        matches!(self.protocol(), Protocol::Socks4(_) | Protocol::Socks5(_))
    }
    pub(crate) fn secure(self) -> bool {
        matches!(
            self.protocol(),
            Protocol::Http(straumr_http_core::Transport::Tls)
        )
    }
    pub fn resolves_locally(self) -> bool {
        matches!(
            self.protocol(),
            Protocol::Socks4(Resolution::Local) | Protocol::Socks5(Resolution::Local)
        )
    }
    pub(crate) fn from_vocabulary(word: &str, vocabulary: Vocabulary) -> Option<Self> {
        use Vocabulary::*;
        if vocabulary == ProxyUrl {
            return if word.eq_ignore_ascii_case("socks") {
                Some(Self::Socks4)
            } else {
                Self::canonical(word)
            };
        }
        match (vocabulary, word.to_ascii_lowercase().as_str()) {
            (Pac, "proxy" | "http") => Some(Self::Http),
            (Pac, "https") => Some(Self::Https),
            (Pac, "socks" | "socks4") | (WinInet, "socks") => Some(Self::Socks4),
            (Pac, "socks5") | (CfNetwork | MacOs | GSettings | Kde, "socks") => Some(Self::Socks5h),
            // Destination keys. HTTPS here does not select TLS to the proxy.
            (CfNetwork | WinInet | MacOs | GSettings | Kde, "http" | "https") => Some(Self::Http),
            (WinInet, "ftp") => Some(Self::Http),
            _ => None,
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn from_winhttp(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::Http),
            2 => Some(Self::Https),
            4 => Some(Self::Socks4),
            _ => None,
        }
    }
}

/// Which proxy it is, and nothing of how to log in to it. Display is
/// `scheme://host:port`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProxyAddress {
    scheme: Scheme,
    pub(crate) host: Host<String>,
    port: std::num::NonZeroU16,
}

impl ProxyAddress {
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }
    /// The host without brackets.
    pub fn host(&self) -> String {
        bare(&self.host)
    }
    pub fn port(&self) -> u16 {
        self.port.get()
    }
}
impl fmt::Display for ProxyAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}:{}", self.scheme.as_str(), self.host, self.port)
    }
}
impl fmt::Debug for ProxyAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAddress")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// Where a proxy is and how to log in to it. Display is `scheme://host:port`
/// and never holds credentials or header values. Neither does Debug.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    pub(crate) address: ProxyAddress,
    pub(crate) credentials: Option<Credentials>,
    pub(crate) connect_headers: Vec<(http::HeaderName, http::HeaderValue)>,
    pub(crate) authorization: Option<http::HeaderValue>,
}
impl Proxy {
    /// This proxy without its login and header fields.
    pub fn address(&self) -> &ProxyAddress {
        &self.address
    }

    pub fn new(scheme: Scheme, host: &str, port: u16) -> Result<Self> {
        let port = std::num::NonZeroU16::new(port)
            .ok_or(Error::Invalid(crate::InvalidInput::ProxyPort))?;
        Ok(Self {
            address: ProxyAddress {
                scheme,
                host: parse_host(host).ok_or(Error::Invalid(crate::InvalidInput::ProxyHost))?,
                port,
            },
            credentials: None,
            connect_headers: Vec::new(),
            authorization: None,
        })
    }
    /// Reads `[scheme://][user[:password]@]host[:port]`. The scheme defaults
    /// to http. Credentials are percent-decoded and malformed escapes are
    /// refused. HTTP proxies ignore the path, as curl does. SOCKS proxies
    /// refuse it because it names a socket.
    /// An `@` in it is refused too: that is a login with a `/`, `?` or `#` that
    /// is not percent-encoded, and its user would be taken for the proxy.
    ///
    /// The login is copied out of `text` and wiped with the proxy. What `text` is a part
    /// of stays the caller's to wipe.
    // Borrowed, and not a type of our own that is wiped: that would only add a copy, as the
    // caller has the text already, in a type that this could not reach.
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_endpoint(text, Scheme::Http, Vocabulary::ProxyUrl, None)
    }

    pub(crate) fn parse_endpoint(
        text: &str,
        default: Scheme,
        vocabulary: Vocabulary,
        separate_port: Option<&str>,
    ) -> Result<Self> {
        let text = text.trim();
        // Only a prefix can name the scheme. An ignored HTTP path,
        // query or fragment may itself contain a URL.
        let prefix = text
            .split_once("://")
            .filter(|(s, _)| !s.contains(['/', '?', '#']));
        let (scheme, rest) = match prefix {
            Some((s, rest)) => (
                Scheme::from_vocabulary(
                    s,
                    if s.eq_ignore_ascii_case("socks") {
                        vocabulary
                    } else {
                        Vocabulary::ProxyUrl
                    },
                )
                .ok_or(Error::Invalid(crate::InvalidInput::ProxyScheme))?,
                rest,
            ),
            None => (default, text),
        };
        let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        // `user:12#34@proxy` would name port 12 of the host `user`, and the
        // address of a proxy is shown in errors.
        if path.contains('@') || separate_port.is_some() && !matches!(path, "" | "/") {
            return Err(Error::Invalid(crate::InvalidInput::ProxyHost));
        }
        if scheme.is_socks() && !matches!(path, "" | "/") {
            return Err(Error::Unsupported(crate::UnsupportedFeature::SocksPath));
        }
        let (login, host_port) = match authority.rsplit_once('@') {
            Some((login, host)) => (Some(login), host),
            None => (None, authority),
        };
        let bad_port = || Error::Invalid(crate::InvalidInput::ProxyPort);
        let (host, embedded) = split_port(host_port).ok_or_else(bad_port)?;
        // A separate port never becomes part of a URL or IPv6 address.
        let port = match (embedded, separate_port) {
            (port, None | Some("" | "0")) => port.unwrap_or(scheme.default_port()),
            (None, Some(port)) => parse_port(port).ok_or_else(bad_port)?,
            (Some(_), Some(_)) => return Err(bad_port()),
        };
        let mut proxy = Self::new(scheme, host, port)?;
        if let Some(login) = login.filter(|s| !s.is_empty()) {
            let (user, password) = login.split_once(':').unwrap_or((login, ""));
            // The decoder passes malformed escapes through literally. Reject a
            // malformed authority before copying either half of the login.
            if login.split('%').skip(1).any(|tail| {
                !tail
                    .as_bytes()
                    .get(..2)
                    .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
            }) {
                return Err(Error::Invalid(crate::InvalidInput::ProxyHost));
            }
            // Decoding only shortens, so the buffer never grows, which would leave a copy.
            let decode = |s: &str| {
                let mut bytes = Vec::with_capacity(s.len());
                bytes.extend(percent_encoding::percent_decode_str(s));
                bytes
            };
            proxy = proxy.with_credentials(Credentials::new(decode(user), decode(password)))?;
        }
        Ok(proxy)
    }
    /// Refuses a login the proxy's SOCKS version cannot carry. An HTTP login
    /// is checked when the proxy's challenge picks how it is sent.
    pub fn with_credentials(mut self, credentials: Credentials) -> Result<Self> {
        credentials.check(self.address.scheme)?;
        self.credentials = Some(credentials);
        Ok(self)
    }
    /// Extra fields require CONNECT and are never sent into the tunnel.
    /// A single `Proxy-Authorization` replaces the built-in login and can
    /// also be used when forwarding. CONNECT owns the authority, framing,
    /// connection options and expectation handling.
    pub fn with_header(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self> {
        use straumr_http_core::{
            UsageError,
            fields::{ReservedHeader, validate_field},
        };

        let value = value.as_ref();
        validate_field(name, value).map_err(Error::InvalidConnect)?;
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Error::InvalidConnect(UsageError::InvalidHeaderName))?;
        let role = ReservedHeader::classify(&name);
        if role.is_some_and(|r| r != ReservedHeader::ProxyCredential) {
            return Err(Error::InvalidConnect(UsageError::ReservedHeader));
        }
        let mut copy = SecretBuf::with_capacity(value.len());
        copy.push(value);
        let value = copy
            .into_header()
            .map_err(|_| Error::InvalidConnect(UsageError::InvalidHeaderValue))?;
        if role == Some(ReservedHeader::ProxyCredential) {
            if self.authorization.is_some() {
                return Err(Error::Invalid(
                    crate::InvalidInput::DuplicateProxyAuthorization,
                ));
            }
            self.authorization = Some(value);
        } else {
            self.connect_headers.push((name, value));
        }
        Ok(self)
    }
    pub fn scheme(&self) -> Scheme {
        self.address.scheme
    }
    /// The host without brackets.
    pub fn host(&self) -> String {
        self.address.host()
    }
    pub fn port(&self) -> u16 {
        self.address.port()
    }
    pub(crate) fn has_custom_authorization(&self) -> bool {
        !self.address.scheme.is_socks() && self.authorization.is_some()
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
        self.address().fmt(f)
    }
}
impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Proxy({:?}", self.address.scheme)?;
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxySlot {
    /// In failover order. An empty list means this slot is unset.
    Proxies(Vec<Proxy>),
    /// At least one entry could not be read.
    Unreadable,
}

impl Default for ProxySlot {
    fn default() -> Self {
        Self::Proxies(Vec::new())
    }
}

impl From<Proxy> for ProxySlot {
    fn from(proxy: Proxy) -> Self {
        Self::Proxies(vec![proxy])
    }
}

impl ProxySlot {
    /// Whether routing may consult the fallback list for this slot.
    pub fn is_unset(&self) -> bool {
        matches!(self, Self::Proxies(list) if list.is_empty())
    }

    #[cfg(test)]
    pub(crate) fn expect_proxy(&self) -> &Proxy {
        if let Self::Proxies(list) = self
            && let [proxy] = list.as_slice()
        {
            return proxy;
        }
        panic!("expected one proxy, got {self:?}")
    }
}

/// Manual proxies by destination scheme.
///
/// Where a system uses one proxy, with its login, for more than one of these,
/// each slot has its own copy when the settings are read. A change to one slot
/// then changes no other. A destination whose own slot is unset uses whatever
/// `fallback` holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManualProxies {
    /// HTTP and WebSocket destinations.
    pub http: ProxySlot,
    /// HTTPS and secure WebSocket destinations.
    pub https: ProxySlot,
    /// `ftp` destinations, which `ftps` is not. These are proxies that make a
    /// tunnel, as in the other slots. A gateway that speaks FTP itself makes
    /// none, and one in the system's settings leaves this slot unreadable.
    pub ftp: ProxySlot,
    /// All other destinations and any unset scheme above.
    pub fallback: ProxySlot,
}

impl ManualProxies {
    pub(crate) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub(crate) fn routes(
        &self,
        bypass: &crate::Bypass,
        context: crate::bypass::Context,
        target: &Target,
        unreadable: impl FnOnce(RouteSlot) -> Error,
    ) -> Result<Vec<Route>> {
        if bypass.in_context(target, context) {
            return Ok(vec![Route::Direct]);
        }
        let mut slot = target.scheme().slot();
        if self.get(slot).is_unset() {
            slot = RouteSlot::Fallback;
        }
        match self.get(slot) {
            ProxySlot::Proxies(list) if list.is_empty() => Ok(vec![Route::Direct]),
            ProxySlot::Proxies(list) => Ok(list.iter().cloned().map(Route::Proxy).collect()),
            ProxySlot::Unreadable => Err(unreadable(slot)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_routes_select_only_the_applicable_slot() {
        use crate::{Bypass, Dialect};
        let proxy = |name| Proxy::parse(name).unwrap();
        let bypass = Bypass::parse("direct.test", Dialect::NoProxy);
        let mut table = ManualProxies {
            http: ProxySlot::Unreadable,
            https: ProxySlot::from(proxy("secure")),
            ftp: ProxySlot::from(proxy("files")),
            fallback: ProxySlot::from(proxy("fallback")),
        };
        let resolve = |table: &ManualProxies, scheme: &str, host: &str| {
            let target = Target::new(scheme, host, 81).unwrap();
            table.routes(
                &bypass,
                crate::bypass::Context::Standalone,
                &target,
                |slot| {
                    assert_eq!(slot, target.scheme().slot());
                    Error::InvalidSystemSettings(crate::Origin::Application)
                },
            )
        };
        for (scheme, expected) in [
            ("http", None),
            ("ws", None),
            ("https", Some("secure")),
            ("wss", Some("secure")),
            ("FTP", Some("files")),
            ("ftps", Some("fallback")),
            ("imap", Some("fallback")),
        ] {
            let result = resolve(&table, scheme, "a.test");
            if let Some(name) = expected {
                assert_eq!(result.unwrap(), [Route::Proxy(proxy(name))]);
            } else {
                assert!(matches!(result, Err(Error::InvalidSystemSettings(_))));
            }
            assert_eq!(
                resolve(&table, scheme, "direct.test").unwrap(),
                [Route::Direct]
            );
        }
        table.ftp = ProxySlot::Unreadable;
        assert!(resolve(&table, "ftp", "a.test").is_err());
        assert!(resolve(&table, "imap", "a.test").is_ok());
        table.http = ProxySlot::default();
        table.ftp = ProxySlot::default();
        for scheme in ["http", "ws", "ftp"] {
            assert_eq!(
                resolve(&table, scheme, "a.test").unwrap(),
                [Route::Proxy(proxy("fallback"))]
            );
        }
        table.fallback = ProxySlot::default();
        assert_eq!(resolve(&table, "http", "a.test").unwrap(), [Route::Direct]);
    }

    #[test]
    fn connect_fields_reserve_routing_framing_and_connection_control() {
        use straumr_http_core::UsageError;
        let proxy = Proxy::parse("p").unwrap();
        for name in [
            "Host",
            "content-length",
            "TRANSFER-ENCODING",
            "Connection",
            "keep-alive",
            "proxy-connection",
            "Upgrade",
            "TE",
            "trailer",
            "Expect",
        ] {
            assert!(
                matches!(
                    proxy.clone().with_header(name, "x"),
                    Err(Error::InvalidConnect(UsageError::ReservedHeader))
                ),
                "{name}"
            );
        }
        for value in [" leading", "trailing\t", "bad\r\nline"] {
            assert!(matches!(
                proxy.clone().with_header("X-Proxy", value),
                Err(Error::InvalidConnect(_))
            ));
        }
        let custom = proxy
            .with_header("proxy-authorization", "Other abc")
            .unwrap();
        assert!(matches!(
            custom.with_header("Proxy-Authorization", "Other def"),
            Err(Error::Invalid(
                crate::InvalidInput::DuplicateProxyAuthorization
            ))
        ));
    }

    #[test]
    fn vendor_proxy_schemes() {
        for scheme in [
            Scheme::Http,
            Scheme::Https,
            Scheme::Socks4,
            Scheme::Socks4a,
            Scheme::Socks5,
            Scheme::Socks5h,
        ] {
            let proxy = Proxy::new(scheme, "p.test", scheme.default_port()).unwrap();
            assert_eq!(Proxy::parse(&proxy.to_string()).unwrap(), proxy);
        }
        use Scheme::*;
        use Vocabulary::*;
        for (vocabulary, https, socks) in [
            (ProxyUrl, Https, Socks4),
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
            (ProxyUrl, "SOCKS4", Socks4),
            (ProxyUrl, "SOCKS4A", Socks4a),
            (ProxyUrl, "SOCKS5", Socks5),
            (ProxyUrl, "SOCKS5H", Socks5h),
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
    fn discovery_scheme_can_only_precede_the_authority() {
        for tail in ["/next=http://other", "?next=https://other", "#http://other"] {
            let proxy = Proxy::parse(&format!("p:3128{tail}")).unwrap();
            assert_eq!(proxy, Proxy::parse("http://p:3128").unwrap());
        }
    }

    /// The start of a password is no port, and its user no proxy.
    #[test]
    fn a_login_that_ends_the_authority_early_names_no_proxy() {
        for delimiter in ['/', '?', '#'] {
            for scheme in ["", "http://", "https://", "socks5h://"] {
                let text = format!("{scheme}user:12{delimiter}34@proxy:3128");
                assert!(Proxy::parse(&text).is_err(), "{text}");
            }
        }
        let escaped = Proxy::parse("http://user:12%2F34@proxy:3128").unwrap();
        assert_eq!(escaped.to_string(), "http://proxy:3128");
        assert_eq!(escaped.credentials, Some(Credentials::new("user", "12/34")));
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
    fn every_percent_in_a_login_begins_an_escape() {
        for login in ["u%", "u%0:p", "u%gg:p", "u:p%a", "u:p%é", "u:%25%2x"] {
            for scheme in ["http", "socks5h"] {
                assert!(Proxy::parse(&format!("{scheme}://{login}@proxy")).is_err());
            }
        }
        let proxy = Proxy::parse("u%25:%2f%25@proxy/path%").unwrap();
        assert_eq!(proxy.credentials, Some(Credentials::new("u%", "/%")));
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
