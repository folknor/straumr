//! Proxy endpoints, scheme vocabularies.
use crate::credentials::{Credentials, HttpLogin, Login, SocksPassword, SocksUser};
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::host::{HostName, parse_host, parse_port, split_port};
use crate::secret::SecretBuf;
use std::{fmt, str::FromStr};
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
    /// Of settings that go by a version of SOCKS of their own where none is named.
    System {
        socks: Scheme,
    },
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

impl From<Scheme> for crate::model::ProxyScheme {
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
            (Pac, "socks" | "socks4") => Some(Self::Socks4),
            (Pac, "socks5") => Some(Self::Socks5h),
            (System { socks }, "socks") => Some(socks),
            (System { .. }, "http" | "https") => Some(Self::Http),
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
///
/// An IPv4 address and its IPv4-mapped IPv6 form are the same proxy. Display and
/// dialing keep the form in which it was given.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProxyAddress {
    scheme: Scheme,
    pub(crate) host: HostName,
    port: std::num::NonZeroU16,
}

impl ProxyAddress {
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }
    /// The host without brackets.
    pub fn host(&self) -> String {
        self.host.bare()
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
    address: ProxyAddress,
    login: Login,
    pub(crate) connect_headers: Vec<(http::HeaderName, http::HeaderValue)>,
}
impl Proxy {
    /// This proxy without its login and header fields.
    pub fn address(&self) -> &ProxyAddress {
        &self.address
    }

    pub fn new(scheme: Scheme, host: &str, port: u16) -> Result<Self> {
        let port = std::num::NonZeroU16::new(port)
            .ok_or(Error::Invalid(crate::error::InvalidInput::ProxyPort))?;
        Ok(Self {
            address: ProxyAddress {
                scheme,
                host: parse_host(host)
                    .ok_or(Error::Invalid(crate::error::InvalidInput::ProxyHost))?,
                port,
            },
            login: match scheme.protocol() {
                Protocol::Http(_) => Login::Http(HttpLogin::Anonymous),
                Protocol::Socks4(_) => Login::Socks4(None),
                Protocol::Socks5(_) => Login::Socks5(None),
            },
            connect_headers: Vec::new(),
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
                .ok_or(Error::Invalid(crate::error::InvalidInput::ProxyScheme))?,
                rest,
            ),
            None => (default, text),
        };
        let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        // `user:12#34@proxy` would name port 12 of the host `user`, and the
        // address of a proxy is shown in errors.
        if path.contains('@') {
            return Err(Error::Invalid(crate::error::InvalidInput::ProxyLogin));
        }
        if separate_port.is_some() && !matches!(path, "" | "/") {
            return Err(Error::Invalid(crate::error::InvalidInput::ProxyHost));
        }
        if scheme.is_socks() && !matches!(path, "" | "/") {
            return Err(Error::Unsupported(
                crate::error::UnsupportedFeature::SocksPath,
            ));
        }
        let (login, host_port) = match authority.rsplit_once('@') {
            Some((login, host)) => (Some(login), host),
            None => (None, authority),
        };
        let bad_port = || Error::Invalid(crate::error::InvalidInput::ProxyPort);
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
                return Err(Error::Invalid(crate::error::InvalidInput::ProxyLogin));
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
    /// Refuses credentials over a caller-supplied authorization header or
    /// a login the proxy's SOCKS version cannot carry. An HTTP login
    /// is checked when the proxy's challenge picks how it is sent.
    pub fn with_credentials(mut self, credentials: Credentials) -> Result<Self> {
        self.login = match self.login {
            Login::Http(HttpLogin::Header(_)) => {
                return Err(Error::Invalid(crate::error::InvalidInput::ConflictingLogin));
            }
            Login::Http(_) => Login::Http(HttpLogin::Password(std::sync::Arc::new(credentials))),
            Login::Socks4(_) => Login::Socks4(Some(SocksUser::new(credentials)?)),
            Login::Socks5(_) => Login::Socks5(Some(SocksPassword::new(credentials)?)),
        };
        Ok(self)
    }
    /// Only HTTP and HTTPS proxies accept header fields.
    /// Extra fields require CONNECT and are never sent into the tunnel.
    /// A single `Proxy-Authorization` replaces the built-in login and can
    /// also be used when forwarding. CONNECT owns the authority, framing,
    /// connection options and expectation handling.
    pub fn with_header(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self> {
        use straumr_http_core::{
            FieldRule, FieldSection,
            fields::{ReservedHeader, validate_field},
        };

        let Login::Http(login) = &mut self.login else {
            return Err(Error::Unsupported(
                crate::error::UnsupportedFeature::SocksHeaders,
            ));
        };
        let value = value.as_ref();
        let at = FieldSection::Connect.field(self.connect_headers.len());
        let invalid = |rule: FieldRule| Error::InvalidConnect(rule.at(at));
        validate_field(name, value).map_err(invalid)?;
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| invalid(FieldRule::InvalidHeaderName))?;
        let role = ReservedHeader::classify(&name);
        if role.is_some_and(|r| r != ReservedHeader::ProxyCredential) {
            return Err(invalid(FieldRule::ReservedHeader));
        }
        let mut copy = SecretBuf::with_capacity(value.len());
        copy.push(value);
        let value = copy
            .into_header()
            .map_err(|_| invalid(FieldRule::InvalidHeaderValue))?;
        if role == Some(ReservedHeader::ProxyCredential) {
            if matches!(login, HttpLogin::Header(_)) {
                return Err(Error::Invalid(
                    crate::error::InvalidInput::DuplicateProxyAuthorization,
                ));
            }
            *login = HttpLogin::Header(value);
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
    pub(crate) fn login(&self) -> &Login {
        &self.login
    }
    pub(crate) fn fill_login(&mut self, default: &Self) {
        if self.address == default.address
            && matches!(
                self.login,
                Login::Http(HttpLogin::Anonymous) | Login::Socks4(None) | Login::Socks5(None)
            )
        {
            self.login.clone_from(&default.login);
        }
    }
    pub(crate) fn http_password(&self) -> Option<&Credentials> {
        match &self.login {
            Login::Http(HttpLogin::Password(c)) => Some(c),
            _ => None,
        }
    }
    /// The `Proxy-Authorization: Basic` value of these credentials, for a
    /// client that sends absolute-form requests to the proxy itself.
    /// Returns `None` unless this HTTP(S) proxy has a configured password.
    pub fn basic_authorization(&self) -> crate::error::HandshakeResult<Option<http::HeaderValue>> {
        self.http_password().map(Credentials::basic).transpose()
    }
    /// Includes a SOCKS 4 username. A caller-supplied header is a separate login.
    pub fn has_credentials(&self) -> bool {
        matches!(self.login, Login::Socks4(Some(_))) || self.login.password().is_some()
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
        if self.has_credentials() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_http_proxies_accept_headers() {
        for name in ["Proxy-Authorization", "X-Proxy"] {
            for scheme in [
                Scheme::Socks4,
                Scheme::Socks4a,
                Scheme::Socks5,
                Scheme::Socks5h,
            ] {
                let proxy = Proxy::new(scheme, "p", 1080).unwrap();
                assert!(matches!(
                    proxy.with_header(name, "Bearer token"),
                    Err(Error::Unsupported(crate::UnsupportedFeature::SocksHeaders))
                ));
            }
            for scheme in [Scheme::Http, Scheme::Https] {
                let proxy = Proxy::new(scheme, "p", 3128).unwrap();
                let proxy = proxy.with_header(name, "Bearer token").unwrap();
                assert_eq!(
                    matches!(proxy.login(), Login::Http(HttpLogin::Header(_))),
                    name == "Proxy-Authorization"
                );
                assert_eq!(
                    proxy.connect_headers.is_empty(),
                    name == "Proxy-Authorization"
                );
            }
        }
    }

    #[test]
    fn connect_fields_reserve_routing_framing_and_connection_control() {
        use straumr_http_core::{FieldRule, FieldSection};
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
                    Err(Error::InvalidConnect(e)) if e==FieldRule::ReservedHeader.at(FieldSection::Connect.field(0))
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
            (crate::Origin::Windows.vocabulary(), Http, Socks4),
            (crate::Origin::MacOs.vocabulary(), Http, Socks5h),
            (crate::Origin::Gnome.vocabulary(), Http, Socks5h),
            (crate::Origin::Kde.vocabulary(), Http, Socks5h),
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
                assert!(matches!(
                    Proxy::parse(&text),
                    Err(Error::Invalid(crate::InvalidInput::ProxyLogin))
                ));
            }
        }
        let escaped = Proxy::parse("http://user:12%2F34@proxy:3128").unwrap();
        assert_eq!(escaped.to_string(), "http://proxy:3128");
        assert_eq!(
            escaped.http_password().cloned(),
            Some(Credentials::new("user", "12/34"))
        );
    }

    #[test]
    fn a_separate_port_still_requires_a_host_without_a_path() {
        for (text, reason) in [
            ("proxy/path", crate::InvalidInput::ProxyHost),
            ("user:12/34@proxy", crate::InvalidInput::ProxyLogin),
        ] {
            assert!(matches!(
                Proxy::parse_endpoint(text, Scheme::Http, Vocabulary::ProxyUrl, Some("3128")),
                Err(Error::Invalid(input)) if input == reason
            ));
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
    fn every_percent_in_a_login_begins_an_escape() {
        for login in ["u%", "u%0:p", "u%gg:p", "u:p%a", "u:p%é", "u:%25%2x"] {
            for scheme in ["http", "socks5h"] {
                assert!(matches!(
                    Proxy::parse(&format!("{scheme}://{login}@proxy")),
                    Err(Error::Invalid(crate::InvalidInput::ProxyLogin))
                ));
            }
        }
        let proxy = Proxy::parse("u%25:%2f%25@proxy/path%").unwrap();
        assert_eq!(
            proxy.http_password().cloned(),
            Some(Credentials::new("u%", "/%"))
        );
    }

    #[test]
    fn credentials_decode_and_stay_hidden() {
        let p = Proxy::parse("http://d%5Cuser:p%40s%C3%B8%25@proxy:3128").unwrap();
        assert_eq!(
            p.http_password().cloned(),
            Some(Credentials::new("d\\user", "p@s\u{f8}%"))
        );
        let p = p.with_header("X-Token", "hunter2").unwrap();
        for shown in [
            format!("{p}"),
            format!("{p:?}"),
            format!("{:?}", p.http_password()),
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
        assert!(colon.http_password().unwrap().basic().is_err());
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
