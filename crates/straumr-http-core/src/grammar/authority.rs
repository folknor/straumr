//! Hosts, authorities and serialized origins for routing and origin policy.
//! HTTP wire syntax also permits values that cannot identify a network
//! endpoint, such as an empty Host or a port outside the u16 range.

/// Why this host can be reached locally. Name-based routing exceptions
/// must never authorize credentials intended only for literal addresses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Loopback {
    Localhost,
    Literal(std::net::IpAddr),
}

impl<T: AsRef<str>> Host<T> {
    pub fn loopback(&self) -> Option<Loopback> {
        let ip = match self {
            Self::Name(n) => {
                let name = n.as_ref();
                let name = name.strip_suffix('.').unwrap_or(name);
                return name
                    .rsplit('.')
                    .next()?
                    .eq_ignore_ascii_case("localhost")
                    .then_some(Loopback::Localhost);
            }
            Self::V4(ip) => std::net::IpAddr::V4(*ip),
            Self::V6(ip) => ip.to_canonical(),
        };
        ip.is_loopback().then_some(Loopback::Literal(ip))
    }
}

/// The authority of an HTTP message in its original spelling, to compare or to pass on.
///
/// It has a host that every reader takes for the same one, and at most a port of 16 bits.
/// That is less than the grammar of the wire admits: a host with a percent escape and an
/// `IPvFuture` are none. It is more than can be opened: the port can be empty or zero, and a
/// name can end in several dots. A [`WebAuthority`] has none of these.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Authority<'a> {
    text: &'a str,
    endpoint: HostPort<'a>,
}
impl<'a> Authority<'a> {
    pub fn parse(text: &'a str) -> Option<Self> {
        Self::checked(text).ok()
    }
    fn checked(text: &'a str) -> Result<Self, AuthorityIssue> {
        Ok(Self {
            text,
            endpoint: HostPort::checked(text.as_bytes())?,
        })
    }
    pub fn as_str(self) -> &'a str {
        self.text
    }
    pub fn endpoint(self) -> HostPort<'a> {
        self.endpoint
    }
}

/// A web authority admitted for an opening: that of a URL, of the `Host` of a WebSocket
/// request, or of the target of a tunnel.
///
/// The host is not empty, is not ambiguous and ends in one root dot at most. The port is
/// absent or a number from 1. Whoever holds one need not ask again. A connector can demand
/// more of the host: nothing here judges the labels of a name.
///
/// The text is a `&str`, or a `String` for one that outlives a buffer. It stays together with
/// what was read in it.
///
/// ```
/// use straumr_http_core::grammar::WebAuthority;
///
/// let authority = WebAuthority::parse("[0:0::1]:8080").unwrap();
/// assert_eq!(authority.as_str(), "[0:0::1]:8080");
/// assert_eq!((authority.bare_host(), authority.port()), ("0:0::1", Some(8080)));
/// for bad in ["", "a:", "a:0", "a..", "u@a", "a/b", " a"] {
///     assert!(WebAuthority::parse(bad).is_none(), "{bad:?}");
/// }
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WebAuthority<T> {
    text: T,
    host_len: usize,
    host: Host<()>,
    port: Option<NonZeroU16>,
}

impl<'a> WebAuthority<&'a str> {
    /// Takes the text as it is, with no whitespace trimmed and no port supplied.
    #[must_use]
    pub fn parse(text: &'a str) -> Option<Self> {
        Self::try_from(Authority::parse(text)?).ok()
    }
    #[must_use]
    pub fn as_str(self) -> &'a str {
        self.text
    }
    /// The host for comparing.
    #[must_use]
    pub fn host(self) -> Host<&'a [u8]> {
        self.host.map_name(|()| self.host_str().as_bytes())
    }
    /// The host as it is written, an IPv6 address in its brackets.
    #[must_use]
    pub fn host_str(self) -> &'a str {
        &self.text[..self.host_len]
    }
    /// The host without the brackets of an IPv6 address, as a resolver takes it.
    #[must_use]
    pub fn bare_host(self) -> &'a str {
        let host = self.host_str();
        host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host)
    }
    /// The port that is written, if there is one.
    #[must_use]
    pub fn port(self) -> Option<u16> {
        self.port.map(NonZeroU16::get)
    }
}

impl WebAuthority<String> {
    /// As [`WebAuthority::parse`], keeping the text.
    #[must_use]
    pub fn parse_owned(text: String) -> Option<Self> {
        let WebAuthority {
            text: _,
            host_len,
            host,
            port,
        } = WebAuthority::parse(&text)?;
        Some(Self {
            text,
            host_len,
            host,
            port,
        })
    }

    /// The authority component of a URL in the form that a request names it by. In a URL an
    /// empty port stands for the default one (RFC 3986 section 3.2.3), and neither is
    /// written. An address is written from its value. A name keeps its spelling.
    ///
    /// # Errors
    ///
    /// The component that keeps it from being opened.
    ///
    /// ```
    /// use straumr_http_core::{Transport, grammar::WebAuthority};
    ///
    /// let of = |text| WebAuthority::from_url_authority(text, Transport::Tls);
    /// assert_eq!(of("A.example:")?.view().as_str(), "A.example");
    /// assert_eq!(of("[0:0::1]:443")?.view().as_str(), "[::1]");
    /// assert_eq!(of("a:80")?.view().as_str(), "a:80");
    /// assert!(of("a:80:").is_err());
    /// # Ok::<(), straumr_http_core::grammar::AuthorityIssue>(())
    /// ```
    pub fn from_url_authority(
        text: &str,
        transport: crate::Transport,
    ) -> Result<Self, AuthorityIssue> {
        let parsed = HostPort::checked(text.as_bytes())?;
        let host = parsed.web_host()?;
        let port = match parsed.port {
            Port::Absent | Port::Empty => None,
            Port::Number(n) => Some(NonZeroU16::new(n).ok_or(AuthorityIssue::Port)?),
        }
        .filter(|port| port.get() != transport.default_port());
        let mut out = match parsed.host {
            Host::Name(name) => text[..name.len()].to_owned(),
            Host::V4(ip) => ip.to_string(),
            Host::V6(ip) => format!("[{ip}]"),
        };
        let host_len = out.len();
        if let Some(port) = port {
            out.push(':');
            out.push_str(&port.to_string());
        }
        Ok(Self {
            text: out,
            host_len,
            host,
            port,
        })
    }

    #[must_use]
    pub fn view(&self) -> WebAuthority<&str> {
        WebAuthority {
            text: &self.text,
            host_len: self.host_len,
            host: self.host,
            port: self.port,
        }
    }
}

/// Refuses what can be passed on but not opened.
impl<'a> TryFrom<Authority<'a>> for WebAuthority<&'a str> {
    type Error = AuthorityIssue;
    fn try_from(authority: Authority<'a>) -> Result<Self, AuthorityIssue> {
        let Authority { text, endpoint } = authority;
        let host = endpoint.web_host()?;
        let (port, tail) = match endpoint.port {
            Port::Absent => (None, 0),
            Port::Empty => return Err(AuthorityIssue::Port),
            Port::Number(n) => {
                let digits = text.rfind(':').ok_or(AuthorityIssue::Port)?;
                let port = NonZeroU16::new(n).ok_or(AuthorityIssue::Port)?;
                (Some(port), text.len() - digits)
            }
        };
        Ok(Self {
            text,
            host_len: text.len() - tail,
            host,
            port,
        })
    }
}

impl<'a> From<WebAuthority<&'a str>> for Authority<'a> {
    fn from(authority: WebAuthority<&'a str>) -> Self {
        Self {
            text: authority.text,
            endpoint: HostPort {
                host: authority.host(),
                port: authority.port().map_or(Port::Absent, Port::Number),
            },
        }
    }
}

/// A [`WebAuthority`] that has its port: whom a `CONNECT` asks a proxy for.
///
/// No port is the default one there (RFC 9110 section 9.3.6), so one that was left out is found
/// where this is made, and not when the request is sent.
///
/// ```
/// use straumr_http_core::{grammar::TunnelAuthority, h1::Request};
///
/// let origin = TunnelAuthority::parse("example.com:443").unwrap();
/// assert_eq!(Request::connect(origin).target(), "example.com:443");
/// for bad in ["example.com", "example.com:", "example.com:0", "a..:443"] {
///     assert!(TunnelAuthority::parse(bad).is_none(), "{bad:?}");
/// }
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TunnelAuthority<T>(WebAuthority<T>);

impl<'a> TunnelAuthority<&'a str> {
    /// Takes the text as it is, as [`WebAuthority::parse`] does.
    #[must_use]
    pub fn parse(text: &'a str) -> Option<Self> {
        Self::try_from(WebAuthority::parse(text)?).ok()
    }
    #[must_use]
    pub fn as_str(self) -> &'a str {
        self.0.as_str()
    }
    /// The same, for its parts.
    #[must_use]
    pub fn web(self) -> WebAuthority<&'a str> {
        self.0
    }
}

impl TunnelAuthority<String> {
    #[must_use]
    pub fn view(&self) -> TunnelAuthority<&str> {
        TunnelAuthority(self.0.view())
    }
}

/// Refuses one without a port.
impl<T> TryFrom<WebAuthority<T>> for TunnelAuthority<T> {
    type Error = AuthorityIssue;
    fn try_from(authority: WebAuthority<T>) -> Result<Self, AuthorityIssue> {
        if authority.port.is_none() {
            return Err(AuthorityIssue::Port);
        }
        Ok(Self(authority))
    }
}

/// A slash-led HTTP path with an optional query.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PathAndQuery<'a>(&'a str);
impl std::fmt::Debug for PathAndQuery<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::redact::Hidden(self.0.as_bytes()).fmt(f)
    }
}
impl<'a> PathAndQuery<'a> {
    pub(crate) fn valid(bytes: &[u8]) -> bool {
        bytes.starts_with(b"/") && super::is_target_chars(bytes)
    }
    pub fn parse(text: &'a str) -> Option<Self> {
        Self::valid(text.as_bytes()).then_some(Self(text))
    }
    pub fn as_str(self) -> &'a str {
        self.0
    }
}
/// A slash-led, query-free path for a route or rewrite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestPath<'a>(PathAndQuery<'a>);
impl<'a> RequestPath<'a> {
    pub fn parse(text: &'a str) -> Option<Self> {
        PathAndQuery::parse(text)
            .filter(|_| !text.contains('?'))
            .map(Self)
    }
    pub fn as_str(self) -> &'a str {
        self.0.as_str()
    }
}

/// Path and query, or the asterisk form for OPTIONS.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OriginForm<'a>(&'a str);
/// Shows the length: a path or a query can hold a token.
impl std::fmt::Debug for OriginForm<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::redact::Hidden(self.0.as_bytes()).fmt(f)
    }
}
impl<'a> OriginForm<'a> {
    pub fn parse(path: &'a str) -> Option<Self> {
        (path == "*" || PathAndQuery::parse(path).is_some()).then_some(Self(path))
    }
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use std::str::FromStr;

/// A host (RFC 3986 section 3.2.2).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Host<T> {
    /// A registered name, as sent. Never holds `%`: browsers decode before
    /// they send, and a raw comparison would miss `%61dmin.example` for
    /// `admin.example`.
    Name(T),
    /// A dotted-decimal IPv4 address.
    V4(Ipv4Addr),
    /// A bracketed IPv6 address.
    V6(Ipv6Addr),
}

impl<T> Host<T> {
    /// Change the storage of a registered name, preserving IP addresses.
    pub fn map_name<U>(self, map: impl FnOnce(T) -> U) -> Host<U> {
        match self {
            Self::Name(n) => Host::Name(map(n)),
            Self::V4(ip) => Host::V4(ip),
            Self::V6(ip) => Host::V6(ip),
        }
    }
}

impl Host<&[u8]> {
    /// A web host may carry one trailing root dot. Removing it must
    /// leave a nonempty name with no second root dot to strip.
    /// Private, so that the answer comes with a [`WebAuthority`].
    fn is_web_host(self) -> bool {
        match self {
            Self::Name(name) => !name.is_empty() && name != b"." && !name.ends_with(b".."),
            Self::V4(_) | Self::V6(_) => true,
        }
    }

    /// Names compared ASCII case-insensitively, addresses by value.
    #[must_use]
    pub fn eq_ignore_ascii_case(&self, other: &Host<impl AsRef<[u8]>>) -> bool {
        match (self, other) {
            (Host::Name(a), Host::Name(b)) => a.eq_ignore_ascii_case(b.as_ref()),
            (Host::V4(a), Host::V4(b)) => a == b,
            (Host::V6(a), Host::V6(b)) => a == b,
            _ => false,
        }
    }

    /// Parses `s`, which holds no port. A name made of digits and dots, or
    /// whose last label is a number (`127.1`, `0x7f.1`), must be a canonical
    /// IPv4 address: RFC 3986 reads such hosts as names and the WHATWG URL
    /// standard as addresses, and refusing them removes the disagreement.
    fn parse(s: &[u8]) -> Option<Host<&[u8]>> {
        if let [b'[', inner @ .., b']'] = s {
            let text = std::str::from_utf8(inner).ok()?;
            return Ipv6Addr::from_str(text).ok().map(Host::V6);
        }
        if s.is_empty() || s.contains(&b'%') {
            return None;
        }
        let bare = s.strip_suffix(b".").unwrap_or(s);
        let last = bare.rsplit(|&b| b == b'.').next().unwrap_or(bare);
        let numeric = match last {
            [b'0', b'x' | b'X', hex @ ..] => hex.iter().all(u8::is_ascii_hexdigit),
            // Multiple trailing dots leave an empty last label. The rule
            // for a host made entirely of digits and dots still applies.
            [] => s.iter().all(|b| b.is_ascii_digit() || *b == b'.'),
            _ => last.iter().all(u8::is_ascii_digit),
        };
        if numeric {
            // The standard library accepts canonical dotted decimal only.
            let text = std::str::from_utf8(s).ok()?;
            return Ipv4Addr::from_str(text).ok().map(Host::V4);
        }
        Some(Host::Name(s))
    }
}

/// `uri-host [ ":" port ]`, the host never empty.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HostPort<'a> {
    pub host: Host<&'a [u8]>,
    port: Port,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Port {
    Absent,
    Empty,
    Number(u16),
}

/// The component preventing use of an authority as an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityIssue {
    /// Missing or malformed host or ambiguous authority.
    Host,
    /// Nondecimal port or number outside the 16-bit range.
    Port,
}

impl<'a> HostPort<'a> {
    #[must_use]
    pub const fn port(self) -> Option<u16> {
        match self.port {
            Port::Number(n) => Some(n),
            Port::Absent | Port::Empty => None,
        }
    }

    fn web_host(self) -> Result<Host<()>, AuthorityIssue> {
        if self.host.is_web_host() {
            Ok(self.host.map_name(|_| ()))
        } else {
            Err(AuthorityIssue::Host)
        }
    }

    /// Parses an authority exactly as given, without whitespace or userinfo.
    pub(crate) fn parse(s: &'a [u8]) -> Option<Self> {
        Self::checked(s).ok()
    }

    /// Parse once and identify the component responsible for failure.
    fn checked(s: &'a [u8]) -> Result<Self, AuthorityIssue> {
        let (host, digits) = super::authority_parts(s).ok_or(AuthorityIssue::Host)?;
        let host = Host::parse(host).ok_or(AuthorityIssue::Host)?;
        let port = match digits {
            None => Port::Absent,
            Some([]) => Port::Empty,
            Some(d) if d.contains(&b':') => return Err(AuthorityIssue::Host),
            Some(d) if d.iter().all(u8::is_ascii_digit) => Port::Number(
                std::str::from_utf8(d)
                    .ok()
                    .and_then(|d| d.parse().ok())
                    .ok_or(AuthorityIssue::Port)?,
            ),
            Some(_) => return Err(AuthorityIssue::Port),
        };
        Ok(Self { host, port })
    }
}

/// A serialized origin (RFC 6454 section 7): `scheme "://" host [ ":" port ]`,
/// with no path, query, fragment, userinfo, or empty port. `null` is `None`.
///
/// It says who asks, and nobody connects to it. So its port can be zero, unlike that of a
/// [`WebAuthority`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Origin<'a> {
    pub scheme: &'a [u8],
    pub host: Host<&'a [u8]>,
    pub port: Option<u16>,
}

impl<'a> Origin<'a> {
    /// Parses a single origin exactly as given. Whoever reads a field from the wire
    /// trims the whitespace around its value first.
    #[must_use]
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let end = value.windows(3).position(|w| w == b"://")?;
        let scheme = value.get(..end)?;
        let authority = HostPort::parse(value.get(end + 3..)?)?;
        (super::is_scheme(scheme) && authority.port != Port::Empty).then_some(Self {
            scheme,
            host: authority.host,
            port: authority.port(),
        })
    }
}

// CONNECT uses the authority as its entire target. Keep host text and
// addresses private even when logged separately from the request.
impl std::fmt::Debug for Loopback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Localhost => "Localhost",
            Self::Literal(_) => "Literal(<hidden>)",
        })
    }
}

impl<T> std::fmt::Debug for Host<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Name(_) => "Name(<hidden>)",
            Self::V4(_) => "V4(<hidden>)",
            Self::V6(_) => "V6(<hidden>)",
        })
    }
}

impl std::fmt::Debug for Authority<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::redact::Hidden(self.text.as_bytes()).fmt(f)
    }
}

impl<T: AsRef<str>> std::fmt::Debug for WebAuthority<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::redact::Hidden(self.text.as_ref().as_bytes()).fmt(f)
    }
}

impl<T: AsRef<str>> std::fmt::Debug for TunnelAuthority<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::fmt::Debug for HostPort<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostPort")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Origin<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Origin")
            .field("scheme", &crate::redact::Hidden(self.scheme))
            .field("host", &self.host)
            .field("port", &self.port)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_debug_hides_literal_addresses() {
        for host in [
            Host::<&str>::V4(Ipv4Addr::new(127, 1, 2, 3)),
            Host::V6(Ipv6Addr::LOCALHOST),
        ] {
            let literal = host.loopback().unwrap();
            assert_eq!(format!("{literal:?}"), "Literal(<hidden>)");
        }
        assert_eq!(format!("{:?}", Loopback::Localhost), "Localhost");
    }

    #[test]
    fn test_host_edge_cases() {
        let hp = |v: &'static [u8]| HostPort::parse(v);
        assert_eq!(hp(b"a").unwrap().host, Host::Name(&b"a"[..]));
        let e = hp(b"a:").unwrap();
        assert_eq!((e.port(), e.port), (None, Port::Empty));
        assert_eq!(hp(b"a:0").unwrap().port(), Some(0));
        assert_eq!(hp(b"a:65535").unwrap().port(), Some(65535));
        assert_eq!(hp(b"[::1]").unwrap().host, Host::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(hp(b"[::1]:80").unwrap().port(), Some(80));
        assert_eq!(
            hp(b"1.2.3.4").unwrap().host,
            Host::V4(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert_eq!(
            hp(b"123.example").unwrap().host,
            Host::Name(&b"123.example"[..])
        );
        assert_eq!(
            hp(b"example.com.").unwrap().host,
            Host::Name(&b"example.com."[..])
        );
        for bad in [
            &b""[..],
            b"a:65536",
            b"a:-1",
            b"a:+1",
            b"a:8x",
            b"[::1",
            b"[zz]",
            b"[]",
            b"[::1%25eth0]",
            b"[1:2:3:4:5:6:7:8:9]",
            b"::1",
            b"a:1:2",
            b"[::1]x",
            b"[::1]@x",
            b"%41.com",
            b"a%00b.example",
            b"a b",
            b" a",
            b"a/b",
            b":80",
            b"a\rb",
            b"a.com:80@b.com",
            b"user@b.com",
            b"1.2.3",
            b"01.2.3.4",
            b"256.0.0.1",
            b"127.1",
            b"0x7f.0.0.1",
            b"1.2.3.4.",
            b"1.2.3.4..",
            b"127..:80",
            b"...",
            b"example.123",
            b"a.0x10",
        ] {
            assert_eq!(hp(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_web_authority_keeps_its_spelling_and_can_be_opened() {
        for (text, host, bare, port) in [
            ("A.example", "A.example", "A.example", None),
            ("a.:00080", "a.", "a.", Some(80)),
            ("127.0.0.1:1", "127.0.0.1", "127.0.0.1", Some(1)),
            ("[0:0::1]", "[0:0::1]", "0:0::1", None),
            (
                "[::ffff:1.2.3.4]:65535",
                "[::ffff:1.2.3.4]",
                "::ffff:1.2.3.4",
                Some(65535),
            ),
            // Nobody has judged the labels.
            ("a..b", "a..b", "a..b", None),
            ("xn--a", "xn--a", "xn--a", None),
        ] {
            let wide = Authority::parse(text).unwrap();
            let web = WebAuthority::parse(text).unwrap();
            assert_eq!(WebAuthority::try_from(wide), Ok(web));
            assert_eq!(
                WebAuthority::parse_owned(text.to_owned()).unwrap().view(),
                web
            );
            assert!(Authority::from(web) == wide, "{text}");
            assert_eq!(web.as_str(), text);
            assert_eq!(
                (web.host_str(), web.bare_host(), web.port()),
                (host, bare, port)
            );
            assert_eq!(web.host(), wide.endpoint().host);
            let tunnel = TunnelAuthority::try_from(web);
            assert_eq!(tunnel.map(TunnelAuthority::web).ok(), port.map(|_| web));
            assert_eq!(TunnelAuthority::parse(text), tunnel.ok(), "{text}");
        }
        for (text, issue) in [
            ("a:", AuthorityIssue::Port),
            ("[::1]:", AuthorityIssue::Port),
            ("a:0", AuthorityIssue::Port),
            ("a:000", AuthorityIssue::Port),
            ("a..", AuthorityIssue::Host),
            ("a..:80", AuthorityIssue::Host),
        ] {
            let wide = Authority::parse(text).unwrap();
            assert_eq!(WebAuthority::try_from(wide), Err(issue), "{text}");
            assert_eq!(WebAuthority::parse(text), None, "{text}");
            assert_eq!(WebAuthority::parse_owned(text.to_owned()), None, "{text}");
            assert_eq!(TunnelAuthority::parse(text), None, "{text}");
        }
    }

    #[test]
    fn the_authority_of_a_url_takes_its_normal_form() {
        use crate::Transport::{Plain, Tls};
        for (text, transport, form) in [
            ("A.example:00080", Plain, "A.example"),
            ("A.example:00080", Tls, "A.example:80"),
            ("a:", Plain, "a"),
            ("[::1]:", Tls, "[::1]"),
            ("[0:0::1]:443", Tls, "[::1]"),
            ("[0:0::1]:0444", Tls, "[::1]:444"),
            ("[::ffff:127.0.0.1]:80", Plain, "[::ffff:127.0.0.1]"),
            ("127.0.0.1:81", Plain, "127.0.0.1:81"),
            ("a.:443", Tls, "a."),
        ] {
            let made = WebAuthority::from_url_authority(text, transport).unwrap();
            // The same as if its own text had been read.
            assert_eq!(made.view(), WebAuthority::parse(form).unwrap(), "{text}");
        }
        for (text, issue) in [
            ("a:000", AuthorityIssue::Port),
            ("a:65536", AuthorityIssue::Port),
            ("a:80:", AuthorityIssue::Host),
            ("a::", AuthorityIssue::Host),
            ("[::1]:443:", AuthorityIssue::Host),
            ("a..:", AuthorityIssue::Host),
            ("", AuthorityIssue::Host),
        ] {
            let made = WebAuthority::from_url_authority(text, Plain);
            assert_eq!(made, Err(issue), "{text}");
        }
    }

    #[test]
    fn test_origin_edge_cases() {
        let o = Origin::parse;
        assert_eq!(o(b"https://a.com").unwrap().port, None);
        assert_eq!(o(b"https://a.com:443").unwrap().port, Some(443));
        assert_eq!(o(b"HTTPS://A.COM").unwrap().scheme, b"HTTPS");
        assert_eq!(o(b"https://a.com:0").unwrap().port, Some(0));
        assert!(matches!(o(b"http://[::1]:8080").unwrap().host, Host::V6(_)));
        for bad in [
            &b"null"[..],
            b"Null",
            b"https://a.com/",
            b"https://a.com:",
            b"https://user@a.com",
            b"file://",
            b"https:a.com",
            b"1https://a.com",
            b"https://a.com?x",
            b"https://a.com#x",
            b"ht tp://a.com",
            b"://a.com",
            b"",
            b" https://a.com",
            b"https://a.com ",
            b"\thttps://a.com",
            b"https://a.com\t",
            b"https://a.com\x0b",
        ] {
            assert_eq!(o(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }
}
