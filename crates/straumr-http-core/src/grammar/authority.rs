//! Concrete hosts and serialized origins for routing and origin policy.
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

/// A concrete HTTP authority with its original wire spelling.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Authority<'a> {
    text: &'a str,
    endpoint: HostPort<'a>,
}
impl<'a> Authority<'a> {
    pub fn parse(text: &'a str) -> Option<Self> {
        Some(Self {
            text,
            endpoint: HostPort::parse(text.as_bytes())?,
        })
    }
    pub fn as_str(self) -> &'a str {
        self.text
    }
    pub fn endpoint(self) -> HostPort<'a> {
        self.endpoint
    }
}

/// A concrete authority that can outlive a request buffer. Retain the
/// validated spelling so a retry uses exactly the same target and Host.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedAuthority {
    text: String,
    endpoint: StoredHostPort,
}

/// Endpoint metadata for an authority stored inside a larger buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredHostPort {
    host: Host<usize>,
    port: Port,
}

impl StoredHostPort {
    /// Save the endpoint without borrowing its spelling.
    fn new(endpoint: HostPort<'_>) -> Self {
        Self {
            host: endpoint.host.map_name(<[u8]>::len),
            port: endpoint.port,
        }
    }

    /// Supply the original authority slice from the buffer.
    fn view<'a>(&self, text: &'a str) -> HostPort<'a> {
        HostPort {
            host: self.host.map_name(|len| &text.as_bytes()[..len]),
            port: self.port,
        }
    }
}

impl OwnedAuthority {
    pub fn parse(text: String) -> Option<Self> {
        let endpoint = Authority::parse(&text)?.endpoint();
        Some(Self {
            endpoint: StoredHostPort::new(endpoint),
            text,
        })
    }

    pub fn view(&self) -> Authority<'_> {
        Authority {
            text: &self.text,
            endpoint: self.endpoint.view(&self.text),
        }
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

use super::trim_ows;
use std::net::{Ipv4Addr, Ipv6Addr};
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
    #[must_use]
    pub fn is_web_host(self) -> bool {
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

    /// A colon with no digits after it, allowed by RFC 3986.
    #[must_use]
    pub const fn empty_port(self) -> bool {
        matches!(self.port, Port::Empty)
    }

    /// Parses an authority exactly as given, without whitespace or userinfo.
    #[must_use]
    pub fn parse(s: &'a [u8]) -> Option<Self> {
        Self::checked(s).ok()
    }

    /// Parse once and identify the component responsible for failure.
    pub fn checked(s: &'a [u8]) -> Result<Self, AuthorityIssue> {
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
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Origin<'a> {
    pub scheme: &'a [u8],
    pub host: Host<&'a [u8]>,
    pub port: Option<u16>,
}

impl<'a> Origin<'a> {
    /// Parse a single origin with optional surrounding HTTP whitespace.
    #[must_use]
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let v = trim_ows(value);
        let end = v.windows(3).position(|w| w == b"://")?;
        let scheme = v.get(..end)?;
        let authority = HostPort::parse(v.get(end + 3..)?)?;
        (super::is_scheme(scheme) && !authority.empty_port()).then_some(Self {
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

impl std::fmt::Debug for OwnedAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        crate::redact::Hidden(self.text.as_bytes()).fmt(f)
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
        assert_eq!((e.port(), e.empty_port()), (None, true));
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
    fn test_origin_edge_cases() {
        let o = Origin::parse;
        assert_eq!(o(b"https://a.com").unwrap().port, None);
        assert_eq!(o(b"https://a.com:443").unwrap().port, Some(443));
        assert_eq!(o(b"HTTPS://A.COM").unwrap().scheme, b"HTTPS");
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
        ] {
            assert_eq!(o(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }
}
