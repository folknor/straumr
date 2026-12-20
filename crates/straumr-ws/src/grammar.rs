//! The RFC 9110 grammar the opening handshake needs: tokens, optional
//! whitespace, field values, `#rule` lists of them, `Host`, and `Origin`.
//! Tokens, OWS, field values, and protocols are straumr-http-core's.
//! What does not parse is refused, never skipped.

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

// Tokens, OWS, field values, and protocols are the HTTP engine's own rules,
// so a handshake accepts exactly what the server's parser does.
pub(crate) use straumr_http_core::grammar::{is_field_value, is_protocol, is_token, trim_ows};

/// The elements of a `#rule` list (RFC 9110 section 5.6.1), trimmed, empty
/// ones skipped. Every list in a handshake has tokens for elements, so a
/// comma always separates: the caller checks each element, and a quoted
/// string or a comment fails there.
pub(crate) fn list(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|&b| b == b',')
        .map(trim_ows)
        .filter(|e| !e.is_empty())
}

/// A host (RFC 3986 section 3.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Host<'a> {
    /// A registered name, as sent. Never holds `%`: browsers decode before
    /// they send, and a raw comparison would miss `%61dmin.example` for
    /// `admin.example`.
    Name(&'a [u8]),
    /// A dotted-decimal IPv4 address.
    V4(Ipv4Addr),
    /// A bracketed IPv6 address.
    V6(Ipv6Addr),
}

impl Host<'_> {
    /// Names compared ASCII case-insensitively, addresses by value.
    pub(crate) fn eq_ignore_ascii_case(&self, other: &Host<'_>) -> bool {
        match (self, other) {
            (Host::Name(a), Host::Name(b)) => a.eq_ignore_ascii_case(b),
            (Host::V4(a), Host::V4(b)) => a == b,
            (Host::V6(a), Host::V6(b)) => a == b,
            _ => false,
        }
    }

    /// Parses `s`, which holds no port. A name made of digits and dots, or
    /// whose last label is a number (`127.1`, `0x7f.1`), must be a canonical
    /// IPv4 address: RFC 3986 reads such hosts as names and the WHATWG URL
    /// standard as addresses, and refusing them removes the disagreement.
    fn parse(s: &[u8]) -> Option<Host<'_>> {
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
            [] => false,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostPort<'a> {
    pub(crate) host: Host<'a>,
    pub(crate) port: Option<u16>,
    /// A `:` with no digits after it, which RFC 3986 allows.
    pub(crate) empty_port: bool,
}

impl<'a> HostPort<'a> {
    /// Parses an authority exactly as given: no whitespace, no userinfo.
    pub(crate) fn parse(s: &'a [u8]) -> Option<Self> {
        // The HTTP core validates wire syntax. WebSocket origin policy also
        // needs a concrete IP or name and a port that can be used to connect.
        if !straumr_http_core::grammar::is_host_value(s) {
            return None;
        }
        let split = if s.first() == Some(&b'[') {
            s.iter().position(|&b| b == b']')? + 1
        } else {
            s.iter().position(|&b| b == b':').unwrap_or(s.len())
        };
        let (host, rest) = s.split_at_checked(split)?;
        let host = Host::parse(host)?;
        let (port, empty_port) = match rest {
            [] => (None, false),
            [b':'] => (None, true),
            [b':', digits @ ..] if digits.iter().all(u8::is_ascii_digit) => {
                (Some(std::str::from_utf8(digits).ok()?.parse().ok()?), false)
            }
            _ => return None,
        };
        Some(Self {
            host,
            port,
            empty_port,
        })
    }
}

/// A serialized origin (RFC 6454 section 7): `scheme "://" host [ ":" port ]`,
/// with no path, query, fragment, userinfo, or empty port. `null` is `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Origin<'a> {
    pub(crate) scheme: &'a [u8],
    pub(crate) host: Host<'a>,
    pub(crate) port: Option<u16>,
}

impl<'a> Origin<'a> {
    pub(crate) fn parse(value: &'a [u8]) -> Option<Self> {
        let v = trim_ows(value);
        let end = v.windows(3).position(|w| w == b"://")?;
        let scheme = v.get(..end)?;
        let scheme_ok = scheme.first().is_some_and(u8::is_ascii_alphabetic)
            && scheme
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        let authority = HostPort::parse(v.get(end + 3..)?)?;
        (scheme_ok && !authority.empty_port).then_some(Self {
            scheme,
            host: authority.host,
            port: authority.port,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_elements() {
        let all = |v: &'static [u8]| list(v).collect::<Vec<_>>();
        for empty in [&b""[..], b"   ", b",", b", ,"] {
            assert!(all(empty).is_empty());
        }
        assert_eq!(all(b"a,"), [b"a"]);
        assert_eq!(all(b",a ,\t, b c"), [&b"a"[..], b"b c"]);
        for (s, ok) in [
            (&b"websocket"[..], true),
            (b"HTTP/2.0", true),
            (b"a/", false),
            (b"/1", false),
            (b"a/b/c", false),
            (b"a b", false),
            (b"", false),
        ] {
            assert_eq!(is_protocol(s), ok, "{s:?}");
        }
    }

    #[test]
    fn test_field_value_and_token_every_byte() {
        for b in 0u8..=255 {
            let text = b == 9 || (b >= 0x20 && b != 0x7f);
            assert_eq!(is_field_value(&[b]), text, "{b:#x}");
            let token = b.is_ascii_graphic() && !b"\"(),/:;<=>?@[\\]{}".contains(&b);
            assert_eq!(is_token(&[b]), token, "{b:#x}");
        }
        assert!(!is_token(b""));
        assert_eq!(trim_ows(b"\x0ba\x0c"), b"\x0ba\x0c");
        assert_eq!(trim_ows(b" \t a b \t"), b"a b");
        assert_eq!(trim_ows(b"   "), b"");
    }

    #[test]
    fn test_host_edge_cases() {
        let hp = |v: &'static [u8]| HostPort::parse(v);
        assert_eq!(hp(b"a").unwrap().host, Host::Name(b"a"));
        let e = hp(b"a:").unwrap();
        assert_eq!((e.port, e.empty_port), (None, true));
        assert_eq!(hp(b"a:0").unwrap().port, Some(0));
        assert_eq!(hp(b"a:65535").unwrap().port, Some(65535));
        assert_eq!(hp(b"[::1]").unwrap().host, Host::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(hp(b"[::1]:80").unwrap().port, Some(80));
        assert_eq!(
            hp(b"1.2.3.4").unwrap().host,
            Host::V4(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert_eq!(hp(b"123.example").unwrap().host, Host::Name(b"123.example"));
        assert_eq!(
            hp(b"example.com.").unwrap().host,
            Host::Name(b"example.com.")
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
