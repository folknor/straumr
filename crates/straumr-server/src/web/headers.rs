//! Request policy helpers. Choose one forwarding header per listener.
use crate::{RequestHead, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use straumr_http_core::grammar::is_token;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub(super) fn unique<'a>(h: &RequestHead<'a>, name: &str) -> io::Result<Option<&'a str>> {
    let mut it = h.header_all(name);
    let value = it
        .next()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| invalid())?;
    if it.next().is_some() {
        return Err(invalid());
    }
    Ok(value)
}
fn credential<'a>(h: &RequestHead<'a>, scheme: &str) -> Option<&'a str> {
    let (s, v) = unique(h, "authorization").ok()??.split_once(' ')?;
    let token = v.trim_start_matches(' ');
    let data = token.trim_end_matches('=');
    (s.eq_ignore_ascii_case(scheme)
        && !data.is_empty()
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)))
    .then_some(token)
}
pub fn bearer<'a>(h: &RequestHead<'a>) -> Option<&'a str> {
    credential(h, "bearer")
}
pub fn basic(h: &RequestHead<'_>) -> Option<(String, String)> {
    let decoded = String::from_utf8(STANDARD.decode(credential(h, "basic")?).ok()?).ok()?;
    if decoded.chars().any(char::is_control) {
        return None;
    }
    let (u, p) = decoded.split_once(':')?;
    Some((u.into(), p.into()))
}
fn cookie_value(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_graphic() && !b"\",;\\".contains(&b))
}
// Keep the name of malformed pairs so a lookup can reject a malformed
// occurrence of its key even when another occurrence is valid.
fn cookie_pairs<'a>(h: &RequestHead<'a>) -> impl Iterator<Item = (&'a str, Option<&'a str>)> {
    h.header_all("cookie")
        .flat_map(|line| line.split(|&b| b == b';'))
        .filter_map(|pair| {
            let pair = pair.trim_ascii();
            let equals = pair.iter().position(|&b| b == b'=')?;
            let (raw_name, raw_value) = (&pair[..equals], &pair[equals + 1..]);
            let name = std::str::from_utf8(raw_name.trim_ascii()).ok()?;
            let value = std::str::from_utf8(raw_value).ok().filter(|value| {
                name.len() == raw_name.len() && is_token(name.as_bytes()) && cookie_value(value)
            });
            Some((name, value))
        })
}

/// Iterate over valid cookie pairs in header order, including duplicates.
pub fn cookies<'a>(h: &RequestHead<'a>) -> impl Iterator<Item = (&'a str, &'a str)> {
    cookie_pairs(h).filter_map(|(name, value)| Some((name, value?)))
}

/// Return the unique valid occurrence of a cookie, failing closed if any
/// other occurrence of that name has an equals sign, even if malformed.
pub fn cookie<'a>(h: &RequestHead<'a>, key: &str) -> Option<&'a str> {
    let mut matches = cookie_pairs(h).filter(|&(name, _)| name == key);
    let (_, value) = matches.next()?;
    let value = value?;
    matches.next().is_none().then_some(value)
}
/// Host-only HttpOnly session cookie. Use secure on HTTPS, including behind a proxy.
pub fn session(name: &str, value: &str, secure: bool, max_age: Option<u64>) -> io::Result<String> {
    if !is_token(name.as_bytes())
        || !cookie_value(value)
        || (!secure && (name.starts_with("__Host-") || name.starts_with("__Secure-")))
    {
        return Err(invalid());
    }
    let mut s = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax");
    if secure {
        s.push_str("; Secure");
    }
    if let Some(age) = max_age {
        s.push_str(&format!("; Max-Age={age}"));
    }
    Ok(s)
}

pub(super) fn preflight(h: &RequestHead<'_>) -> Option<Response> {
    if h.method_str() != "OPTIONS"
        || h.header("origin").is_none()
        || h.header("access-control-request-method").is_none()
    {
        return None;
    }
    fn build(h: &RequestHead<'_>) -> io::Result<Response> {
        let method = unique(h, "access-control-request-method")?.ok_or_else(invalid)?;
        let headers = unique(h, "access-control-request-headers")?;
        if !is_token(method.as_bytes())
            || unique(h, "origin")?.is_none_or(str::is_empty)
            || headers.is_some_and(|v| !v.split(',').all(|v| is_token(v.trim_ascii().as_bytes())))
        {
            return Err(invalid());
        }
        let mut r = Response::new(204)
            .header("access-control-allow-origin", "*")
            .header("access-control-allow-methods", method)
            .header(
                "vary",
                "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
            );
        if let Some(v) = headers {
            r = r.header("access-control-allow-headers", v);
        }
        Ok(r)
    }
    Some(build(h).unwrap_or_else(|_| Response::new(400)))
}

/// Encode one event. Write a comment heartbeat during quiet periods.
pub fn event(id: Option<&str>, name: Option<&str>, data: &str) -> io::Result<String> {
    let mut out = String::new();
    for (key, value) in [("id", id), ("event", name)] {
        if let Some(v) = value {
            if v.contains(['\r', '\n', '\0']) {
                return Err(invalid());
            }
            out.push_str(&format!("{key}: {v}\n"));
        }
    }
    for line in data.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        out.push_str("data: ");
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    Ok(out)
}
pub const HEARTBEAT: &[u8] = b": keep-alive\n\n";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Forwarding {
    XForwardedFor,
    RealIp,
    Forwarded,
}
#[derive(Debug, PartialEq, Eq)]
pub enum WalkError {
    Missing,
    Malformed,
    TooManyHops,
}
/// Only trust proxies that append to or replace the selected field. Walk
/// repeated field lines from right to left. Never fall back to another field.
pub fn client_ip(
    h: &RequestHead<'_>,
    peer: IpAddr,
    header: Forwarding,
    max_hops: usize,
    trusted: impl Fn(IpAddr) -> bool,
) -> Result<IpAddr, WalkError> {
    let mut ip = peer.to_canonical();
    if !trusted(ip) {
        return Ok(ip);
    }
    let name = match header {
        Forwarding::XForwardedFor => "x-forwarded-for",
        Forwarding::RealIp => "x-real-ip",
        Forwarding::Forwarded => "forwarded",
    };
    let lines: Vec<_> = h.header_all(name).collect();
    if lines.is_empty() {
        return Err(WalkError::Missing);
    }
    if header == Forwarding::RealIp && (lines.len() != 1 || lines[0].contains(&b',')) {
        return Err(WalkError::Malformed);
    }
    let quoted = header == Forwarding::Forwarded;
    let mut walked = 0;
    for line in lines.into_iter().rev() {
        if line.trim_ascii().is_empty() {
            return Err(WalkError::Malformed);
        }
        for entry in RevElements::new(line, quoted) {
            walked += 1;
            if walked > max_hops {
                return Err(WalkError::TooManyHops);
            }
            let node = if quoted {
                parse_forwarded_element(entry?)?
            } else {
                parse_xff_entry(entry?)?
            };
            let Node::Addr(addr, _port) = node else {
                return Err(WalkError::Malformed);
            };
            ip = addr.to_canonical();
            if !trusted(ip) {
                return Ok(ip);
            }
        }
    }
    if walked == 0 {
        return Err(WalkError::Malformed);
    }
    Ok(ip)
}
// Adapted from serve-net (MIT), see NOTICE.
enum Node {
    Addr(IpAddr, u16),
    Unknown,
}
/// The elements of one list line, from the right: commas split (outside
/// quoted strings when `quotes` is set), OWS is trimmed, empty elements are
/// skipped. One backward scan, no storage: a walk that stops after `max_hops`
/// never reads the rest of the line.
///
/// Quoted strings are tracked by toggling on every `"`. That is exact
/// because no field serve-net reads may carry a backslash escape inside a
/// quoted string; a line with a backslash in quoted mode is refused.
struct RevElements<'h> {
    line: &'h [u8],
    end: usize,
    quotes: bool,
    failed: bool,
}

impl<'h> RevElements<'h> {
    fn new(line: &'h [u8], quotes: bool) -> Self {
        let failed = quotes && line.contains(&b'\\');
        RevElements {
            line,
            end: line.len(),
            quotes,
            failed,
        }
    }
}

impl<'h> Iterator for RevElements<'h> {
    type Item = Result<&'h [u8], WalkError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            self.failed = false;
            self.end = 0;
            return Some(Err(WalkError::Malformed));
        }
        while self.end > 0 {
            let mut i = self.end;
            let mut quoted = false;
            while i > 0 {
                let b = self.line[i - 1];
                if self.quotes && b == b'"' {
                    quoted = !quoted;
                } else if b == b',' && !quoted {
                    break;
                }
                i -= 1;
            }
            if quoted {
                self.end = 0;
                return Some(Err(WalkError::Malformed));
            }
            let (s, e) = trim_span(self.line, i, self.end);
            // Past the comma (or at the start of the line).
            self.end = i.saturating_sub(1);
            if i == 0 {
                self.end = 0;
            }
            if s < e {
                return Some(Ok(&self.line[s..e]));
            }
        }
        None
    }
}

fn trim_span(line: &[u8], mut s: usize, mut e: usize) -> (usize, usize) {
    while s < e && is_ows(line[s]) {
        s += 1;
    }
    while e > s && is_ows(line[e - 1]) {
        e -= 1;
    }
    (s, e)
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_ows(v: &[u8]) -> &[u8] {
    let (s, e) = trim_span(v, 0, v.len());
    &v[s..e]
}

/// A dotted-quad IPv4 address read straight from bytes: four decimal
/// octets of at most 255, each one to three digits with no leading zero.
/// Every address it accepts, `Ipv4Addr::from_str` accepts with the same
/// value; anything else is `None` and goes to the standard parser, so the
/// accepted set stays exactly the standard one (`test_v4_fast_agrees_with_std`).
#[inline]
fn parse_v4_fast(s: &[u8]) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut i = 0;
    for (k, octet) in octets.iter_mut().enumerate() {
        if k > 0 {
            if s.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
        let start = i;
        let mut v: u16 = 0;
        while let Some(&b) = s.get(i) {
            if !b.is_ascii_digit() {
                break;
            }
            if i - start == 3 {
                return None;
            }
            v = v * 10 + u16::from(b - b'0');
            i += 1;
        }
        let len = i - start;
        if len == 0 || (len > 1 && s[start] == b'0') {
            return None;
        }
        *octet = u8::try_from(v).ok()?;
    }
    (i == s.len()).then(|| Ipv4Addr::from(octets))
}

/// An `X-Forwarded-For` entry: an IPv4 or IPv6 literal, IPv6 optionally in
/// brackets, no port, no zone id.
fn parse_xff_entry(entry: &[u8]) -> Result<Node, WalkError> {
    if let Some(ip) = parse_v4_fast(entry) {
        return Ok(Node::Addr(IpAddr::V4(ip), 0));
    }
    let text = core::str::from_utf8(entry).map_err(|_| WalkError::Malformed)?;
    let inner = match text.strip_prefix('[') {
        Some(rest) => {
            let v6 = rest.strip_suffix(']').ok_or(WalkError::Malformed)?;
            let ip: Ipv6Addr = v6.parse().map_err(|_| WalkError::Malformed)?;
            return Ok(Node::Addr(IpAddr::V6(ip), 0));
        }
        None => text,
    };
    let ip: IpAddr = inner.parse().map_err(|_| WalkError::Malformed)?;
    Ok(Node::Addr(ip, 0))
}

/// A `Forwarded` element: `;`-separated pairs; its `for=` node is the entry.
fn parse_forwarded_element(element: &[u8]) -> Result<Node, WalkError> {
    let mut node = None;
    for_each_pair(element, |name, value| {
        if name.eq_ignore_ascii_case(b"for") {
            if node.is_some() {
                return Err(WalkError::Malformed);
            }
            node = Some(parse_node(value)?);
        }
        Ok(())
    })?;
    node.ok_or(WalkError::Malformed)
}

/// Calls `f(name, value)` for every `name=value` pair of an element, with the
/// value unquoted. A quoted value with a backslash escape is refused: no
/// parameter serve-net reads may contain one.
fn for_each_pair<'e>(
    element: &'e [u8],
    mut f: impl FnMut(&'e [u8], &'e [u8]) -> Result<(), WalkError>,
) -> Result<(), WalkError> {
    let mut rest = element;
    loop {
        let rest_trim = trim_ows(rest);
        if rest_trim.is_empty() {
            return Err(WalkError::Malformed);
        }
        let eq = rest_trim
            .iter()
            .position(|&b| b == b'=')
            .ok_or(WalkError::Malformed)?;
        let name = &rest_trim[..eq];
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return Err(WalkError::Malformed);
        }
        let after = &rest_trim[eq + 1..];
        let (value, tail) = if after.first() == Some(&b'"') {
            let close = after[1..]
                .iter()
                .position(|&b| b == b'"')
                .ok_or(WalkError::Malformed)?;
            let value = &after[1..1 + close];
            if value.contains(&b'\\') {
                return Err(WalkError::Malformed);
            }
            (value, &after[close + 2..])
        } else {
            let end = after.iter().position(|&b| b == b';').unwrap_or(after.len());
            let value = trim_ows(&after[..end]);
            if value.is_empty() || !value.iter().all(|&b| is_tchar(b)) {
                return Err(WalkError::Malformed);
            }
            (value, &after[end..])
        };
        f(name, value)?;
        let tail = trim_ows(tail);
        if tail.is_empty() {
            return Ok(());
        }
        if tail[0] != b';' {
            return Err(WalkError::Malformed);
        }
        rest = &tail[1..];
    }
}

/// An RFC 7239 node: `ipv4[:port]`, `[ipv6][:port]`, `unknown`, `_obfuscated[:port]`.
fn parse_node(value: &[u8]) -> Result<Node, WalkError> {
    let text = core::str::from_utf8(value).map_err(|_| WalkError::Malformed)?;
    if text.eq_ignore_ascii_case("unknown") || text.starts_with('_') {
        if text.starts_with('_')
            && !text[1..].bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b':'
            })
        {
            return Err(WalkError::Malformed);
        }
        return Ok(Node::Unknown);
    }
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let close = rest.find(']').ok_or(WalkError::Malformed)?;
        let ip: Ipv6Addr = rest[..close].parse().map_err(|_| WalkError::Malformed)?;
        (IpAddr::V6(ip), &rest[close + 1..])
    } else {
        let (h, p) = match text.find(':') {
            Some(at) => (&text[..at], &text[at..]),
            None => (text, ""),
        };
        let ip = match parse_v4_fast(h.as_bytes()) {
            Some(ip) => ip,
            None => h.parse().map_err(|_| WalkError::Malformed)?,
        };
        (IpAddr::V4(ip), p)
    };
    let port = match port.strip_prefix(':') {
        None if port.is_empty() => 0,
        None => return Err(WalkError::Malformed),
        Some(p) if p.starts_with('_') => 0,
        Some(p) => parse_port(p)?,
    };
    Ok(Node::Addr(host, port))
}

fn parse_port(p: &str) -> Result<u16, WalkError> {
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WalkError::Malformed);
    }
    p.parse::<u16>().map_err(|_| WalkError::Malformed)
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServerConn, ServerEvent};

    #[test]
    fn cookies_share_pair_validation_and_lookup_requires_uniqueness() {
        let request = b"GET / HTTP/1.1\r\nHost: example\r\n\
            Cookie: good=a=b; empty=; bad name=x; spaced =x; quoted=\"x\"; opaque=\xff\r\n\
            Cookie: spaced=ok; duplicate=first\r\n\
            Cookie: duplicate=second\r\n\r\n";
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(request), request.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("expected request");
        };
        assert_eq!(
            cookies(&head).collect::<Vec<_>>(),
            [
                ("good", "a=b"),
                ("empty", ""),
                ("spaced", "ok"),
                ("duplicate", "first"),
                ("duplicate", "second"),
            ]
        );
        assert_eq!(cookie(&head, "good"), Some("a=b"));
        assert_eq!(cookie(&head, "empty"), Some(""));
        for name in ["bad name", "spaced", "quoted", "opaque", "duplicate"] {
            assert_eq!(cookie(&head, name), None);
        }
    }
}
