//! Client IP resolution. Choose one forwarding header per listener.
use crate::{Peer, RequestMessage};
use std::net::{IpAddr, Ipv6Addr};
use straumr_http_core::grammar::{is_ows, is_token};

pub use crate::issues::{Forwarding, WalkError, WalkProblem};
#[derive(Clone, Copy, Debug)]
pub enum ClientAddress {
    Transport(Peer),
    Header {
        address: IpAddr,
        field: Forwarding,
        hops: usize,
    },
}
impl ClientAddress {
    pub fn ip(self) -> Option<IpAddr> {
        match self {
            Self::Transport(Peer::Tcp(socket)) => Some(socket.ip()),
            Self::Header { address, .. } => Some(address),
            Self::Transport(Peer::Unix | Peer::InProcess) => None,
        }
    }
}
// Independent grammar properties. Forwarded can be quoted, Real-IP
// must be single, and the X-Forwarded-For list needs neither restriction.
struct Rule {
    singleton: bool,
    quoted: bool,
    parse: fn(&[u8]) -> Result<IpAddr, WalkProblem>,
}
impl Forwarding {
    fn rule(self) -> Rule {
        match self {
            Self::XForwardedFor => Rule {
                singleton: false,
                quoted: false,
                parse: parse_xff_entry,
            },
            Self::RealIp => Rule {
                singleton: true,
                quoted: false,
                parse: parse_xff_entry,
            },
            Self::Forwarded => Rule {
                singleton: false,
                quoted: true,
                parse: parse_forwarded_element,
            },
        }
    }
}

/// Configure one per listener. Trust only proxies that append to or replace the selected field.
/// The transport predicate sees the real peer, including Unix. Do not trust
/// the default InProcess peer as evidence of a proxy. The hop predicate sees
/// only addresses from the selected header. Both receive canonical IPs.
pub struct Policy<P, F> {
    peer: P,
    field: Forwarding,
    max_hops: usize,
    trusted: F,
}
impl<P: Fn(Peer) -> bool, F: Fn(IpAddr) -> bool> Policy<P, F> {
    pub fn new(field: Forwarding, max_hops: usize, peer: P, trusted: F) -> Self {
        Self {
            peer,
            field,
            max_hops,
            trusted,
        }
    }
    /// Walk repeated field lines from right to left. Never fall back to another field.
    pub fn resolve(&self, h: &RequestMessage<'_>, peer: Peer) -> Result<ClientAddress, WalkError> {
        let peer = match peer {
            Peer::Tcp(mut socket) => {
                socket.set_ip(socket.ip().to_canonical());
                Peer::Tcp(socket)
            }
            other => other,
        };
        if !(self.peer)(peer) {
            return Ok(ClientAddress::Transport(peer));
        }
        self.walk(h).map_err(|problem| WalkError {
            field: self.field,
            max_hops: self.max_hops,
            problem,
        })
    }
    fn walk(&self, h: &RequestMessage<'_>) -> Result<ClientAddress, WalkProblem> {
        let rule = self.field.rule();
        let lines: Vec<_> = h.header_all(self.field.name()).collect();
        if lines.is_empty() {
            return Err(WalkProblem::Missing);
        }
        if rule.singleton && (lines.len() != 1 || lines[0].contains(&b',')) {
            return Err(WalkProblem::Malformed);
        }
        let mut hops = 0;
        let mut last = None;
        for line in lines.into_iter().rev() {
            if line.trim_ascii().is_empty() {
                return Err(WalkProblem::Malformed);
            }
            for entry in RevElements::new(line, rule.quoted) {
                if hops == self.max_hops {
                    return Err(WalkProblem::TooManyHops);
                }
                hops += 1;
                let address = (rule.parse)(entry?)?.to_canonical();
                let client = ClientAddress::Header {
                    address,
                    field: self.field,
                    hops,
                };
                if !(self.trusted)(address) {
                    return Ok(client);
                }
                last = Some(client);
            }
        }
        last.ok_or(WalkProblem::Malformed)
    }
}
// Adapted from serve-net (MIT), see NOTICE.
/// The elements of one list line, from the right: commas split (outside
/// quoted strings when `quotes` is set), OWS is trimmed, empty elements are
/// skipped. One backward scan, no storage: a walk that stops after `max_hops`
/// can stop splitting there. The initial backslash check covers the whole
/// line. The core list iterator walks forward and cannot bound this suffix walk.
///
/// Quoted strings are tracked by toggling on every `"`. That is exact
/// because no field this server reads may carry a backslash escape inside a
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
    type Item = Result<&'h [u8], WalkProblem>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            self.failed = false;
            self.end = 0;
            return Some(Err(WalkProblem::Malformed));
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
                return Some(Err(WalkProblem::Malformed));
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

/// An `X-Forwarded-For` entry: an IPv4 or IPv6 literal, IPv6 optionally in
/// brackets, no port, no zone id.
fn parse_xff_entry(entry: &[u8]) -> Result<IpAddr, WalkProblem> {
    let text = core::str::from_utf8(entry).map_err(|_| WalkProblem::Malformed)?;
    let inner = match text.strip_prefix('[') {
        Some(rest) => {
            let v6 = rest.strip_suffix(']').ok_or(WalkProblem::Malformed)?;
            let ip: Ipv6Addr = v6.parse().map_err(|_| WalkProblem::Malformed)?;
            return Ok(IpAddr::V6(ip));
        }
        None => text,
    };
    inner.parse().map_err(|_| WalkProblem::Malformed)
}

/// A `Forwarded` element: `;`-separated pairs; its `for=` node is the entry.
fn parse_forwarded_element(element: &[u8]) -> Result<IpAddr, WalkProblem> {
    let mut node = None;
    // RFC 7239 section 4 requires every parameter name to be unique
    // within its element, including extension parameters.
    let mut others = std::collections::HashSet::new();
    for_each_pair(element, |name, value| {
        if name.eq_ignore_ascii_case(b"for") {
            if node.is_some() {
                return Err(WalkProblem::Malformed);
            }
            node = Some(parse_node(value)?);
        } else if !others.insert(name.to_ascii_lowercase()) {
            return Err(WalkProblem::Malformed);
        }
        Ok(())
    })?;
    node.ok_or(WalkProblem::Malformed)
}

/// Calls `f(name, value)` for every `name=value` pair of an element, with the
/// value unquoted. A quoted value with a backslash escape is refused: no
/// parameter this server reads may contain one.
fn for_each_pair<'e>(
    element: &'e [u8],
    mut f: impl FnMut(&'e [u8], &'e [u8]) -> Result<(), WalkProblem>,
) -> Result<(), WalkProblem> {
    let mut rest = element;
    loop {
        // RFC 7239 §4 allows OWS at comma boundaries only. RevElements strips it.
        if rest.is_empty() {
            return Err(WalkProblem::Malformed);
        }
        let eq = rest
            .iter()
            .position(|&b| b == b'=')
            .ok_or(WalkProblem::Malformed)?;
        let name = &rest[..eq];
        if !is_token(name) {
            return Err(WalkProblem::Malformed);
        }
        let after = &rest[eq + 1..];
        let (value, tail) = if after.first() == Some(&b'"') {
            let close = after[1..]
                .iter()
                .position(|&b| b == b'"')
                .ok_or(WalkProblem::Malformed)?;
            let value = &after[1..1 + close];
            if value.contains(&b'\\') {
                return Err(WalkProblem::Malformed);
            }
            (value, &after[close + 2..])
        } else {
            let end = after.iter().position(|&b| b == b';').unwrap_or(after.len());
            let value = &after[..end];
            if !is_token(value) {
                return Err(WalkProblem::Malformed);
            }
            (value, &after[end..])
        };
        f(name, value)?;
        if tail.is_empty() {
            return Ok(());
        }
        if tail[0] != b';' {
            return Err(WalkProblem::Malformed);
        }
        rest = &tail[1..];
    }
}

/// An RFC 7239 node with a usable address. Unknown and obfuscated node
/// names give no address. The optional port may itself be obfuscated.
fn parse_node(value: &[u8]) -> Result<IpAddr, WalkProblem> {
    let text = core::str::from_utf8(value).map_err(|_| WalkProblem::Malformed)?;
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let close = rest.find(']').ok_or(WalkProblem::Malformed)?;
        let ip: Ipv6Addr = rest[..close].parse().map_err(|_| WalkProblem::Malformed)?;
        (IpAddr::V6(ip), &rest[close + 1..])
    } else {
        let (h, p) = match text.find(':') {
            Some(at) => (&text[..at], &text[at..]),
            None => (text, ""),
        };
        let ip = h.parse().map_err(|_| WalkProblem::Malformed)?;
        (IpAddr::V4(ip), p)
    };
    if !port.is_empty() {
        let p = port.strip_prefix(':').ok_or(WalkProblem::Malformed)?;
        let valid = if let Some(id) = p.strip_prefix('_') {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        } else {
            p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
        };
        if !valid {
            return Err(WalkProblem::Malformed);
        }
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_header_formats_require_standard_ipv4_literals() {
        for text in ["010.0.0.1", "1.2.3.256", "1.2.3", "1.2.3.4"] {
            let expected = text.parse::<IpAddr>().ok();
            assert_eq!(parse_xff_entry(text.as_bytes()).ok(), expected);
            assert_eq!(parse_node(text.as_bytes()).ok(), expected);
        }
    }
}
