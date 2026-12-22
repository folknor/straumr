//! An independent reference parser for one request, written straight from
//! the RFC 9112 / RFC 9110 ABNF with no incremental state and its own
//! character classes. The differential property tests
//! (`tests/prop_reference.rs`) and the `field_section`, `reference_diff` and
//! `chunk_line` fuzz targets (`devtools/fuzz`) all use this one file, so they
//! test one contract; it must follow the crate when the crate's rules change.

use std::ops::Range;

use straumr_http_core::{Limits, PeerError, Version};

use super::{Ev, Opts, drive_server_opts};

/// A field's name and value.
pub type NameValue = (Vec<u8>, Vec<u8>);

/// A request as the reference reads it, once its head is accepted.
#[derive(Debug, PartialEq, Eq)]
pub struct RefRequest {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub http11: bool,
    pub fields: Vec<NameValue>,
    /// `None` when the body is refused or incomplete.
    pub body: Option<RefBody>,
}

/// A complete body, with the trailer fields a recipient may see.
#[derive(Debug, PartialEq, Eq)]
pub struct RefBody {
    pub data: Vec<u8>,
    pub trailers: Vec<NameValue>,
}

/// The body budget both sides use (the default `Limits::max_body`).
pub const MAX_BODY: usize = 1 << 20;

/// The field-count budget both sides use (the default
/// `Limits::max_headers`), applied to the header section and the trailer
/// section separately. The byte budgets (8 KiB start line, 16 KiB header
/// section and chunk extensions) are not modelled: callers keep inputs
/// shorter than 8 KiB so they cannot be reached.
pub const MAX_FIELDS: usize = 100;

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().copied().all(is_tchar)
}

fn is_vchar_or_obs(b: u8) -> bool {
    (0x21..=0x7e).contains(&b) || b >= 0x80
}

fn is_pchar_like(b: u8) -> bool {
    // unreserved / sub-delims / ":" / "@" / "/" / "?"
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&b)
}

/// Every `%` followed by two hex digits; other bytes from `allowed`.
fn pct_ok(s: &[u8], allowed: impl Fn(u8) -> bool) -> bool {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            if !(s.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && s.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
            {
                return false;
            }
            i += 3;
        } else if allowed(s[i]) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// `reg-name = *( unreserved / pct-encoded / sub-delims )`.
fn reg_name_ok(s: &[u8]) -> bool {
    pct_ok(s, |b| {
        b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b)
    })
}

/// `dec-octet`, alternative by alternative.
fn dec_octet_ok(s: &[u8]) -> bool {
    matches!(
        s,
        [b'0'..=b'9']
            | [b'1'..=b'9', b'0'..=b'9']
            | [b'1', b'0'..=b'9', b'0'..=b'9']
            | [b'2', b'0'..=b'4', b'0'..=b'9']
            | [b'2', b'5', b'0'..=b'5']
    )
}

/// How many 16-bit pieces a run of `h16 ":" ... h16` holds (none when it is
/// empty). With `ls32_last` the last two may be an `IPv4address`.
fn ipv6_pieces(s: &[u8], ls32_last: bool) -> Option<usize> {
    if s.is_empty() {
        return Some(0);
    }
    let parts: Vec<&[u8]> = s.split(|&b| b == b':').collect();
    let mut pieces = 0;
    for (i, part) in parts.iter().enumerate() {
        let octets: Vec<&[u8]> = part.split(|&b| b == b'.').collect();
        if (1..=4).contains(&part.len()) && part.iter().all(u8::is_ascii_hexdigit) {
            pieces += 1;
        } else if ls32_last
            && i + 1 == parts.len()
            && octets.len() == 4
            && octets.iter().all(|o| dec_octet_ok(o))
        {
            pieces += 2;
        } else {
            return None;
        }
    }
    Some(pieces)
}

/// `IPv6address / IPvFuture` (RFC 3986 section 3.2.2). The nine `IPv6address`
/// alternatives say: eight pieces, or two runs around one `::` that stands
/// for at least one piece.
pub fn ip_literal_ok(inner: &[u8]) -> bool {
    if let [b'v' | b'V', rest @ ..] = inner {
        let mut parts = rest.splitn(2, |&b| b == b'.');
        let (version, address) = (parts.next().unwrap_or(&[]), parts.next().unwrap_or(&[]));
        return !version.is_empty()
            && version.iter().all(u8::is_ascii_hexdigit)
            && !address.is_empty()
            && address
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&b));
    }
    ipv6_pieces(inner, true) == Some(8)
        || inner.windows(2).enumerate().any(|(i, w)| {
            w == b"::"
                && matches!(
                    (ipv6_pieces(&inner[..i], false), ipv6_pieces(&inner[i + 2..], true)),
                    (Some(left), Some(right)) if left + right <= 7
                )
        })
}

/// `uri-host [ ":" port ]`; `require_port` for CONNECT's authority-form.
fn authority_ok(s: &[u8], require_port: bool) -> bool {
    let (host_ok, port) = if s.first() == Some(&b'[') {
        let Some(close) = s.iter().position(|&b| b == b']') else {
            return false;
        };
        let rest = &s[close + 1..];
        let port = match rest {
            [] => None,
            [b':', p @ ..] => Some(p),
            _ => return false,
        };
        (ip_literal_ok(&s[1..close]), port)
    } else {
        match s.iter().rposition(|&b| b == b':') {
            Some(c) => (reg_name_ok(&s[..c]), Some(&s[c + 1..])),
            None => (reg_name_ok(s), None),
        }
    };
    let port_ok = match port {
        None => !require_port,
        Some(p) => p.iter().all(u8::is_ascii_digit) && !(require_port && p.is_empty()),
    };
    host_ok && port_ok
}

/// RFC 9110 section 4.2.1: an `http` URI with an empty host is invalid,
/// and a `Host` of `:80` names no host (0.3).
fn host_present(authority: &[u8]) -> bool {
    !authority.is_empty() && authority[0] != b':'
}

fn target_ok(method: &[u8], target: &[u8]) -> bool {
    match target {
        [] => false,
        [b'*'] => method == b"OPTIONS",
        [b'/', ..] => method != b"CONNECT" && pct_ok(target, is_pchar_like),
        _ if method == b"CONNECT" => host_present(target) && authority_ok(target, true),
        _ => {
            // absolute-form, hierarchical with an authority:
            // scheme "://" authority path-abempty [ "?" query ]
            let Some(colon) = target.iter().position(|&b| b == b':') else {
                return false;
            };
            let scheme = &target[..colon];
            let Some(rest) = target[colon + 1..].strip_prefix(b"//") else {
                return false;
            };
            let end = rest
                .iter()
                .position(|&b| b == b'/' || b == b'?')
                .unwrap_or(rest.len());
            let (authority, tail) = rest.split_at(end);
            scheme.first().is_some_and(u8::is_ascii_alphabetic)
                && scheme
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
                // userinfo ('@') is not a reg-name character, so
                // authority_ok refuses it as RFC 9110 section 4.2.4 asks.
                && host_present(authority)
                && authority_ok(authority, false)
                && pct_ok(tail, is_pchar_like)
        }
    }
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// Reads one CRLF line starting at `*pos`.
fn line<'a>(input: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let rest = &input[*pos..];
    let lf = rest.iter().position(|&b| b == b'\n')?;
    let with_cr = &rest[..lf];
    let content = with_cr.strip_suffix(b"\r")?;
    *pos += lf + 1;
    Some(content)
}

/// Where a field's name and value are in the section.
pub type FieldRanges = (Range<usize>, Range<usize>);

/// What a field section is: field lines, then an empty line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Section {
    /// The fields, and the section's length with its empty line.
    Complete {
        fields: Vec<FieldRanges>,
        len: usize,
    },
    /// The line at `line` breaks a rule; `error` is the first it breaks.
    Refused { error: PeerError, line: usize },
    /// The input ends in the line at `line`.
    Incomplete { line: usize },
}

/// Reads the field section at the start of `input` (no budgets).
pub fn field_section(input: &[u8]) -> Section {
    let mut fields = Vec::new();
    let mut start = 0;
    loop {
        let Some(lf) = input[start..].iter().position(|&b| b == b'\n') else {
            return Section::Incomplete { line: start };
        };
        let refused = |error| Section::Refused { error, line: start };
        let Some(l) = input[start..start + lf].strip_suffix(b"\r") else {
            return refused(PeerError::BareLf);
        };
        if l.is_empty() {
            return Section::Complete {
                fields,
                len: start + 2,
            };
        }
        match field(l) {
            Err(error) => return refused(error),
            Ok((name, value)) => fields.push((
                start + name.start..start + name.end,
                start + value.start..start + value.end,
            )),
        }
        start += lf + 1;
    }
}

/// One field line without its CRLF.
fn field(l: &[u8]) -> Result<FieldRanges, PeerError> {
    if matches!(l, [b' ' | b'\t', ..]) {
        return Err(PeerError::ObsFold);
    }
    let colon = l.iter().position(|&b| b == b':');
    let name = &l[..colon.unwrap_or(l.len())];
    if colon.is_some() && matches!(name, [.., b' ' | b'\t']) {
        return Err(PeerError::WhitespaceBeforeColon);
    }
    let (Some(colon), true) = (colon, is_token(name)) else {
        return Err(if name.contains(&b'\r') {
            PeerError::BareCr
        } else {
            PeerError::InvalidHeaderName
        });
    };
    let rest = &l[colon + 1..];
    let value = trim(rest);
    let bad = value
        .iter()
        .find(|&&b| !(b == b' ' || b == b'\t' || is_vchar_or_obs(b)));
    match bad {
        Some(b'\r') => Err(PeerError::BareCr),
        Some(_) => Err(PeerError::InvalidHeaderValue),
        None => {
            let start = colon + 1 + ws_len(rest);
            Ok((0..colon, start..start + value.len()))
        }
    }
}

/// The fields of a section, copied out.
pub fn name_values(input: &[u8], fields: &[FieldRanges]) -> Vec<NameValue> {
    fields
        .iter()
        .map(|(n, v)| (input[n.clone()].to_vec(), input[v.clone()].to_vec()))
        .collect()
}

/// Whether a connection hides a trailer with this name (RFC 9110 section
/// 6.5.1: framing and routing).
pub fn is_dropped_trailer(name: &[u8]) -> bool {
    [&b"content-length"[..], b"transfer-encoding", b"host"]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
}

fn ws_len(s: &[u8]) -> usize {
    s.iter().take_while(|&&b| b == b' ' || b == b'\t').count()
}

/// One chunk-size line (without its CRLF): the size, if the line is valid.
///
/// `chunk-size [ chunk-ext ]`, `chunk-ext = *( BWS ";" BWS name
/// [ BWS "=" BWS ( token / quoted-string ) ] )`, at most 16 hex digits.
pub fn chunk_size(l: &[u8]) -> Option<u64> {
    let digits = l.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if digits == 0 || digits > 16 {
        return None;
    }
    let size = u64::from_str_radix(std::str::from_utf8(&l[..digits]).ok()?, 16).ok()?;
    let mut rest = &l[digits..];
    while !rest.is_empty() {
        rest = rest[ws_len(rest)..].strip_prefix(b";")?;
        rest = &rest[ws_len(rest)..];
        let name = rest.iter().take_while(|&&b| is_tchar(b)).count();
        if name == 0 {
            return None;
        }
        rest = &rest[name..];
        let ws = ws_len(rest);
        if rest.get(ws) == Some(&b'=') {
            rest = &rest[ws + 1..];
            rest = &rest[ws_len(rest)..];
            if rest.first() == Some(&b'"') {
                let mut i = 1;
                loop {
                    match rest.get(i)? {
                        b'"' => break,
                        b'\\' => {
                            let next = *rest.get(i + 1)?;
                            if !(next == b'\t' || next == b' ' || is_vchar_or_obs(next)) {
                                return None;
                            }
                            i += 2;
                        }
                        &b if b == b'\t'
                            || b == b' '
                            || b == 0x21
                            || (0x23..=0x5b).contains(&b)
                            || (0x5d..=0x7e).contains(&b)
                            || b >= 0x80 =>
                        {
                            i += 1;
                        }
                        _ => return None,
                    }
                }
                rest = &rest[i + 1..];
            } else {
                let tok = rest.iter().take_while(|&&b| is_tchar(b)).count();
                if tok == 0 {
                    return None;
                }
                rest = &rest[tok..];
            }
        }
        // Trailing whitespace must introduce another extension.
        let ws = ws_len(rest);
        if ws == rest.len() && ws > 0 {
            return None;
        }
    }
    Some(size)
}

/// How a request's body is delimited.
pub enum Framing {
    Chunked,
    Length(u64),
}

/// The framing a request's fields declare, or `None` if they are refused.
pub fn framing(fields: &[NameValue]) -> Option<Framing> {
    let named = |n: &[u8]| -> Vec<&[u8]> {
        fields
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_slice())
            .collect()
    };
    let lengths = named(b"content-length");
    let codings = named(b"transfer-encoding");
    match (codings.as_slice(), lengths.as_slice()) {
        ([], []) => Some(Framing::Length(0)),
        ([], [one]) if !one.is_empty() && one.iter().all(u8::is_ascii_digit) => {
            let n = std::str::from_utf8(one).ok()?.parse().ok()?;
            Some(Framing::Length(n))
        }
        // Stricter than the RFC's list rule: one field, no empty elements.
        ([one], []) if one.eq_ignore_ascii_case(b"chunked") => Some(Framing::Chunked),
        _ => None,
    }
}

/// The field section at `*pos`, within the count budget; moves past it.
fn counted_section(input: &[u8], pos: &mut usize) -> Option<Vec<NameValue>> {
    match field_section(&input[*pos..]) {
        Section::Complete { fields, len } if fields.len() <= MAX_FIELDS => {
            let fields = name_values(&input[*pos..], &fields);
            *pos += len;
            Some(fields)
        }
        _ => None,
    }
}

/// The reference reading of the first request in `input`, or `None` if its
/// head is refused or incomplete.
pub fn reference(input: &[u8]) -> Option<RefRequest> {
    let mut pos = 0;
    while input[pos..].starts_with(b"\r\n") {
        pos += 2;
    }
    let start = line(input, &mut pos)?;
    let parts: Vec<&[u8]> = start.split(|&b| b == b' ').collect();
    let [method, target, version] = parts.as_slice() else {
        return None;
    };
    if !is_token(method) || !target_ok(method, target) {
        return None;
    }
    let http11 = match *version {
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'0'] => false,
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', d] if d.is_ascii_digit() => true,
        _ => return None,
    };
    let fields = counted_section(input, &mut pos)?;

    let named = |n: &str| -> Vec<&Vec<u8>> {
        fields
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(n.as_bytes()))
            .map(|(_, v)| v)
            .collect()
    };
    let hosts = named("host");
    if hosts.len() > 1 || (http11 && hosts.is_empty()) {
        return None;
    }
    if let Some(h) = hosts.first() {
        // An empty Host is allowed (a target without an authority).
        if !(h.is_empty() || (host_present(h) && authority_ok(h, false))) {
            return None;
        }
    }
    let body = match framing(&fields)? {
        Framing::Chunked if http11 => chunked_body(&input[pos..]),
        Framing::Chunked => return None,
        // The head already declares too much.
        Framing::Length(n) if n > MAX_BODY as u64 => return None,
        Framing::Length(n) => usize::try_from(n)
            .ok()
            .and_then(|n| input.get(pos..pos + n))
            .map(|data| RefBody {
                data: data.to_vec(),
                trailers: Vec::new(),
            }),
    };
    Some(RefRequest {
        method: method.to_vec(),
        target: target.to_vec(),
        http11,
        fields,
        body,
    })
}

/// A chunked body with its trailer section, or `None` if it is refused or
/// incomplete.
fn chunked_body(input: &[u8]) -> Option<RefBody> {
    let mut pos = 0;
    let mut data = Vec::new();
    loop {
        let size = usize::try_from(chunk_size(line(input, &mut pos)?)?).ok()?;
        if size == 0 {
            break;
        }
        if size > MAX_BODY - data.len() {
            return None;
        }
        data.extend_from_slice(input.get(pos..pos + size)?);
        pos += size;
        if input.get(pos..pos + 2)? != b"\r\n" {
            return None;
        }
        pos += 2;
    }
    let mut trailers = counted_section(input, &mut pos)?;
    trailers.retain(|(name, _)| !is_dropped_trailer(name));
    Some(RefBody { data, trailers })
}

fn bytes_of(headers: Vec<(String, Vec<u8>)>) -> Vec<NameValue> {
    headers
        .into_iter()
        .map(|(n, v)| (n.into_bytes(), v))
        .collect()
}

/// The crate's reading of the first request, fed whole with the default
/// limits: `None` if its head was refused or incomplete.
pub fn crate_first(input: &[u8]) -> Option<RefRequest> {
    let opts = Opts {
        report_trailers: true,
        report_informational: false,
    };
    let mut events = drive_server_opts(&[input], Limits::new(), opts).into_iter();
    let Some(Ev::Head {
        method,
        target,
        version,
        headers,
        ..
    }) = events.next()
    else {
        return None;
    };
    let (mut data, mut trailers) = (Vec::new(), Vec::new());
    let body = loop {
        match events.next() {
            Some(Ev::Body(b)) => data.extend_from_slice(&b),
            Some(Ev::Trailers(t)) => trailers = bytes_of(t),
            Some(Ev::End) => break Some(RefBody { data, trailers }),
            _ => break None,
        }
    };
    Some(RefRequest {
        method: method.into_bytes(),
        target: target.into_bytes(),
        http11: version == Version::Http11,
        fields: bytes_of(headers),
        body,
    })
}
