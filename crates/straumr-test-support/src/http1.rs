//! Whole HTTP/1.1 requests and answers, read from the RFC 9112 and RFC 9110
//! grammar. This module owns its character classes, field errors and framing
//! decisions. The drivers in straumr-test-http1 translate those observations
//! and check that the default limits still match the ones modelled here.

use std::ops::Range;

/// The first grammatical failure in a field line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldError {
    BareLf,
    BareCr,
    ObsFold,
    WhitespaceBeforeColon,
    InvalidHeaderName,
    InvalidHeaderValue,
}

/// A field's name and value.
pub type NameValue = (Vec<u8>, Vec<u8>);

/// What a server connection shows of its input, in order. Offsets are from
/// the start of the input, so a message that ends in the wrong place differs
/// even where the requests around it come out the same.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    /// An accepted request head, from its request line at `start` to `end`.
    Head {
        start: usize,
        method: Vec<u8>,
        target: Vec<u8>,
        http11: bool,
        fields: Vec<NameValue>,
        framing: Framing,
        keep_alive: bool,
        upgrade: bool,
        end: usize,
    },
    /// The body data, also what there is of a body that then fails.
    Body(Vec<u8>),
    /// The trailer fields a recipient may see, if any.
    Trailers(Vec<NameValue>),
    /// The message is complete and ends at this offset.
    End(usize),
    /// The last entry.
    Stop(Stop),
}

/// Why a connection reads no further request, when each is answered with an
/// empty 200, or with a 101 to the first protocol offered that can be named.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// The input breaks a rule.
    Refused,
    /// The input ends inside a message.
    Incomplete,
    /// The input ends between messages, or the last request was the last.
    Closed,
    /// A CONNECT was accepted.
    Tunnel,
    /// The connection changed to this protocol.
    Upgraded(Vec<u8>),
}

/// The body budget both sides use (the default `Limits::max_body`).
pub const MAX_BODY: usize = 1024 * 1024;

/// The field-count budget both sides use (the default
/// `Limits::max_headers`), applied to the header section and the trailer
/// section separately. The byte budgets (8 KiB start line, 16 KiB header
/// section and chunk extensions) are not modelled: callers keep inputs
/// shorter than 8 KiB so they cannot be reached.
pub const MAX_FIELDS: usize = 100;

/// A token character in RFC 9110 section 5.6.2.
pub fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

pub fn is_token(s: &[u8]) -> bool {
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

/// `uri-host [ ":" port ]`; `require_port` for CONNECT's authority-form, whose port has to
/// be a number that a port can have (RFC 9110 section 9.3.6).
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
        Some(p) if !p.iter().all(u8::is_ascii_digit) => false,
        Some(p) => {
            let number = p
                .iter()
                .fold(0u32, |n, b| (n * 10 + u32::from(b - b'0')).min(1 << 16));
            !require_port || (1..1 << 16).contains(&number)
        }
    };
    host_ok && port_ok
}

/// RFC 9110 section 4.2.1: an `http` URI with an empty host is invalid,
/// and a `Host` of `:80` names no host (0.3).
fn host_present(authority: &[u8]) -> bool {
    !authority.is_empty() && authority[0] != b':'
}

pub fn target_ok(method: &[u8], target: &[u8]) -> bool {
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

fn connection_options(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|&b| b == b',')
        .map(trim)
        .filter(|s| !s.is_empty())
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
fn line<'a>(input: &'a [u8], pos: &mut usize) -> Result<&'a [u8], Stop> {
    let rest = &input[*pos..];
    let lf = rest
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(Stop::Incomplete)?;
    let content = rest[..lf].strip_suffix(b"\r").ok_or(Stop::Refused)?;
    *pos += lf + 1;
    Ok(content)
}

/// The elements of a comma-separated list (RFC 9110 section 5.6.1), without
/// the empty ones. A comma in a quoted string is part of its element.
fn list(value: &[u8]) -> Vec<&[u8]> {
    let mut elements = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, &b) in value.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            quoted = !quoted;
        } else if b == b',' && !quoted {
            elements.push(&value[start..i]);
            start = i + 1;
        }
    }
    elements.push(&value[start..]);
    elements
        .into_iter()
        .map(trim)
        .filter(|e| !e.is_empty())
        .collect()
}

/// The section with every obsolete line fold (RFC 9112 section 5.2) replaced:
/// a line that starts with whitespace continues the one before it, and the
/// CR LF between them becomes two spaces, so nothing moves. The first line
/// continues nothing, and what follows the empty line is not the section's.
pub fn unfold(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for line in input.split_inclusive(|&b| b == b'\n') {
        if line == b"\r\n" {
            out.extend_from_slice(&input[out.len()..]);
            break;
        }
        if matches!(line, [b' ' | b'\t', ..]) && out.ends_with(b"\r\n") {
            out.truncate(out.len() - 2);
            out.extend_from_slice(b"  ");
        }
        out.extend_from_slice(line);
    }
    out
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
    Refused { error: FieldError, line: usize },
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
            return refused(FieldError::BareLf);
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
fn field(l: &[u8]) -> Result<FieldRanges, FieldError> {
    if matches!(l, [b' ' | b'\t', ..]) {
        return Err(FieldError::ObsFold);
    }
    let colon = l.iter().position(|&b| b == b':');
    let name = &l[..colon.unwrap_or(l.len())];
    if colon.is_some() && matches!(name, [.., b' ' | b'\t']) {
        return Err(FieldError::WhitespaceBeforeColon);
    }
    let (Some(colon), true) = (colon, is_token(name)) else {
        return Err(if name.contains(&b'\r') {
            FieldError::BareCr
        } else {
            FieldError::InvalidHeaderName
        });
    };
    let rest = &l[colon + 1..];
    let value = trim(rest);
    let bad = value
        .iter()
        .find(|&&b| !(b == b' ' || b == b'\t' || is_vchar_or_obs(b)));
    match bad {
        Some(b'\r') => Err(FieldError::BareCr),
        Some(_) => Err(FieldError::InvalidHeaderValue),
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

/// Every name kept out of trailers (RFC 9110 section 6.5.1): it cannot be sent
/// there, and a connection does not report it. This is written out again, and not taken from
/// the engines, so that a name they lose is missed.
pub const TRAILER_FORBIDDEN: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "proxy-connection",
    "expect",
    "max-forwards",
    "range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
    "authorization",
    "proxy-authorization",
    "www-authenticate",
    "proxy-authenticate",
    "cookie",
    "set-cookie",
    "content-type",
    "content-encoding",
    "content-range",
    "cache-control",
    "expires",
    "date",
    "location",
    "retry-after",
    "vary",
    "age",
];

/// Whether a connection hides a trailer with this name.
pub fn is_dropped_trailer(name: &[u8]) -> bool {
    TRAILER_FORBIDDEN
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    Chunked,
    Length(u64),
}

/// The values of the fields with this name, in order.
fn named<'a>(fields: &'a [NameValue], name: &[u8]) -> Vec<&'a [u8]> {
    fields
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
        .collect()
}

/// The framing a request's fields declare, or `None` if they are refused.
pub fn framing(fields: &[NameValue]) -> Option<Framing> {
    let lengths = named(fields, b"content-length");
    let codings = named(fields, b"transfer-encoding");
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
fn counted_section(input: &[u8], pos: &mut usize) -> Result<Vec<NameValue>, Stop> {
    let input = &input[*pos..];
    match field_section(input) {
        Section::Complete { fields, len } if fields.len() <= MAX_FIELDS => {
            *pos += len;
            Ok(name_values(input, &fields))
        }
        // One field too many is refused without waiting for the rest.
        Section::Incomplete { line }
            if input[..line].iter().filter(|&&b| b == b'\n').count() <= MAX_FIELDS =>
        {
            Err(Stop::Incomplete)
        }
        _ => Err(Stop::Refused),
    }
}

/// Everything a server connection makes of `input` followed by its end.
pub fn reference(input: &[u8]) -> Vec<Seen> {
    let mut seen = Vec::new();
    let mut pos = 0;
    loop {
        if let Err(stop) = exchange(input, &mut pos, &mut seen) {
            seen.push(Seen::Stop(stop));
            return seen;
        }
    }
}

/// The request at `*pos`; moves past it. An error says why there is no
/// request after it.
fn exchange(input: &[u8], pos: &mut usize, seen: &mut Vec<Seen>) -> Result<(), Stop> {
    while input[*pos..].starts_with(b"\r\n") {
        *pos += 2;
    }
    // A CR alone began another empty line, not a request.
    if matches!(input[*pos..], [] | [b'\r']) {
        return Err(Stop::Closed);
    }
    let begin = *pos;
    let start = line(input, pos)?;
    if start.contains(&b'\r') {
        return Err(Stop::Refused);
    }
    // What the start line says is judged with the head complete.
    let fields = counted_section(input, pos)?;
    let head = judge(start, fields, begin..*pos, MAX_BODY as u64).ok_or(Stop::Refused)?;

    let connect = start.starts_with(b"CONNECT ");
    let protocol = head.protocol;
    let (framing, keep_alive) = (head.framing, head.keep_alive);
    seen.push(head.seen);
    let mut data = Vec::new();
    let trailers = body(input, pos, framing, &mut data);
    if !data.is_empty() {
        seen.push(Seen::Body(data));
    }
    let mut trailers = trailers?;
    trailers.retain(|(name, _)| !is_dropped_trailer(name));
    if !trailers.is_empty() {
        seen.push(Seen::Trailers(trailers));
    }
    seen.push(Seen::End(*pos));
    // A connection handed over does not close, whatever the request said.
    match protocol {
        Some(protocol) => Err(Stop::Upgraded(protocol)),
        None if connect => Err(Stop::Tunnel),
        None if !keep_alive => Err(Stop::Closed),
        None => Ok(()),
    }
}

/// An accepted head, and what it means for its connection.
struct Judged {
    seen: Seen,
    framing: Framing,
    keep_alive: bool,
    /// The protocol a 101 to it names.
    protocol: Option<Vec<u8>>,
}

/// The request head that `input` is, from its request line to its empty line, or `None` if
/// it is refused. Its number of fields has no budget here.
pub fn request_head(input: &[u8], max_body: u64) -> Option<Seen> {
    let mut pos = 0;
    let start = line(input, &mut pos).ok()?;
    let section = &input[pos..];
    match field_section(section) {
        Section::Complete { fields, len } if len == section.len() && !start.contains(&b'\r') => {
            let fields = name_values(section, &fields);
            Some(judge(start, fields, 0..input.len(), max_body)?.seen)
        }
        _ => None,
    }
}

/// How the body of a response is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseBody {
    None,
    Chunked,
    Length(u64),
    UntilClose,
}

/// What a client makes of an HTTP/1.1 response by its status and fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseVerdict {
    Refused,
    Read {
        body: ResponseBody,
        then: Then,
    },
    /// It has a `Transfer-Encoding` other than `chunked` alone, which is not modelled.
    Unknown,
}

/// What becomes of the connection after a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Then {
    KeepAlive,
    Close,
    Upgrade,
    Tunnel,
}

/// Judges the answer to a request with `method` (RFC 9112 section 6.3). Framing fields that
/// are wrong are refused also where they have no effect, as after `HEAD`.
pub fn response_verdict(
    method: &[u8],
    status: u16,
    fields: &[NameValue],
    max_body: u64,
) -> ResponseVerdict {
    let connect = method == b"CONNECT";
    // Whatever a tunnel says of its body is ignored (RFC 9110 section 9.3.6).
    if connect && status / 100 == 2 {
        return ResponseVerdict::Read {
            body: ResponseBody::None,
            then: Then::Tunnel,
        };
    }
    let lengths = named(fields, b"content-length");
    let length = match lengths[..] {
        [] => None,
        [one] if !one.is_empty() && one.iter().all(u8::is_ascii_digit) => {
            match std::str::from_utf8(one).ok().and_then(|n| n.parse().ok()) {
                Some(n) => Some(n),
                None => return ResponseVerdict::Refused,
            }
        }
        _ => return ResponseVerdict::Refused,
    };
    let codings = named(fields, b"transfer-encoding");
    let interim_or_empty = status / 100 == 1 || status == 204;
    if !codings.is_empty()
        && (length.is_some()
            || interim_or_empty
            || (status == 304 && !matches!(method, b"GET" | b"HEAD")))
    {
        return ResponseVerdict::Refused;
    }
    let chunked = match codings[..] {
        [] => false,
        [one] if one.eq_ignore_ascii_case(b"chunked") => true,
        _ => return ResponseVerdict::Unknown,
    };
    let body = match length {
        _ if interim_or_empty || status == 304 || method == b"HEAD" => ResponseBody::None,
        _ if chunked => ResponseBody::Chunked,
        None => ResponseBody::UntilClose,
        Some(n) if n > max_body => return ResponseVerdict::Refused,
        Some(0) => ResponseBody::None,
        Some(n) => ResponseBody::Length(n),
    };
    let closes = |name: &[u8]| {
        let mut options = named(fields, name).into_iter().flat_map(connection_options);
        options.any(|option| option.eq_ignore_ascii_case(b"close"))
    };
    let close = closes(b"connection")
        || (connect && closes(b"proxy-connection"))
        || body == ResponseBody::UntilClose;
    ResponseVerdict::Read {
        body,
        then: match status {
            101 => Then::Upgrade,
            _ if close => Then::Close,
            _ => Then::KeepAlive,
        },
    }
}

/// Judges a complete head by its start line and fields: `None` refuses it.
fn judge(start: &[u8], fields: Vec<NameValue>, at: Range<usize>, max_body: u64) -> Option<Judged> {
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
    let hosts = named(&fields, b"host");
    if hosts.len() > 1 || (http11 && hosts.is_empty()) {
        return None;
    }
    if let Some(h) = hosts.first() {
        // An empty Host is allowed (a target without an authority).
        if !(h.is_empty() || (host_present(h) && authority_ok(h, false))) {
            return None;
        }
    }
    let framing = framing(&fields)?;
    if matches!(*method, b"CONNECT" | b"TRACE") && framing != Framing::Length(0) {
        return None;
    }
    match framing {
        Framing::Chunked if !http11 => return None,
        // The head already declares too much.
        Framing::Length(n) if n > max_body => return None,
        _ => {}
    }

    let elements =
        |name: &[u8]| -> Vec<&[u8]> { named(&fields, name).into_iter().flat_map(list).collect() };
    let options: Vec<_> = named(&fields, b"connection")
        .into_iter()
        .flat_map(connection_options)
        .collect();
    let option = |name: &[u8]| options.iter().any(|o| o.eq_ignore_ascii_case(name));
    // RFC 9112 section 9.3.
    let keep_alive = !option(b"close") && (http11 || option(b"keep-alive"));
    // RFC 9110 section 7.8. An offer of h2c is none (RFC 9113 section 3.1).
    // protocol = token [ "/" token ]
    let protocol = elements(b"upgrade")
        .into_iter()
        .find(|o| {
            let name = o.split(|&b| b == b'/').next().unwrap_or(&[]);
            !name.eq_ignore_ascii_case(b"h2c") && o.splitn(2, |&b| b == b'/').all(is_token)
        })
        .filter(|_| http11 && option(b"upgrade"))
        .map(<[u8]>::to_vec);
    let upgrade = protocol.is_some();
    Some(Judged {
        framing,
        keep_alive,
        protocol,
        seen: Seen::Head {
            method: method.to_vec(),
            target: target.to_vec(),
            http11,
            framing,
            keep_alive,
            upgrade,
            start: at.start,
            end: at.end,
            fields,
        },
    })
}

/// Reads the body at `*pos` into `data`, as much of it as there is, and
/// returns its trailer section.
fn body(
    input: &[u8],
    pos: &mut usize,
    framing: Framing,
    data: &mut Vec<u8>,
) -> Result<Vec<NameValue>, Stop> {
    let mut take = |pos: &mut usize, size: usize| {
        let there = size.min(input.len() - *pos);
        data.extend_from_slice(&input[*pos..*pos + there]);
        *pos += there;
        if there < size {
            Err(Stop::Incomplete)
        } else {
            Ok(())
        }
    };
    if let Framing::Length(n) = framing {
        // At most MAX_BODY.
        take(pos, usize::try_from(n).map_err(|_| Stop::Refused)?)?;
        return Ok(Vec::new());
    }
    let mut left = MAX_BODY;
    loop {
        let size = chunk_size(line(input, pos)?).ok_or(Stop::Refused)?;
        if size == 0 {
            return counted_section(input, pos);
        }
        let size = usize::try_from(size).map_err(|_| Stop::Refused)?;
        left = left.checked_sub(size).ok_or(Stop::Refused)?;
        take(pos, size)?;
        match input[*pos..] {
            [b'\r', b'\n', ..] => *pos += 2,
            [] | [b'\r'] => return Err(Stop::Incomplete),
            _ => return Err(Stop::Refused),
        }
    }
}

/// A final answer, including any body prefix received before EOF.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub fields: Vec<NameValue>,
    pub framing: ResponseBody,
    pub closes: bool,
    pub data: Vec<u8>,
    pub trailers: Vec<NameValue>,
    pub complete: bool,
    pub consumed: usize,
}

/// Read the first answer, skipping interim heads. An incomplete head has
/// no answer yet. An incomplete body belongs to the final head already read.
pub fn answer(input: &[u8], method: &[u8], offered: Option<&[u8]>) -> Result<Answer, Stop> {
    let mut pos = 0;
    loop {
        let start = line(input, &mut pos)?;
        let [version @ .., b' ', a, b, c, b' '] = start.get(..13).ok_or(Stop::Refused)? else {
            return Err(Stop::Refused);
        };
        if !matches!(version, b"HTTP/1.1" | b"HTTP/1.0")
            || !start[13..]
                .iter()
                .all(|&b| is_vchar_or_obs(b) || matches!(b, b' ' | b'\t'))
            || ![*a, *b, *c].iter().all(u8::is_ascii_digit)
        {
            return Err(Stop::Refused);
        }
        let status = [a, b, c]
            .into_iter()
            .fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
        if status < 100 {
            return Err(Stop::Refused);
        }
        let fields = counted_section(input, &mut pos)?;
        let ResponseVerdict::Read {
            body: framing,
            then,
        } = response_verdict(method, status, &fields, MAX_BODY as u64)
        else {
            return Err(Stop::Refused);
        };
        if status < 200 && status != 101 {
            continue;
        }
        let option = |name: &[u8]| {
            named(&fields, b"connection")
                .into_iter()
                .flat_map(connection_options)
                .any(|v| v.eq_ignore_ascii_case(name))
        };
        if then == Then::Upgrade
            && (!option(b"upgrade")
                || named(&fields, b"upgrade").as_slice() != [offered.ok_or(Stop::Refused)?])
        {
            return Err(Stop::Refused);
        }
        let closes = then == Then::Close || (version == b"HTTP/1.0" && !option(b"keep-alive"));
        let mut data = Vec::new();
        let result = match framing {
            ResponseBody::None => Ok(Vec::new()),
            ResponseBody::Length(n) => body(input, &mut pos, Framing::Length(n), &mut data),
            ResponseBody::Chunked => body(input, &mut pos, Framing::Chunked, &mut data),
            ResponseBody::UntilClose => {
                data.extend_from_slice(&input[pos..]);
                pos = input.len();
                Ok(Vec::new())
            }
        };
        let complete = result.is_ok();
        let trailers = match result {
            Ok(fields) => fields
                .into_iter()
                .filter(|(name, _)| !is_dropped_trailer(name))
                .collect(),
            Err(Stop::Incomplete) => {
                pos = input.len();
                Vec::new()
            }
            Err(other) => return Err(other),
        };
        return Ok(Answer {
            status,
            fields,
            framing,
            closes,
            data,
            trailers,
            complete,
            consumed: pos,
        });
    }
}
