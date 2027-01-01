//! The RFC 9110 field grammar the engines use, for code beside them that
//! reads or builds HTTP text (routers, upgrade handshakes, multipart
//! headers) and must agree with the parser byte for byte.
//!
//! [`Authority`] and [`Origin`] additionally require a host that nobody reads as another
//! one, and a [`WebAuthority`] one that can be opened. A [`TunnelAuthority`] has its port as well.

mod authority;
pub use authority::{
    Authority, AuthorityIssue, Host, HostPort, Loopback, Origin, OriginForm, PathAndQuery,
    RequestPath, TunnelAuthority, WebAuthority,
};

mod class;
pub(crate) use class::is_qdtext;
pub use class::{hex_value, is_tchar};
use class::{is_host_char, is_target_char};

#[cfg(feature = "h2")]
pub(crate) mod structured;

use crate::{error::HttpRule, memchr::find_byte};
use std::net::Ipv6Addr;

/// Whether `scheme` is the name of a URI scheme, without its colon (RFC 3986
/// section 3.1).
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_scheme;
///
/// assert!(is_scheme(b"wss"));
/// assert!(is_scheme(b"a+b-c.1"));
/// assert!(!is_scheme(b"1a"));
/// assert!(!is_scheme(b"a!"));
/// assert!(!is_scheme(b""));
/// ```
#[must_use]
pub fn is_scheme(scheme: &[u8]) -> bool {
    scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Whether every byte of `s` may appear in a field value:
/// `field-vchar / SP / HTAB / obs-text` (RFC 9110 section 5.5). Leading and
/// trailing whitespace is not checked here; trim it first.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_field_value;
///
/// assert!(is_field_value(b"text/html; q=0.9\tx"));
/// assert!(is_field_value(b"caf\xc3\xa9"));
/// assert!(!is_field_value(b"a\rb"));
/// assert!(!is_field_value(b"a\x7f"));
/// ```
#[inline]
#[must_use]
pub fn is_field_value(s: &[u8]) -> bool {
    check_field_value(s).is_ok()
}

/// The length of the run of printable ASCII (`0x20` to `0x7e`) at the start
/// of `s`, eight bytes at a time: where the first control byte, DEL, or
/// byte of `0x80` and above sits, or `s.len()`.
#[inline]
pub(crate) fn printable_run(s: &[u8]) -> usize {
    let (chunks, rest) = s.as_chunks::<8>();
    let mut base = 0usize;
    for chunk in chunks {
        let w = u64::from_le_bytes(*chunk);
        // The masks of the SWAR field-value check: below 0x20, DEL, high
        // bit. A marker can be false only above a true one, so the lowest is
        // exact.
        let low = w.wrapping_sub(0x2020_2020_2020_2020) & !w & 0x8080_8080_8080_8080;
        let del = {
            let x = w ^ 0x7f7f_7f7f_7f7f_7f7f;
            x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
        };
        let marks = low | del | (w & 0x8080_8080_8080_8080);
        if marks != 0 {
            return base + (marks.trailing_zeros() / 8) as usize;
        }
        base += 8;
    }
    base + rest
        .iter()
        .position(|b| !(0x20..0x7f).contains(b))
        .unwrap_or(rest.len())
}

/// The length of the run of field text (`field-vchar / SP / HTAB /
/// obs-text`, RFC 9110 section 5.5) at the start of `s`: where the first
/// byte no field value may hold sits, or `s.len()`. Printable ASCII goes
/// eight bytes at a time; tabs and obs-text take the byte loop.
#[inline]
pub(crate) fn field_text_run(s: &[u8]) -> usize {
    let printable = printable_run(s);
    printable
        + s[printable..]
            .iter()
            .take_while(|&&b| class::is_field_text(b))
            .count()
}

/// A supplied value must already be trimmed, even when it is all whitespace.
#[inline]
pub(crate) fn check_trimmed_value(value: &[u8]) -> Result<(), FieldSyntax> {
    if trim_ows(value).len() != value.len() {
        return Err(FieldSyntax::InvalidHeaderValue);
    }
    check_field_value(value)
}

/// Validates a field value (already trimmed of OWS).
#[inline]
pub(crate) fn check_field_value(value: &[u8]) -> Result<(), FieldSyntax> {
    match value.get(field_text_run(value)) {
        None => Ok(()),
        Some(&b) => Err(field_value_error(b)),
    }
}

/// Why a field value with `first`, its first byte that is not field text,
/// is refused.
///
/// A CR is reported as [`FieldSyntax::BareCr`] because that is the smuggling
/// vector it represents; every other control byte is
/// [`FieldSyntax::InvalidHeaderValue`].
#[cold]
pub(crate) fn field_value_error(first: u8) -> FieldSyntax {
    if first == b'\r' {
        FieldSyntax::BareCr
    } else {
        FieldSyntax::InvalidHeaderValue
    }
}

/// Validates a reason phrase: `*( HTAB / SP / VCHAR / obs-text )`.
#[inline]
pub(crate) fn is_reason(s: &[u8]) -> bool {
    s.iter().copied().all(class::is_field_text)
}

/// Whether `s` holds only the characters a request target may: RFC 3986
/// `unreserved / sub-delims / ":" / "@" / "/" / "?"`, and `%` only as the
/// start of a `%XX` triple.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_target_chars;
///
/// assert!(is_target_chars(b"/a/b?c=d&e=%20"));
/// assert!(!is_target_chars(b"/a%zz"));
/// assert!(!is_target_chars(b"/a#frag"));
/// ```
#[inline]
#[must_use]
pub fn is_target_chars(s: &[u8]) -> bool {
    check_target_chars(s).is_ok()
}

/// The first invalid component of a request target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetIssue {
    /// A byte outside the target grammar.
    Character,
    /// A percent sign without two hex digits.
    Escape,
}

/// Check the request target, preserving the reason for a rejection.
#[inline]
pub fn check_target_chars(s: &[u8]) -> Result<(), TargetIssue> {
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if !is_target_char(b) {
            return Err(TargetIssue::Character);
        }
        if b == b'%' {
            match (s.get(i + 1), s.get(i + 2)) {
                (Some(&h1), Some(&h2)) if class::is_hexdig(h1) && class::is_hexdig(h2) => i += 3,
                _ => return Err(TargetIssue::Escape),
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Whether `s` is a `Host` field value as the server accepts it:
/// `uri-host [ ":" port ]` (RFC 9110 section 7.2), or empty. An IP literal
/// is an IPv6 address without a zone or an `IPvFuture`.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_host_value;
///
/// assert!(is_host_value(b"example.com:8080"));
/// assert!(is_host_value(b"[::1]:80"));
/// assert!(!is_host_value(b":80"));
/// assert!(!is_host_value(b"[fe80::1%25eth0]"));
/// ```
#[inline]
#[must_use]
pub fn is_host_value(s: &[u8]) -> bool {
    wire_authority(s).is_some()
}

/// Split the wire grammar once. The port can be absent, empty, or a digit
/// string too large for an endpoint. Only the concrete parser narrows it.
pub(crate) fn wire_authority(s: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let (host, port) = authority_parts(s)?;
    port.is_none_or(|digits| digits.iter().all(u8::is_ascii_digit))
        .then_some((host, port))
}

/// Whether `s` can be the target of a `CONNECT`: of the same grammar, with a port from 1 to
/// 65535. RFC 9110 section 9.3.6 has a server refuse an empty or invalid one. Zeros in front do
/// not change a number.
pub(crate) fn is_tunnel_target(s: &[u8]) -> bool {
    wire_authority(s)
        .and_then(|(_, port)| std::str::from_utf8(port?).ok()?.parse::<u16>().ok())
        .is_some_and(|port| port != 0)
}

fn authority_parts(s: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let (host, rest) = if s.first() == Some(&b'[') {
        let close = s.iter().position(|&b| b == b']')?;
        if !is_ip_literal(&s[1..close]) {
            return None;
        }
        s.split_at(close + 1)
    } else {
        let (host, rest) = s.split_at(s.iter().position(|&b| b == b':').unwrap_or(s.len()));
        if (!s.is_empty() && host.is_empty())
            || !host_pct_ok(host)
            || !host.iter().all(|&b| b == b'%' || is_host_char(b))
        {
            return None;
        }
        (host, rest)
    };
    let port = match rest {
        [] => None,
        [b':', digits @ ..] => Some(digits),
        _ => return None,
    };
    Some((host, port))
}

/// What RFC 3986 section 3.2.2 allows between the brackets of an
/// `IP-literal`: `IPv6address / IPvFuture`.
///
/// The standard library's IPv6 grammar is the RFC's, zone identifiers
/// excluded; `tests/prop_reference.rs` holds it to a matcher written from the ABNF.
fn is_ip_literal(inner: &[u8]) -> bool {
    if let [b'v' | b'V', future @ ..] = inner {
        // "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
        let Some(dot) = find_byte(b'.', future) else {
            return false;
        };
        let (version, address) = (&future[..dot], &future[dot + 1..]);
        return !version.is_empty()
            && version.iter().all(|&b| class::is_hexdig(b))
            && !address.is_empty()
            && address.iter().all(|&b| b == b':' || is_host_char(b));
    }
    std::str::from_utf8(inner).is_ok_and(|s| s.parse::<Ipv6Addr>().is_ok())
}

/// Whether every `%` in `host` starts a `%XX` triple.
fn host_pct_ok(host: &[u8]) -> bool {
    let mut i = 0;
    while let Some(off) = host.get(i..).and_then(|rest| find_byte(b'%', rest)) {
        let at = i + off;
        match (host.get(at + 1), host.get(at + 2)) {
            (Some(&h1), Some(&h2)) if class::is_hexdig(h1) && class::is_hexdig(h2) => i = at + 3,
            _ => return false,
        }
    }
    true
}

/// Whether `s` is an upgrade protocol: `protocol-name ["/" protocol-version]`,
/// both tokens (RFC 9110 section 7.8).
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_protocol;
///
/// assert!(is_protocol(b"websocket"));
/// assert!(is_protocol(b"foo/2"));
/// assert!(!is_protocol(b"a/b/c"));
/// assert!(!is_protocol(b"foo/"));
/// ```
#[inline]
#[must_use]
pub fn is_protocol(s: &[u8]) -> bool {
    match find_byte(b'/', s) {
        Some(i) => is_token(&s[..i]) && is_token(&s[i + 1..]),
        None => is_token(s),
    }
}

/// Record a single decimal length, rejecting even identical duplicates.
pub(crate) fn add_content_length(
    slot: &mut Option<u64>,
    value: &[u8],
) -> Result<(), crate::HttpRule> {
    if slot.is_some() {
        return Err(crate::HttpRule::DuplicateContentLength);
    }
    *slot = Some(parse_decimal(value).ok_or(crate::HttpRule::InvalidContentLength)?);
    Ok(())
}

/// Parses `1*DIGIT` into a `u64`, refusing signs, spaces, and overflow.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::parse_decimal;
///
/// assert_eq!(parse_decimal(b"18446744073709551615"), Some(u64::MAX));
/// assert_eq!(parse_decimal(b"18446744073709551616"), None);
/// assert_eq!(parse_decimal(b"+1"), None);
/// ```
#[inline]
#[must_use]
pub fn parse_decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    s.iter().try_fold(0u64, |n, &b| {
        if !b.is_ascii_digit() {
            return None;
        }
        n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

/// The elements of a `#rule` list value (RFC 9110 section 5.6.1), trimmed of
/// OWS, empty ones skipped. A comma inside a quoted string does not end an
/// element.
///
/// Inside quotes a backslash escapes the next byte. An unterminated
/// quote runs to the end of the value. This only splits elements.
/// Callers still validate the grammar of each member.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::list_elements;
///
/// let all: Vec<&[u8]> = list_elements(b"a, b=\"x,y\" ,,c").collect();
/// assert_eq!(all, [&b"a"[..], b"b=\"x,y\"", b"c"]);
/// ```
#[inline]
pub fn list_elements(value: &[u8]) -> ListSplit<'_> {
    ListSplit(list_members(value))
}

/// Connection options are tokens (RFC 9110 section 7.6.1). A stray quote
/// cannot hide a later close directive or a field a proxy must remove.
pub(crate) fn connection_options(value: &[u8]) -> ListSplit<'_> {
    ListSplit(ListMembers {
        rest: Some(value),
        quoted: false,
    })
}

/// Split a comma list, retaining empty members for grammars that forbid them.
/// Commas inside quoted strings are part of the member.
pub fn list_members(value: &[u8]) -> ListMembers<'_> {
    ListMembers {
        rest: Some(value),
        // Almost every list value has no quoted string; those are split
        // with the word-at-a-time comma search instead of the byte walk.
        quoted: find_byte(b'"', value).is_some(),
    }
}

/// Iterator over nonempty list elements.
#[derive(Clone)]
pub struct ListSplit<'a>(ListMembers<'a>);

impl<'a> Iterator for ListSplit<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        self.0.find(|member| !member.is_empty())
    }
}

/// Iterator over all list members.
#[derive(Clone)]
pub struct ListMembers<'a> {
    rest: Option<&'a [u8]>,
    quoted: bool,
}

impl<'a> Iterator for ListMembers<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = self.rest?;
        let end = if self.quoted {
            element_end(rest)
        } else {
            find_byte(b',', rest).unwrap_or(rest.len())
        };
        self.rest = rest.get(end + 1..);
        Some(trim_ows(&rest[..end]))
    }
}

/// The index of the comma that ends the first element of `s` (or `s.len()`),
/// skipping commas inside quoted strings.
fn element_end(s: &[u8]) -> usize {
    let mut i = 0;
    let mut quoted = false;
    while i < s.len() {
        match s[i] {
            b'"' => quoted = !quoted,
            b'\\' if quoted => i += 1,
            b',' if !quoted => return i,
            _ => {}
        }
        i += 1;
    }
    s.len()
}

/// Walks a `Transfer-Encoding` value, handing `each` every coding's name and
/// whether it has parameters. Rejects values outside the grammar below.
///
/// ```text
/// coding *( OWS "," OWS coding )
/// coding = token *( OWS ";" OWS token BWS "=" BWS ( token / quoted-string ) )
/// ```
///
/// The caller supplies the remaining allowance for empty elements.
pub(crate) fn transfer_codings<'a>(
    value: &'a [u8],
    empty: &mut Option<usize>,
    mut each: impl FnMut(&'a [u8], bool),
) -> Result<(), crate::HttpRule> {
    let mut rest = value;
    loop {
        let Some((name, after)) = split_token(rest) else {
            if !matches!(rest, [] | [b',', ..]) {
                return Err(crate::HttpRule::InvalidTransferEncoding);
            }
            let left = empty
                .as_mut()
                .ok_or(crate::HttpRule::InvalidTransferEncoding)?;
            *left = left
                .checked_sub(1)
                .ok_or(crate::HttpRule::OverLimit(crate::OverLimit::EMPTY_CODINGS))?;
            match rest {
                [] => return Ok(()),
                [b',', next @ ..] => {
                    rest = skip_ows(next);
                    continue;
                }
                _ => return Err(crate::HttpRule::InvalidTransferEncoding),
            }
        };
        rest = skip_ows(after);
        let mut params = false;
        while let [b';', param @ ..] = rest {
            let after = split_token(skip_ows(param))
                .and_then(|(_, after)| skip_ows(after).strip_prefix(b"="))
                .and_then(|value| skip_value(skip_ows(value)));
            let Some(after) = after else {
                return Err(crate::HttpRule::InvalidTransferEncoding);
            };
            rest = skip_ows(after);
            params = true;
        }
        each(name, params);
        match rest {
            [] => return Ok(()),
            [b',', next @ ..] => rest = skip_ows(next),
            _ => return Err(crate::HttpRule::InvalidTransferEncoding),
        }
    }
}

/// The token `s` starts with and what follows it, if it starts with one.
fn split_token(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = s.iter().take_while(|&&b| is_tchar(b)).count();
    (n > 0).then(|| s.split_at(n))
}

pub(crate) fn skip_ows(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&b| is_ows(b)).count();
    &s[n..]
}

/// Skips a token or a quoted string, returning what follows it.
pub(crate) fn skip_value(s: &[u8]) -> Option<&[u8]> {
    let [b'"', body @ ..] = s else {
        return split_token(s).map(|(_, after)| after);
    };
    let mut i = 0;
    loop {
        match *body.get(i)? {
            b'"' => return Some(&body[i + 1..]),
            b'\\' => match *body.get(i + 1)? {
                b'\t' | 0x20..=0x7e | 0x80..=0xff => i += 2,
                _ => return None,
            },
            b if is_qdtext(b) => i += 1,
            _ => return None,
        }
    }
}

/// Whether `s` is a token: at least one byte, every one a `tchar`.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_token;
///
/// assert!(is_token(b"GET"));
/// assert!(!is_token(b"GE T"));
/// assert!(!is_token(b""));
/// ```
#[inline]
#[must_use]
pub fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().copied().all(is_tchar)
}

/// Whether `b` is optional whitespace: SP or HTAB, nothing else.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_ows;
///
/// assert!(is_ows(b'\t'));
/// assert!(!is_ows(0x0b));
/// ```
#[inline]
#[must_use]
pub const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// `s` without leading and trailing SP and HTAB. Unlike
/// [`trim_ascii`](slice::trim_ascii) it leaves vertical tab and form feed in
/// place, so that a check after it refuses them.
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::trim_ows;
///
/// assert_eq!(trim_ows(b" \t a b \t"), b"a b");
/// assert_eq!(trim_ows(b"\x0ba\x0c"), b"\x0ba\x0c");
/// ```
#[inline]
#[must_use]
pub fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if is_ows(*first) {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if is_ows(*last) {
            s = rest;
        } else {
            break;
        }
    }
    s
}
/// The `h2c` upgrade token, which is never treated as an upgrade offer
/// (RFC 9113 section 3.1 deprecates it; forwarded blindly by a proxy, it is
/// the h2c smuggling attack).
pub(crate) fn is_h2c(protocol: &[u8]) -> bool {
    let name = protocol
        .iter()
        .position(|&b| b == b'/')
        .map_or(protocol, |i| &protocol[..i]);
    name.eq_ignore_ascii_case(b"h2c")
}

/// Syntax checks shared by a wire scanner, structured fields and builders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FieldSyntax {
    InvalidHeaderName,
    InvalidHeaderValue,
    BareCr,
}
impl From<FieldSyntax> for HttpRule {
    fn from(rule: FieldSyntax) -> Self {
        match rule {
            FieldSyntax::InvalidHeaderName => Self::InvalidHeaderName,
            FieldSyntax::InvalidHeaderValue => Self::InvalidHeaderValue,
            FieldSyntax::BareCr => Self::BareCr,
        }
    }
}
impl From<FieldSyntax> for crate::FieldRule {
    fn from(rule: FieldSyntax) -> Self {
        match rule {
            FieldSyntax::InvalidHeaderName => Self::InvalidHeaderName,
            FieldSyntax::InvalidHeaderValue => Self::InvalidHeaderValue,
            FieldSyntax::BareCr => Self::BareCr,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProtocolRule {
    Invalid,
    Deprecated,
}

impl From<ProtocolRule> for crate::UsageError {
    fn from(rule: ProtocolRule) -> Self {
        match rule {
            ProtocolRule::Invalid => Self::InvalidProtocol,
            ProtocolRule::Deprecated => Self::DeprecatedProtocol,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Protocol<'a>(&'a [u8]);

#[derive(Clone, Copy)]
pub(crate) enum Selection {
    Send,
    Receive,
}

/// A checked product token that outlives its builder.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Offered(Box<str>);
impl Offered {
    pub(crate) fn new(text: &str) -> Result<Self, crate::UsageError> {
        Protocol::parse(text.as_bytes())?;
        Ok(Self(text.into()))
    }
    pub(crate) fn token(&self) -> Protocol<'_> {
        Protocol(self.0.as_bytes())
    }
    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}
impl<'a> Protocol<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, ProtocolRule> {
        if !is_protocol(bytes) {
            Err(ProtocolRule::Invalid)
        } else if is_h2c(bytes) {
            Err(ProtocolRule::Deprecated)
        } else {
            Ok(Self(bytes))
        }
    }

    /// A sender may omit an offered version. A receiver also accepts a
    /// versioned answer to a bare offer. Two explicit versions must agree.
    pub(crate) fn answers(self, offer: Self, direction: Selection) -> bool {
        let split = |bytes: &'a [u8]| {
            let mut parts = bytes.splitn(2, |&b| b == b'/');
            (parts.next().unwrap(), parts.next())
        };
        let (chosen, version) = split(self.0);
        let (name, offered) = split(offer.0);
        chosen.eq_ignore_ascii_case(name)
            && match (version, offered) {
                (None, _) => true,
                (Some(_), None) => !matches!(direction, Selection::Send),
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            }
    }
}

pub(crate) fn is_upgrade_protocol(element: &[u8]) -> bool {
    Protocol::parse(element).is_ok()
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn test_token_classes_match_rfc() {
        for b in 0u8..=255 {
            let expected = b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
            assert_eq!(is_tchar(b), expected, "byte {b:#x}");
        }
        assert!(!is_token(b""));
        assert!(is_token(b"GET"));
        assert!(!is_token(b"GE T"));
    }

    #[test]
    fn test_field_value_rejects_controls_and_reports_cr() {
        assert!(check_field_value(b"text/html; q=0.9\tx").is_ok());
        assert!(check_field_value(b"caf\xc3\xa9 \x80\xff").is_ok());
        assert_eq!(check_field_value(b"a\rb"), Err(FieldSyntax::BareCr));
        assert_eq!(
            check_field_value(b"abcdefgh\x00ijk"),
            Err(FieldSyntax::InvalidHeaderValue)
        );
        assert_eq!(
            check_field_value(b"abcdefghijklmno\x7f"),
            Err(FieldSyntax::InvalidHeaderValue)
        );
        assert_eq!(
            check_field_value(b"abcdefg\nhij"),
            Err(FieldSyntax::InvalidHeaderValue)
        );
    }

    #[test]
    fn test_trim_ows_only_strips_space_and_tab() {
        assert_eq!(trim_ows(b" \t a b \t"), b"a b");
        assert_eq!(trim_ows(b"\x0ba\x0c"), b"\x0ba\x0c");
        assert_eq!(trim_ows(b"   "), b"");
    }

    #[test]
    fn test_target_chars_check_percent_encoding() {
        assert!(is_target_chars(b"/a/b?c=d&e=%20"));
        assert!(!is_target_chars(b"/a%2"));
        assert!(!is_target_chars(b"/a%zz"));
        assert!(!is_target_chars(b"/a b"));
        assert!(!is_target_chars(b"/a#frag"));
        assert!(!is_target_chars(b"/a\x7f"));
    }

    #[test]
    fn test_host_value_forms() {
        assert!(is_host_value(b""));
        assert!(is_host_value(b"example.com"));
        assert!(is_host_value(b"127.0.0.1:8080"));
        assert!(is_host_value(b"[::1]:80"));
        assert!(is_host_value(b"[::1]"));
        assert!(!is_host_value(b"a b"));
        assert!(!is_host_value(b"host:8x"));
        assert!(!is_host_value(b"[::1"));
        assert!(!is_host_value(b"a/b"));
    }

    #[test]
    fn test_host_value_empty_host_with_port_is_refused() {
        assert!(!is_host_value(b":80"));
        assert!(!is_host_value(b":"));
        // An empty port is allowed by RFC 3986 (`port = *DIGIT`), and the
        // port is not bounded by the grammar.
        assert!(is_host_value(b"example.com:"));
        assert!(is_host_value(b"example.com:99999"));
        assert!(is_host_value(b"[::1]:80"));
        assert!(is_host_value(b"[v1.fe80::a]"));
    }

    #[test]
    fn test_host_value_percent_escapes_need_two_hex_digits() {
        assert!(is_host_value(b"a%41"));
        assert!(is_host_value(b"%41%42:8080"));
        assert!(!is_host_value(b"a%zz"));
        assert!(!is_host_value(b"a%4"));
        assert!(!is_host_value(b"a%"));
        assert!(!is_host_value(b"a%4:80"));
    }

    #[test]
    fn test_host_value_ip_literals_follow_their_grammar() {
        for good in [
            "[::]",
            "[::1]:",
            "[1:2:3:4:5:6:7:8]:443",
            "[1:2:3:4:5::192.0.2.1]",
            "[::FFFF:192.0.2.1]",
            "[v1.foo]",
            "[Vf.a!$&'()*+,;=:]:80",
        ] {
            assert!(is_host_value(good.as_bytes()), "{good}");
        }
        for bad in [
            "[]",
            "[abc]",
            "[v]",
            "[v1]",
            "[v1.]",
            "[v.foo]",
            "[vg.foo]",
            "[v1.a%41]",
            "[v1.a/b]",
            "[1.2.3.4]",
            "[1:2:3:4:5:6::192.0.2.1]",
            "[1:2:3:4:5:6:7:8:9]",
            "[1::2::3]",
            "[12345::]",
            "[::192.0.2.01]",
            "[fe80::1%25eth0]",
            "[::1]x",
            "[::1]:8x",
        ] {
            assert!(!is_host_value(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn test_transfer_codings_grammar() {
        fn walk(value: &str) -> Option<Vec<(&str, bool)>> {
            let mut all = Vec::new();
            transfer_codings(value.as_bytes(), &mut None, |name, params| {
                all.push((std::str::from_utf8(name).unwrap(), params));
            })
            .ok()
            .map(|()| all)
        }
        assert_eq!(walk("chunked"), Some(vec![("chunked", false)]));
        assert_eq!(
            walk("a ; x = 1;y=\"\\\",\" \t, b"),
            Some(vec![("a", true), ("b", false)])
        );
        for bad in [
            "", ",", ",a", "a,", "a,,b", "a b", "a;", "a;x", "a;x=", "a;=1", "a;x=\"1", "a;x=1 2",
        ] {
            assert_eq!(walk(bad), None, "{bad}");
        }
    }

    #[test]
    fn test_protocol_names_and_versions() {
        assert!(is_protocol(b"websocket"));
        assert!(is_protocol(b"foo/2"));
        assert!(!is_protocol(b"foo/"));
        assert!(!is_protocol(b"/2"));
        assert!(!is_protocol(b"a/b/c"));
        assert!(!is_protocol(b"a b"));
        assert!(!is_protocol(b""));
    }

    #[test]
    fn test_parse_decimal_rejects_signs_and_overflow() {
        assert_eq!(parse_decimal(b"0"), Some(0));
        assert_eq!(parse_decimal(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_decimal(b"18446744073709551616"), None);
        assert_eq!(parse_decimal(b"+1"), None);
        assert_eq!(parse_decimal(b""), None);
        assert_eq!(parse_decimal(b"1 "), None);
    }

    #[test]
    fn test_list_elements_respects_quoted_strings() {
        fn all(v: &[u8]) -> Vec<&[u8]> {
            list_elements(v).collect()
        }
        assert_eq!(all(b"a, b ,,c"), [&b"a"[..], b"b", b"c"]);
        assert_eq!(all(b"a=\"x,y\", b"), [&b"a=\"x,y\""[..], b"b"]);
        assert_eq!(all(b"a=\"x\\\",y\", b"), [&b"a=\"x\\\",y\""[..], b"b"]);
        assert_eq!(all(b"a=\"unterminated, b"), [&b"a=\"unterminated, b"[..]]);
        assert_eq!(all(b""), Vec::<&[u8]>::new());
        assert_eq!(all(b" , ,"), Vec::<&[u8]>::new());
        // A trailing backslash inside quotes cannot read past the end.
        assert_eq!(all(b"\"\\"), [&b"\"\\"[..]]);
    }

    #[test]
    fn upgrade_selection_direction() {
        for (chosen, offers, send, receive) in [
            ("websocket", "websocket", true, true),
            ("WebSocket", "websocket", true, true),
            ("websocket", "websocket/13", true, true),
            ("WS/13", "ws", false, true),
            ("foo/2", "FOO/2", true, true),
            ("foo/2", "foo/3", false, false),
            ("foo/2", "foo", false, true),
            ("ws", "websocket", false, false),
            ("foo/2", "ws,foo/2", true, true),
            ("h2c", "h2c", false, false),
            ("H2C", "h2c", false, false),
        ] {
            for (sending, expected) in [(true, send), (false, receive)] {
                let matched = Protocol::parse(chosen.as_bytes()).is_ok_and(|token| {
                    offers
                        .split(',')
                        .filter_map(|o| Protocol::parse(o.as_bytes()).ok())
                        .any(|offer| {
                            token.answers(
                                offer,
                                if sending {
                                    Selection::Send
                                } else {
                                    Selection::Receive
                                },
                            )
                        })
                });
                assert_eq!(matched, expected, "{chosen} against {offers}");
            }
        }
        assert!(is_h2c(b"h2c/1") && is_h2c(b"H2c") && !is_h2c(b"h2"));
        assert_eq!(
            Protocol::parse(b"h2c/1").err(),
            Some(ProtocolRule::Deprecated)
        );
        assert_eq!(Protocol::parse(b"ws/").err(), Some(ProtocolRule::Invalid));
    }
}

#[cfg(test)]
mod corpus_tests;
