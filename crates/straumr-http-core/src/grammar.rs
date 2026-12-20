//! The RFC 9110 field grammar the engines use, for code beside them that
//! reads or builds HTTP text (routers, upgrade handshakes, multipart
//! headers) and must agree with the parser byte for byte.
//!
//! Each function here is the one the connection itself calls.

use crate::{class, scan};

/// Whether `b` is a `tchar`, a byte allowed in a token (RFC 9110 section
/// 5.6.2).
///
/// # Examples
///
/// ```
/// use straumr_http_core::grammar::is_tchar;
///
/// assert!(is_tchar(b'~'));
/// assert!(!is_tchar(b'('));
/// ```
#[inline]
#[must_use]
pub const fn is_tchar(b: u8) -> bool {
    class::is_tchar(b)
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
    scan::is_token(s)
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
    scan::is_ows(b)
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
pub fn trim_ows(s: &[u8]) -> &[u8] {
    scan::trim_ows(s)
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
    scan::check_field_value(s).is_ok()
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
    scan::is_target_chars(s)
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
    scan::is_host_value(s)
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
    scan::is_protocol(s)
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
    scan::parse_decimal(s)
}

/// The elements of a `#rule` list value (RFC 9110 section 5.6.1), trimmed of
/// OWS, empty ones skipped. A comma inside a quoted string does not end an
/// element.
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
pub fn list_elements(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    scan::list_elements(value)
}
