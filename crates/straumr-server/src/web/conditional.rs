//! Preconditions and single byte ranges for an existing representation.

use super::headers::unique;
use crate::{Method, RequestHead};
use std::time::SystemTime;
use straumr_http_core::{Hidden, HttpDate};

/// An HTTP entity tag, borrowing its opaque bytes without the quotes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct EntityTag<'a> {
    weak: bool,
    opaque: &'a [u8],
}

/// With the length of the tag alone, as every field value.
impl std::fmt::Debug for EntityTag<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntityTag")
            .field("weak", &self.weak)
            .field("opaque", &Hidden(self.opaque))
            .finish()
    }
}

impl<'a> EntityTag<'a> {
    /// Parse an entity tag field value without surrounding whitespace.
    pub fn parse(value: &'a [u8]) -> Option<Self> {
        let (weak, value) = match value.strip_prefix(b"W/") {
            Some(value) => (true, value),
            None => (false, value),
        };
        let opaque = value.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
        opaque
            .iter()
            .all(|b| matches!(b, 0x21 | 0x23..=0x7e | 0x80..=0xff))
            .then_some(Self { weak, opaque })
    }

    fn matches(self, other: Self, strong: bool) -> bool {
        (!strong || !(self.weak || other.weak)) && self.opaque == other.opaque
    }
}

/// A satisfiable byte range in the selected representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteRange {
    pub start: u64,
    pub count: u64,
}

/// The result of evaluating conditions after selecting a representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    Full,
    NotModified,
    PreconditionFailed,
    Partial(ByteRange),
    Unsatisfiable,
}

/// Evaluate preconditions and, when a length is supplied, a single GET range.
/// Modification times are Unix seconds. If-Range requires a strong entity tag.
/// `now` is the wall time of the driver, from
/// [`Clocks::time`](crate::Clocks::time) of [`ContextInfo::clocks`](super::ContextInfo::clocks):
/// the oldest form of a date has a year of two digits, and it says which century. Without it
/// that form is no date.
/// A malformed tag list cannot authorize a change or validate a cached copy.
/// Callers handle routing, representation selection, and response headers.
pub fn plan(
    h: &RequestHead<'_>,
    tag: Option<EntityTag<'_>>,
    modified: Option<u64>,
    len: Option<u64>,
    now: Option<SystemTime>,
) -> Plan {
    let now = now
        .and_then(|now| now.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|since| since.as_secs());
    let date = |name: &str| {
        unique(h, name)
            .ok()
            .flatten()
            .and_then(|value| HttpDate::parse_unix_seconds(value, now))
    };
    let precondition_failed = if h.header("if-match").is_some() {
        tags(h, "if-match", tag, true) != Some(true)
    } else {
        modified
            .zip(date("if-unmodified-since"))
            .is_some_and(|(a, b)| a > b)
    };
    if precondition_failed {
        return Plan::PreconditionFailed;
    }

    let retrieval = matches!(h.method(), Method::GET | Method::HEAD);
    if h.header("if-none-match").is_some() {
        match tags(h, "if-none-match", tag, false) {
            Some(true) if retrieval => return Plan::NotModified,
            Some(true) | None if !retrieval => return Plan::PreconditionFailed,
            _ => {}
        }
    } else if retrieval
        && modified
            .zip(date("if-modified-since"))
            .is_some_and(|(a, b)| a <= b)
    {
        return Plan::NotModified;
    }

    let Some(len) = len.filter(|_| h.method() == Method::GET) else {
        return Plan::Full;
    };
    let mut if_range = h.header_all("if-range");
    if let Some(value) = if_range.next() {
        // Modification times can repeat across replacements. Only a strong
        // tag authorizes combining bytes from separate responses.
        let matches = tag
            .zip(EntityTag::parse(value))
            .is_some_and(|(tag, candidate)| tag.matches(candidate, true));
        if !matches || if_range.next().is_some() {
            return Plan::Full;
        }
    }
    match unique(h, "range")
        .ok()
        .flatten()
        .and_then(|v| range(v, len))
    {
        None => Plan::Full,
        Some(Err(())) => Plan::Unsatisfiable,
        Some(Ok(span)) => Plan::Partial(span),
    }
}

fn number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(s.bytes().fold(0u64, |n, b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    }))
}
fn range(value: &str, len: u64) -> Option<Result<ByteRange, ()>> {
    let (unit, span) = value.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    // A range-set is a list. Empty members at either end do not turn
    // one range into several (RFC 9110 sections 14.1 and 5.6.1.2).
    let span = span.trim_matches([',', ' ', '\t']);
    let (a, b) = span.split_once('-')?;
    let last = len.saturating_sub(1);
    let (start, end) = if a.is_empty() {
        (len.saturating_sub(number(b)?), last)
    } else {
        let n = number(a)?;
        let m = if b.is_empty() {
            last
        } else {
            let m = number(b)?;
            // Both numbers are valid decimals. Compare significant digits
            // before saturation can hide a reversed range.
            let a = a.trim_start_matches('0');
            let b = b.trim_start_matches('0');
            if (b.len(), b) < (a.len(), a) {
                return None;
            }
            m.min(last)
        };
        (n, m)
    };
    Some(if start >= len {
        Err(())
    } else {
        Ok(ByteRange {
            start,
            count: end - start + 1,
        })
    })
}

fn tags(
    h: &RequestHead<'_>,
    field: &str,
    tag: Option<EntityTag<'_>>,
    strong: bool,
) -> Option<bool> {
    // RFC 9110 sections 13.1.1 and 13.1.2. All lines form one field.
    // A wildcard must stand alone, and a matching tag does not make a
    // malformed list into a list of entity tags.
    let mut lines = h.header_all(field).peekable();
    let mut matched = false;
    let mut first = true;
    while let Some(line) = lines.next() {
        let s = line.trim_ascii();
        if s == b"*" {
            return (first && lines.peek().is_none()).then_some(true);
        }
        first = false;
        // Entity tags use opaque-tag (RFC 9110 section 8.8.3). Backslash
        // is literal here. A quoted-string list walker would hide the
        // comma after a tag ending in backslash and lose the next tag.
        let mut quoted = false;
        for value in s.split(|&c| {
            if c == b'"' {
                quoted = !quoted;
            }
            c == b',' && !quoted
        }) {
            let value = value.trim_ascii();
            if value.is_empty() {
                continue;
            }
            let candidate = EntityTag::parse(value)?;
            matched |= tag.is_some_and(|tag| tag.matches(candidate, strong));
        }
    }
    Some(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_http_core::{ServerConn, ServerEvent};

    #[test]
    fn compares_range_bounds_at_full_precision() {
        for (value, expected) in [
            ("bytes=18446744073709551617-18446744073709551616", None),
            ("bytes=100000000000000000000-99999999999999999999", None),
            (
                "bytes=18446744073709551616-18446744073709551617",
                Some(Err(())),
            ),
            (
                "bytes=00018446744073709551616-18446744073709551616",
                Some(Err(())),
            ),
            (
                "bytes=0002-18446744073709551616",
                Some(Ok(ByteRange { start: 2, count: 8 })),
            ),
        ] {
            assert_eq!(range(value, 10), expected, "{value}");
        }
    }

    #[test]
    fn evaluates_conditions_before_ranges() {
        let tag = EntityTag::parse(b"\"a,b\"");
        let span = Plan::Partial(ByteRange { start: 1, count: 2 });
        for (method, fields, expected) in [
            (
                "GET",
                "If-Match: W/\"a,b\"\r\nIf-None-Match: *\r\n",
                Plan::PreconditionFailed,
            ),
            (
                "GET",
                "If-None-Match: \"other\", W/\"a,b\"\r\n",
                Plan::NotModified,
            ),
            (
                "GET",
                "If-None-Match: \"other\\\", \"a,b\"\r\n",
                Plan::NotModified,
            ),
            ("PUT", "If-None-Match: *\r\n", Plan::PreconditionFailed),
            (
                "PUT",
                "If-None-Match: *, \"old\"\r\n",
                Plan::PreconditionFailed,
            ),
            ("GET", "If-None-Match: *\r\nIf-None-Match: *\r\n", span),
            ("GET", "If-Range: W/\"a,b\"\r\n", Plan::Full),
            (
                "GET",
                "If-Range: \"a,b\"\r\nIf-Range: \"a,b\"\r\n",
                Plan::Full,
            ),
            ("GET", "If-Range: \"a,b\"\r\n", span),
            ("HEAD", "", Plan::Full),
            ("GET", "", span),
        ] {
            let mut conn = ServerConn::new();
            let wire =
                format!("{method} / HTTP/1.1\r\nHost: a\r\nRange: bytes=1-2\r\n{fields}\r\n");
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            let ServerEvent::Request(req) = conn.poll().unwrap() else {
                panic!("expected a request");
            };
            let now = Some(SystemTime::UNIX_EPOCH);
            assert_eq!(plan(&req, tag, None, Some(3), now), expected, "{wire:?}");
        }
    }

    #[test]
    fn the_clock_given_decides_the_century() {
        let wire = b"GET / HTTP/1.1\r\nHost: a\r\n\
            If-Modified-Since: Sunday, 06-Nov-94 08:49:37 GMT\r\n\r\n";
        // In 2050 that is 2094, when the day is no Sunday.
        for (now, expected) in [
            (Some(1_800_000_000), Plan::NotModified),
            (Some(2_524_608_000), Plan::Full),
            (None, Plan::Full),
        ] {
            let mut conn = ServerConn::new();
            assert_eq!(conn.feed(wire), wire.len());
            let ServerEvent::Request(req) = conn.poll().unwrap() else {
                panic!("expected a request");
            };
            let now = now.map(|now| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(now));
            assert_eq!(plan(&req, None, Some(784_111_777), None, now), expected);
        }
    }
}
