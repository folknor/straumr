//! Preconditions and single byte ranges for an existing representation.

use super::field::unique;
use crate::{Method, RequestMessage};
use std::time::SystemTime;
use straumr_http_core::{EntityTag, HttpDate};

/// A satisfiable byte range in the selected representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteRange {
    start: u64,
    count: u64,
}
impl ByteRange {
    pub fn start(self) -> u64 {
        self.start
    }
    pub fn count(self) -> u64 {
        self.count
    }
    pub fn end_inclusive(self) -> u64 {
        self.start + (self.count - 1)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Modified(pub u64);
/// Metadata of one selected representation. Times are in Unix seconds.
#[derive(Clone, Copy)]
pub struct Selected<'a> {
    pub tag: Option<&'a EntityTag<'a>>,
    pub modified: Option<Modified>,
    pub extent: Option<Extent>,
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
pub fn plan(h: &RequestMessage<'_>, selected: Selected<'_>, now: Option<SystemTime>) -> Plan {
    let Selected {
        tag,
        modified,
        extent,
    } = selected;
    let modified = modified.map(|t| t.0);
    let len = extent.map(|n| n.0);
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
        tags(h, Condition::Match, tag) != Some(true)
    } else {
        modified
            .and_then(|m| Some((m, date("if-unmodified-since")?)))
            .is_some_and(|(a, b)| a > b)
    };
    if precondition_failed {
        return Plan::PreconditionFailed;
    }

    let retrieval = matches!(h.method(), Method::GET | Method::HEAD);
    if h.header("if-none-match").is_some() {
        match tags(h, Condition::NoneMatch, tag) {
            Some(true) if retrieval => return Plan::NotModified,
            Some(true) | None if !retrieval => return Plan::PreconditionFailed,
            _ => {}
        }
    } else if retrieval
        && modified
            .and_then(|m| Some((m, date("if-modified-since")?)))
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
            .is_some_and(|(tag, candidate)| tag.strong_eq(&candidate));
        if !matches || if_range.next().is_some() {
            return Plan::Full;
        }
    }
    unique(h, "range")
        .ok()
        .flatten()
        .and_then(|v| range(v, len))
        .unwrap_or(Plan::Full)
}

fn number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(s.bytes().fold(0u64, |n, b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    }))
}
fn range(value: &str, len: u64) -> Option<Plan> {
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
        Plan::Unsatisfiable
    } else {
        Plan::Partial(ByteRange {
            start,
            count: end - start + 1,
        })
    })
}

#[derive(Clone, Copy)]
enum Condition {
    Match,
    NoneMatch,
}

fn tags(h: &RequestMessage<'_>, condition: Condition, tag: Option<&EntityTag<'_>>) -> Option<bool> {
    let field = match condition {
        Condition::Match => "if-match",
        Condition::NoneMatch => "if-none-match",
    };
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
            matched |= tag.is_some_and(|tag| match condition {
                Condition::Match => tag.strong_eq(&candidate),
                Condition::NoneMatch => tag.weak_eq(&candidate),
            });
        }
    }
    Some(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_http_core::h1::{ServerConn, ServerEvent};

    #[test]
    fn compares_range_bounds_at_full_precision() {
        assert_eq!(range("bytes=0-", 0), Some(Plan::Unsatisfiable));
        let Some(Plan::Partial(span)) = range("bytes=0-", u64::MAX) else {
            panic!()
        };
        assert_eq!(span.end_inclusive(), u64::MAX - 1);
        assert_eq!(span.count(), u64::MAX);
        for (value, expected) in [
            ("bytes=18446744073709551617-18446744073709551616", None),
            ("bytes=100000000000000000000-99999999999999999999", None),
            (
                "bytes=18446744073709551616-18446744073709551617",
                Some(Plan::Unsatisfiable),
            ),
            (
                "bytes=00018446744073709551616-18446744073709551616",
                Some(Plan::Unsatisfiable),
            ),
            (
                "bytes=0002-18446744073709551616",
                Some(Plan::Partial(ByteRange { start: 2, count: 8 })),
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
            assert_eq!(
                plan(
                    &req,
                    Selected {
                        tag: tag.as_ref(),
                        modified: None,
                        extent: Some(Extent(3))
                    },
                    now
                ),
                expected,
                "{wire:?}"
            );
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
            assert_eq!(
                plan(
                    &req,
                    Selected {
                        tag: None,
                        modified: Some(Modified(784_111_777)),
                        extent: None
                    },
                    now
                ),
                expected
            );
        }
    }
}
