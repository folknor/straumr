//! Preconditions and single byte ranges for an existing representation.

use super::field::unique;
use crate::RequestMessage;
use straumr_base::time::{UnixSecond, UnixTime};
use straumr_http_core::{EntityTag, HttpDate};

use straumr_http_core::{
    Retrieval,
    range::{self, ByteRange, Selection},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent(pub u64);
/// Metadata of one selected representation.
#[derive(Clone, Copy)]
pub struct Selected<'a> {
    pub tag: Option<&'a EntityTag<'a>>,
    /// The second that `Last-Modified` shows.
    pub modified: Option<UnixSecond>,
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

/// The request and one reading of its wall clock. The same reading bounds
/// Last-Modified and resolves the century of obsolete HTTP dates.
#[derive(Clone, Copy)]
pub struct Conditions<'a> {
    pub(super) head: RequestMessage<'a>,
    pub(super) now: Option<UnixTime>,
}
impl<'a> Conditions<'a> {
    /// For independently built heads. In handlers use [super::Request::conditions].
    pub fn new(head: RequestMessage<'a>, clocks: &crate::Clocks) -> Self {
        Self {
            head,
            now: clocks.time(),
        }
    }
}
impl super::Request {
    pub fn conditions(&self) -> Conditions<'_> {
        Conditions::new(self.head(), &self.info().clocks)
    }
}
#[cfg(feature = "extract")]
impl super::extract::Parts<'_> {
    pub fn conditions(&self) -> Conditions<'_> {
        Conditions::new(self.head.view(), &self.info.clocks)
    }
}
/// Evaluate preconditions and, when a length is supplied, a single GET or QUERY range.
/// For QUERY, validators must describe the result for the supplied content and metadata.
/// If-Range requires a strong entity tag.
/// A malformed tag list cannot authorize a change or validate a cached copy.
/// Callers handle routing, representation selection, and response headers.
pub fn plan(conditions: Conditions<'_>, selected: Selected<'_>) -> Plan {
    let h = &conditions.head;
    let now = conditions.now;
    let Selected {
        tag,
        modified,
        extent,
    } = selected;
    let len = extent.map(|n| n.0);
    let date = |name: &str| {
        unique(h, name)
            .ok()
            .flatten()
            .and_then(|value| HttpDate::parse(value, now.map(UnixTime::second)))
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

    let retrieval = Retrieval::for_method(&h.method());
    if h.header("if-none-match").is_some() {
        match tags(h, Condition::NoneMatch, tag) {
            Some(true) if retrieval.is_some() => return Plan::NotModified,
            Some(true) | None if retrieval.is_none() => return Plan::PreconditionFailed,
            _ => {}
        }
    } else if retrieval.is_some()
        && modified
            .and_then(|m| Some((m, date("if-modified-since")?)))
            .is_some_and(|(a, b)| a <= b)
    {
        return Plan::NotModified;
    }

    let Some(len) = len.filter(|_| retrieval == Some(Retrieval::WithRanges)) else {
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

fn range(value: &str, len: u64) -> Option<Plan> {
    Some(match range::resolve(value, len)? {
        Selection::Partial(span) => Plan::Partial(span),
        Selection::Unsatisfiable => Plan::Unsatisfiable,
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
    use crate::web::test_head;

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
                Some(Plan::Partial(ByteRange::new(2, 8).unwrap())),
            ),
        ] {
            assert_eq!(range(value, 10), expected, "{value}");
        }
    }

    #[test]
    fn evaluates_conditions_before_ranges() {
        let tag = EntityTag::parse(b"\"a,b\"");
        let span = Plan::Partial(ByteRange::new(1, 2).unwrap());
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
            ("QUERY", "If-None-Match: *\r\n", Plan::NotModified),
            ("QUERY", "", span),
            ("HEAD", "", Plan::Full),
            ("GET", "", span),
        ] {
            let method = method.parse().unwrap();
            let wire = format!("Range: bytes=1-2\r\n{fields}");
            let req = test_head(&method, &wire);
            let now = Some(UnixSecond::EPOCH.into());
            assert_eq!(
                plan(
                    Conditions {
                        head: req.view(),
                        now
                    },
                    Selected {
                        tag: tag.as_ref(),
                        modified: None,
                        extent: Some(Extent(3))
                    },
                ),
                expected,
                "{wire:?}"
            );
        }
    }

    #[test]
    fn the_clock_given_decides_the_century() {
        let req = test_head(
            &crate::Method::GET,
            "If-Modified-Since: Sunday, 06-Nov-94 08:49:37 GMT",
        );
        // In 2050 that is 2094, when the day is no Sunday.
        for (now, expected) in [
            (Some(1_800_000_000), Plan::NotModified),
            (Some(2_524_608_000), Plan::Full),
            (None, Plan::Full),
        ] {
            let now = now.map(|now| UnixSecond::new(now).into());
            assert_eq!(
                plan(
                    Conditions {
                        head: req.view(),
                        now
                    },
                    Selected {
                        tag: None,
                        modified: Some(UnixSecond::new(784_111_777)),
                        extent: None
                    },
                ),
                expected
            );
        }
    }
}
