//! Single byte ranges and Content-Range for representations with u64 offsets.
use crate::grammar::parse_decimal;

/// A nonempty interval whose exclusive end fits in a u64.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteRange {
    start: u64,
    count: u64,
}
impl ByteRange {
    pub fn new(start: u64, count: u64) -> Option<Self> {
        start.checked_add(count)?;
        (count != 0).then_some(Self { start, count })
    }
    pub fn start(self) -> u64 {
        self.start
    }
    pub fn count(self) -> u64 {
        self.count
    }
    pub fn end_inclusive(self) -> u64 {
        self.start + self.count - 1
    }
}

/// A syntactically usable single range after applying the known length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    Partial(ByteRange),
    Unsatisfiable,
}

fn bytes_unit(value: &str, separator: char) -> Option<&str> {
    let (unit, rest) = value.split_once(separator)?;
    unit.eq_ignore_ascii_case("bytes").then_some(rest)
}
/// The unmodified range set after a case-insensitive bytes unit.
pub fn byte_set(value: &str) -> Option<&str> {
    bytes_unit(value, '=')
}

/// A Range request with a first position and optional inclusive last position.
pub fn range_field(start: u64, end: Option<u64>) -> Option<String> {
    match end {
        Some(last) if last < start => None,
        Some(last) => Some(format!("bytes={start}-{last}")),
        None => Some(format!("bytes={start}-")),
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
/// Resolve one Range member. Malformed or multiple ranges are ignored.
/// Arbitrarily large decimals are compared before clipping to the representation.
pub fn resolve(value: &str, len: u64) -> Option<Selection> {
    let span = byte_set(value)?;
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
        Selection::Unsatisfiable
    } else {
        Selection::Partial(ByteRange::new(start, end - start + 1)?)
    })
}

/// The Content-Range field. An unsatisfied range always carries a known length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentRange {
    span: Option<ByteRange>,
    total: Option<u64>,
}
impl ContentRange {
    pub fn unsatisfied(total: u64) -> Self {
        Self {
            span: None,
            total: Some(total),
        }
    }
    pub fn part(span: ByteRange, total: Option<u64>) -> Option<Self> {
        total
            .is_none_or(|n| span.end_inclusive() < n)
            .then_some(Self {
                span: Some(span),
                total,
            })
    }
    pub fn span(self) -> Option<ByteRange> {
        self.span
    }
    pub fn total(self) -> Option<u64> {
        self.total
    }
    /// Unlike a request this describes actual bytes. Never clip or saturate.
    pub fn parse(value: &str) -> Option<Self> {
        let (interval, total) = bytes_unit(value, ' ')?.split_once('/')?;
        let total = if total == "*" {
            None
        } else {
            Some(parse_decimal(total.as_bytes())?)
        };
        if interval == "*" {
            return Some(Self::unsatisfied(total?));
        }
        let (first, last) = interval.split_once('-')?;
        let start = parse_decimal(first.as_bytes())?;
        let count = parse_decimal(last.as_bytes())?
            .checked_sub(start)?
            .checked_add(1)?;
        Self::part(ByteRange::new(start, count)?, total)
    }
}
impl std::fmt::Display for ContentRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bytes ")?;
        if let Some(span) = self.span {
            write!(f, "{}-{}", span.start(), span.end_inclusive())?;
        } else {
            f.write_str("*")?;
        }
        match self.total {
            Some(n) => write!(f, "/{n}"),
            None => f.write_str("/*"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_ranges_are_exact() {
        for field in [
            "bytes */0",
            "bytes 0-0/*",
            "bytes 0-18446744073709551614/18446744073709551615",
        ] {
            assert_eq!(ContentRange::parse(field).unwrap().to_string(), field);
        }
        for field in [
            "bytes */*",
            "bytes 1-0/2",
            "bytes 1-2/2",
            "bytes 0-18446744073709551615/*",
            "bytes +1-2/3",
            "bytes 1-2/18446744073709551616",
        ] {
            assert_eq!(ContentRange::parse(field), None);
        }
    }
}
