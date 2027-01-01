//! Extensible priorities (RFC 9218): the `priority` field and the
//! `PRIORITY_UPDATE` frame, both a Structured Field dictionary (RFC 9651).
//!
//! The connection reads the signals and passes them on; which response
//! gets the next window is the scheduler's decision, and the scheduler is
//! the driver's.

use crate::grammar::structured::{Item, dictionary};

/// RFC 9218 urgency in scheduling order, highest priority first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Urgency(u8);

impl Urgency {
    pub const COUNT: usize = 8;
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if (value as usize) < Self::COUNT {
            Some(Self(value))
        } else {
            None
        }
    }
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// A request's priority (RFC 9218 section 4): urgency `0` (highest) to `7`
/// (lowest), default `3`, and whether the response can be delivered
/// incrementally, default no.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::conn::{PriorityParams, Urgency};
///
/// assert_eq!(PriorityParams::parse(b"u=1, i"), PriorityParams { urgency: Urgency::new(1).unwrap(), incremental: true });
/// assert_eq!(PriorityParams::parse(b"i=?0"), PriorityParams::default());
/// // Not a dictionary: the defaults.
/// assert_eq!(PriorityParams::parse(b"u=1,,"), PriorityParams::default());
/// // An urgency out of range is ignored; the rest still applies.
/// assert_eq!(PriorityParams::parse(b"u=9, i"), PriorityParams { urgency: Urgency::new(3).unwrap(), incremental: true });
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PriorityParams {
    /// `u`: 0 (highest) to 7 (lowest).
    pub urgency: Urgency,
    /// `i`: the response is useful in pieces.
    pub incremental: bool,
}

impl Default for PriorityParams {
    fn default() -> Self {
        Self {
            urgency: Urgency(3),
            incremental: false,
        }
    }
}

impl PriorityParams {
    /// Parses a Priority Field Value. A value that is not a valid
    /// dictionary gives the defaults (RFC 9651 says to ignore a field that
    /// fails to parse); a member of the wrong type or out of range is
    /// ignored and its default kept (RFC 9218 section 4); unknown members
    /// are ignored.
    #[must_use]
    pub fn parse(value: &[u8]) -> Self {
        Self::try_parse(value).unwrap_or_default()
    }

    /// As [`parse`](Self::parse), but `None` when the value is not a
    /// dictionary (a `PRIORITY_UPDATE` with such a value is ignored).
    #[must_use]
    pub fn try_parse(value: &[u8]) -> Option<Self> {
        dictionary(value, Self::default(), |mut p, key, item| {
            match (key, item) {
                (b"u", Item::Int(u)) => {
                    p.urgency = u8::try_from(u)
                        .ok()
                        .and_then(Urgency::new)
                        .unwrap_or(Self::default().urgency);
                }
                (b"i", Item::Bool(i)) => p.incremental = i,
                // A dictionary retains only the last occurrence. If it is
                // unusable the member takes its default, even after a valid one.
                (b"u", _) => p.urgency = Self::default().urgency,
                (b"i", _) => p.incremental = Self::default().incremental,
                _ => {}
            }
            p
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(u: u8, i: bool) -> PriorityParams {
        PriorityParams {
            urgency: Urgency::new(u).unwrap(),
            incremental: i,
        }
    }

    #[test]
    fn test_rfc_9218_examples() {
        assert_eq!(PriorityParams::parse(b"u=5"), p(5, false));
        assert_eq!(PriorityParams::parse(b"u=5, i"), p(5, true));
        assert_eq!(PriorityParams::parse(b"i"), p(3, true));
        assert_eq!(PriorityParams::parse(b""), p(3, false));
        assert_eq!(PriorityParams::parse(b"u=0"), p(0, false));
    }

    #[test]
    fn test_dictionary_details() {
        // Last value wins; unknown members and parameters are skipped.
        assert_eq!(PriorityParams::parse(b"u=1, u=2"), p(2, false));
        assert_eq!(
            PriorityParams::parse(b"x=\"a,b\", u=4;q=1.5, y=:aGk=:, z=tok/en, i=?1"),
            p(4, true)
        );
        assert_eq!(PriorityParams::parse(b"  u=6,\ti"), p(6, true));
        // Wrong types: ignored.
        assert_eq!(PriorityParams::parse(b"u=?1, i=3"), p(3, false));
        assert_eq!(PriorityParams::parse(b"u=-1"), p(3, false));
        assert_eq!(PriorityParams::parse(b"u=2.5"), p(3, false));
        // Not a dictionary at all: defaults, and `try_parse` says so.
        for bad in [
            &b"U=1"[..],
            b"u=1,",
            b"u=",
            b"u=1 i",
            b",u=1",
            b"u=\"x",
            b"u=1234567890123456",
            b"u=?2",
        ] {
            assert_eq!(PriorityParams::try_parse(bad), None, "{bad:?}");
            assert_eq!(PriorityParams::parse(bad), p(3, false));
        }
    }

    #[test]
    fn priority_uses_the_final_member_and_skips_inner_lists() {
        assert_eq!(
            PriorityParams::parse(b"u=1, i, u=8, i=1"),
            PriorityParams::default()
        );
        assert_eq!(
            PriorityParams::try_parse(b"u=0, other=(1;a \"b\" ?1);x, i"),
            Some(PriorityParams {
                urgency: Urgency::new(0).unwrap(),
                incremental: true
            })
        );
        // A date is no integer, and neither it nor a display string spoils the
        // members beside it.
        assert_eq!(
            PriorityParams::try_parse(b"u=1, x=%\"f%c3%bc\", i, u=@5, y=(@1;z=%\"\")"),
            Some(p(3, true))
        );
        for bad in [
            &b"i, x=%\"%C3\""[..],
            b"i, x=(1, 2)",
            b"i, x=(:Z:)",
            b"i, x=:a=b:",
            b"i, x=:Z:",
        ] {
            assert_eq!(PriorityParams::try_parse(bad), None);
        }
    }

    #[test]
    fn urgency_indexes_are_bounded() {
        for value in 0..=255u8 {
            let parsed = PriorityParams::parse(format!("u={value}").as_bytes());
            assert_eq!(
                parsed.urgency.index(),
                if value < 8 { usize::from(value) } else { 3 }
            );
        }
    }
}
