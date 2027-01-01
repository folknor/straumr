//! Bounded consumption of decoded responses, including exact ranges.
use crate::{BufferedBytes, DecodedBytes, LimitKind, ResumeError, tuning::body::CHUNK};

/// What a caller reads of a body went over a limit, or missed the length of the
/// range it is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyFailure {
    Limit(LimitKind),
    Range(ResumeError),
}

#[derive(Clone, Copy)]
enum Ceiling {
    Decoded(u64),
    Collecting(u64),
}
impl Ceiling {
    fn end(self) -> u64 {
        match self {
            Self::Decoded(n) | Self::Collecting(n) => n,
        }
    }
    fn kind(self) -> LimitKind {
        match self {
            Self::Decoded(_) => LimitKind::DecodedBody,
            Self::Collecting(_) => LimitKind::BufferedBody,
        }
    }
}

/// One cursor against both the caller's ceiling and an exact range length.
pub(crate) struct BodyBudget {
    read: u64,
    /// The lower of the two limits in force, and which one it is.
    ceiling: Ceiling,
    exact: Option<u64>,
    buffered: BufferedBytes,
}

impl BodyBudget {
    pub(crate) fn new(limit: DecodedBytes, exact: Option<u64>, buffered: BufferedBytes) -> Self {
        Self {
            read: 0,
            ceiling: Ceiling::Decoded(limit.0),
            exact,
            buffered,
        }
    }

    fn range_first(&self, end: u64) -> bool {
        self.exact.is_some_and(|exact| exact <= end)
    }

    pub(crate) fn needs_wire_limit(&self, wire: crate::WireBytes) -> bool {
        !self.range_first(wire.0)
    }

    pub(crate) fn collecting(&mut self) {
        let end = self.read.saturating_add(self.buffered.0);
        // If both end together it takes more than a larger buffer.
        if end < self.ceiling.end() {
            self.ceiling = Ceiling::Collecting(end);
        }
    }

    /// One byte past the nearer end, to see that there is none.
    pub(crate) fn probe(&self) -> usize {
        let end = self.ceiling.end().min(self.exact.unwrap_or(u64::MAX));
        probe_size(end - self.read, CHUNK)
    }

    pub(crate) fn accept(&mut self, n: usize) -> Result<(), BodyFailure> {
        let n = n as u64;
        // A body that goes on after its range is at fault itself, and no higher
        // limit would help, unless the limit is below the range.
        let over = |end: u64| n > end - self.read;
        match self.exact {
            Some(exact) if self.range_first(self.ceiling.end()) && over(exact) => {
                return Err(BodyFailure::Range(ResumeError::TooLong));
            }
            _ if over(self.ceiling.end()) => return Err(BodyFailure::Limit(self.ceiling.kind())),
            Some(exact) if n == 0 && self.read < exact => {
                return Err(BodyFailure::Range(ResumeError::TooShort));
            }
            _ => {}
        }
        self.read += n;
        Ok(())
    }
}

/// Read one byte past the allowance when the destination has room for it.
pub(crate) fn probe_size(left: u64, capacity: usize) -> usize {
    usize::try_from(left.saturating_add(1))
        .unwrap_or(usize::MAX)
        .min(capacity)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn budget_probes_eof_and_distinguishes_resume_failures() {
        let short = || Err(BodyFailure::Range(ResumeError::TooShort));
        let long = || Err(BodyFailure::Range(ResumeError::TooLong));
        let limit = |kind| Err(BodyFailure::Limit(kind));
        let budget = |limit| BodyBudget::new(DecodedBytes(limit), Some(4), BufferedBytes(2));
        let mut cut = budget(3);
        assert_eq!(cut.probe(), 4);
        cut.accept(3).unwrap();
        assert_eq!(cut.probe(), 1);
        assert_eq!(cut.accept(0), short());

        let mut exact = budget(u64::MAX);
        assert_eq!(exact.probe(), 5);
        exact.accept(4).unwrap();
        assert_eq!(exact.probe(), 1);
        exact.accept(0).unwrap();
        // The range is what it goes over, also where the limit is as long.
        assert_eq!(budget(5).accept(5), long());
        assert_eq!(budget(4).accept(5), long());
        assert_eq!(budget(3).accept(4), limit(LimitKind::DecodedBody));

        let mut buffered = budget(9);
        buffered.accept(1).unwrap();
        buffered.collecting();
        assert_eq!(buffered.probe(), 3);
        assert_eq!(buffered.accept(3), limit(LimitKind::BufferedBody));

        let whole = |limit, buffered| {
            let mut budget = BodyBudget::new(DecodedBytes(limit), None, BufferedBytes(buffered));
            budget.accept(1).unwrap();
            budget.collecting();
            budget
        };
        assert_eq!(whole(4, 2).accept(3), limit(LimitKind::BufferedBody));
        // Both end at the same byte.
        assert_eq!(whole(3, 2).accept(3), limit(LimitKind::DecodedBody));
        assert_eq!(whole(2, 2).accept(3), limit(LimitKind::DecodedBody));
        assert_eq!(whole(u64::MAX, u64::MAX).accept(3), Ok(()));
        let mut none = BodyBudget::new(DecodedBytes(9), Some(0), BufferedBytes(9));
        assert_eq!(none.probe(), 1);
        none.accept(0).unwrap();
        assert_eq!(none.accept(1), long());
    }
    #[test]
    fn probe_size_stays_inside_the_destination() {
        for (left, capacity, expected) in [
            (0, 0, 0),
            (0, 1, 1),
            (2, 2, 2),
            (2, 3, 3),
            (u64::MAX, 4, 4),
            (u64::MAX, usize::MAX, usize::MAX),
        ] {
            assert_eq!(probe_size(left, capacity), expected);
        }
    }
}
