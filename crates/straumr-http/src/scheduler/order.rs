//! A pool spans runtimes whose clocks need not agree. All its events use
//! one sequence, including retirements recorded under the capacity lock.
use std::num::NonZeroU64;
use straumr_base::ids::Numbers;

#[derive(Default)]
pub(crate) struct Sequence(Numbers);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Stamp(NonZeroU64);

impl Sequence {
    pub(crate) fn issue(&self) -> Stamp {
        Stamp(self.0.issue("HTTP pool sequence exhausted"))
    }
}

impl Stamp {
    pub(crate) fn newer_than(self, floor: Option<Self>) -> bool {
        floor.is_none_or(|last| self > last)
    }
    pub(crate) fn get(self) -> u64 {
        self.0.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn eligibility_is_strict_and_independent_of_time() {
        let sequence = Sequence::default();
        let [checkout, lookup, loss, finished, opened] = [(); 5].map(|()| sequence.issue());
        assert!(checkout.newer_than(None));
        assert!(!lookup.newer_than(Some(loss)));
        assert!(!loss.newer_than(Some(loss)));
        assert!(finished.newer_than(Some(loss)));
        assert!(opened.newer_than(Some(finished)));
    }
    #[test]
    #[should_panic(expected = "HTTP pool sequence exhausted")]
    fn exhaustion_never_reuses_an_earlier_stamp() {
        Sequence(Numbers::after(u64::MAX)).issue();
    }
}
