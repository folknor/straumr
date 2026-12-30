//! A pool spans runtimes whose clocks need not agree. All its events use
//! one sequence, including retirements recorded under the capacity lock.
use std::{
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering::SeqCst},
};

#[derive(Default)]
pub(crate) struct Sequence(AtomicU64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Stamp(NonZeroU64);

impl Sequence {
    pub(crate) fn issue(&self) -> Stamp {
        let previous = self
            .0
            .try_update(SeqCst, SeqCst, |n| n.checked_add(1))
            .expect("HTTP pool sequence exhausted");
        Stamp(NonZeroU64::new(previous + 1).unwrap())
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
        Sequence(AtomicU64::new(u64::MAX)).issue();
    }
}
