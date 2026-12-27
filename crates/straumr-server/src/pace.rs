//! How fast a peer has to go on, whichever way the bytes go.
use crate::{UploadLimit, exchange::BLOCK, time::Deadline};
use std::time::{Duration, Instant};

/// The time a peer has for each [`BLOCK`] bytes. It is counted only while the peer is what is
/// waited for, and starts again with every block. Bytes beyond a block count towards the next.
///
/// This only does the sums. Whether a wait whose time is up counts although something has moved
/// since is for whoever asks for the [`end`](Self::end): afterwards, as for output, or before the
/// bytes are counted, as for an upload.
pub(crate) struct Pace {
    budget: Duration,
    /// Since when the peer is waited for, if it is.
    since: Option<Instant>,
    /// What was waited for this block before that.
    spent: Duration,
    /// Bytes of this block.
    moved: usize,
}

impl Pace {
    pub fn new(budget: Duration) -> Self {
        Self {
            budget,
            since: None,
            spent: Duration::ZERO,
            moved: 0,
        }
    }
    /// Count bytes that have moved. Where they complete a block, the wait there was is over, and
    /// what is left of it is that for the next.
    pub fn moved(&mut self, n: usize) {
        self.moved += n;
        if self.moved >= BLOCK {
            self.moved %= BLOCK;
            self.spent = Duration::ZERO;
            self.since = None;
        }
    }
    /// The end of a wait that begins at `since`. Asking begins none.
    pub fn from(&self, since: Instant) -> Deadline {
        match straumr_time::limit(self.budget) {
            Some(budget) => Deadline::after(since, budget.saturating_sub(self.spent)),
            // Less than no limit is still none.
            None => Deadline::NEVER,
        }
    }
}

#[cfg(feature = "web")]
impl Pace {
    /// Say whether the peer is what is waited for from `now` on. A wait that goes on keeps its
    /// start, and one that ends is added to the time spent.
    pub fn watch(&mut self, waits: bool, now: Instant) {
        if waits {
            self.since.get_or_insert(now);
        } else if let Some(since) = self.since.take() {
            self.spent += now.saturating_duration_since(since);
        }
    }
    /// Since when the peer is waited for. One without a limit is waited for all the same.
    pub fn since(&self) -> Option<Instant> {
        self.since
    }
    /// The end of the wait there is.
    pub fn end(&self) -> Deadline {
        self.since.map_or(Deadline::NEVER, |since| self.from(since))
    }
    /// Begin anew, with nothing waited for and nothing moved.
    pub fn renew(&mut self) {
        *self = Self::new(self.budget);
    }
}

/// When a read of an upload has to end, and which of its two times that is.
pub(crate) fn first(progress: Deadline, total: Deadline) -> (Deadline, UploadLimit) {
    if progress < total {
        (progress, UploadLimit::Progress)
    } else {
        (total, UploadLimit::Total)
    }
}

#[cfg(all(test, feature = "web"))]
mod tests {
    use super::*;

    #[test]
    fn it_counts_the_wait_alone_and_until_the_next_block() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut pace = Pace::new(Duration::from_millis(100));
        assert_eq!(pace.end(), Deadline::NEVER);
        pace.watch(true, at(0));
        assert_eq!(pace.end(), Deadline::at(at(100)));
        // Less than a block changes nothing.
        pace.moved(BLOCK - 1);
        pace.watch(true, at(10));
        assert_eq!(pace.end(), Deadline::at(at(100)));
        // This side is what holds it up, and that time is not the peer's.
        pace.watch(false, at(40));
        assert_eq!((pace.end(), pace.since()), (Deadline::NEVER, None));
        // Asking for the end of a wait begins none.
        assert_eq!(pace.from(at(500)), Deadline::at(at(560)));
        assert_eq!(pace.end(), Deadline::NEVER);
        pace.watch(true, at(1000));
        assert_eq!(pace.end(), Deadline::at(at(1060)));
        pace.moved(1);
        pace.watch(true, at(1050));
        assert_eq!(pace.end(), Deadline::at(at(1150)));
    }

    #[test]
    fn what_crosses_a_block_counts_towards_the_next() {
        let start = Instant::now();
        let mut pace = Pace::new(Duration::from_secs(1));
        pace.moved(BLOCK - 1);
        pace.moved(BLOCK);
        pace.watch(true, start);
        pace.moved(1);
        assert_eq!(pace.end(), Deadline::NEVER);
        // Unless all of it begins anew.
        pace.moved(BLOCK - 1);
        pace.renew();
        pace.watch(true, start);
        pace.moved(1);
        assert_eq!(pace.since(), Some(start));
    }

    #[test]
    fn a_wait_without_a_limit_is_a_wait() {
        let start = Instant::now();
        let mut pace = Pace::new(Duration::MAX);
        for second in 1..3 {
            pace.watch(true, start);
            assert_eq!((pace.end(), pace.since()), (Deadline::NEVER, Some(start)));
            pace.watch(false, start + Duration::from_secs(second));
        }
        let end = Deadline::at(start);
        assert_eq!(first(end, end), (end, UploadLimit::Total));
        assert_eq!(first(end, Deadline::NEVER), (end, UploadLimit::Progress));
    }
}
