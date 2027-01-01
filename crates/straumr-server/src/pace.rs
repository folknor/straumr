//! How fast a peer has to go on, whichever way the bytes go.
use crate::{PROGRESS_BYTES, UploadLimit, time::Deadline};
use std::time::Duration;
use straumr_base::time::{Reading, Timeout};

/// The time a peer has for each [`PROGRESS_BYTES`] bytes. It is counted only while the peer is what is
/// waited for, and starts again with every block. Bytes beyond a block count towards the next.
///
/// This only does the sums. Whether a wait whose time is up counts although something has moved
/// since is for whoever asks for the [`end`](Self::end): afterwards, as for output, or before the
/// bytes are counted, as for an upload.
pub(crate) struct Pace {
    budget: Timeout,
    /// Since when the peer is waited for, if it is.
    since: Option<Reading>,
    /// What was waited for this block before that.
    spent: Duration,
    /// Bytes of this block.
    moved: usize,
}

impl Pace {
    pub fn new(budget: Timeout) -> Self {
        Self {
            budget,
            since: None,
            spent: Duration::ZERO,
            moved: 0,
        }
    }
    /// Count bytes that have moved. Where they complete a block, the wait there was is over, and
    /// what is left of it is that for the next.
    /// Returns whether the count crossed a block boundary.
    pub fn moved(&mut self, n: usize) -> bool {
        self.moved += n;
        if self.moved >= PROGRESS_BYTES {
            self.moved %= PROGRESS_BYTES;
            self.spent = Duration::ZERO;
            self.since = None;
            true
        } else {
            false
        }
    }
    /// The end of a wait that begins at `since`. Asking begins none.
    pub fn from(&self, since: Reading) -> Deadline {
        match self.budget {
            Timeout::After(budget) => Deadline::after(since, budget.saturating_sub(self.spent)),
            // Less than no limit is still none.
            Timeout::Off => Deadline::Never,
        }
    }

    /// Say whether the peer is what is waited for from `now` on. A wait that goes on keeps its
    /// start, and one that ends is added to the time spent.
    pub fn watch(&mut self, waits: bool, now: Reading) {
        if waits {
            self.since.get_or_insert(now);
        } else if let Some(since) = self.since.take() {
            self.spent += now
                .saturating_duration_since(since)
                .expect("one connection clock");
        }
    }
    /// Since when the peer is waited for. One without a limit is waited for all the same.
    #[cfg(feature = "web")]
    pub fn since(&self) -> Option<Reading> {
        self.since
    }
    /// The end of the wait there is.
    pub fn end(&self) -> Deadline {
        self.since.map_or(Deadline::Never, |since| self.from(since))
    }
    #[cfg(feature = "web")]
    pub fn timeout(&self) -> Timeout {
        self.budget
    }
    #[cfg(feature = "web")]
    pub fn set_timeout(&mut self, timeout: Timeout) {
        if (self.budget == Timeout::Off) != (timeout == Timeout::Off) {
            *self = Self::new(timeout);
        } else {
            self.budget = timeout;
        }
    }
    /// Begin anew, with nothing waited for and nothing moved.
    pub fn renew(&mut self) {
        *self = Self::new(self.budget);
    }
    /// Before more is offered: a peer that has `taken` all there was owes nothing, and has the
    /// whole time for what comes now. That is only asked if it changes anything. Go by what the
    /// transport says of the bytes. That a call has returned says nothing: a peer that makes room
    /// for one small write after another would have all of the time for each.
    pub fn settle(&mut self, taken: impl FnOnce() -> bool) {
        if self.since.is_none() && !self.spent.is_zero() && self.budget != Timeout::Off && taken() {
            self.renew();
        }
    }
}

/// The pace of a reply, lent to a stream that sends more than there is room for in one call. Only
/// that sees a block leave in the middle of a call, and with it the time for the next begin.
pub struct Paced(pub(crate) Pace);
impl Paced {
    /// Count bytes sent on the wire and begin the next block when due.
    pub fn moved(&mut self, bytes: usize, now: Reading) {
        if self.0.moved(bytes) {
            self.0.watch(true, now);
        }
    }
    /// The current block deadline, also subject to the driver's hard end.
    pub fn end(&self) -> Deadline {
        self.0.end()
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
        let start = Reading::system();
        let at = |ms| start + Duration::from_millis(ms);
        let mut pace = Pace::new(Timeout::After(Duration::from_millis(100)));
        assert_eq!(pace.end(), Deadline::Never);
        pace.watch(true, at(0));
        assert_eq!(pace.end(), Deadline::At(at(100)));
        // Less than a block changes nothing.
        pace.moved(PROGRESS_BYTES - 1);
        pace.watch(true, at(10));
        assert_eq!(pace.end(), Deadline::At(at(100)));
        // This side is what holds it up, and that time is not the peer's.
        pace.watch(false, at(40));
        assert_eq!((pace.end(), pace.since()), (Deadline::Never, None));
        // Asking for the end of a wait begins none.
        assert_eq!(pace.from(at(500)), Deadline::At(at(560)));
        assert_eq!(pace.end(), Deadline::Never);
        pace.watch(true, at(1000));
        assert_eq!(pace.end(), Deadline::At(at(1060)));
        pace.moved(1);
        pace.watch(true, at(1050));
        assert_eq!(pace.end(), Deadline::At(at(1150)));
    }

    #[test]
    fn what_crosses_a_block_counts_towards_the_next() {
        let start = Reading::system();
        let mut pace = Pace::new(Timeout::After(Duration::from_secs(1)));
        pace.moved(PROGRESS_BYTES - 1);
        pace.moved(PROGRESS_BYTES);
        pace.watch(true, start);
        pace.moved(1);
        assert_eq!(pace.end(), Deadline::Never);
        // Unless all of it begins anew.
        pace.moved(PROGRESS_BYTES - 1);
        pace.renew();
        pace.watch(true, start);
        pace.moved(1);
        assert_eq!(pace.since(), Some(start));
    }

    #[test]
    fn a_peer_that_has_taken_everything_owes_nothing() {
        let start = Reading::system();
        let at = |ms| start + Duration::from_millis(ms);
        let mut pace = Pace::new(Timeout::After(Duration::from_millis(100)));
        // It has not been waited for.
        pace.settle(|| panic!("nothing to forgive"));
        pace.watch(true, at(0));
        pace.settle(|| panic!("it is being waited for"));
        pace.moved(PROGRESS_BYTES - 1);
        pace.watch(false, at(60));
        pace.settle(|| false);
        assert_eq!(pace.from(at(100)), Deadline::At(at(140)));
        pace.settle(|| true);
        assert_eq!(pace.from(at(100)), Deadline::At(at(200)));
        // Nor does what it took before count for the block that begins.
        assert!(!pace.moved(1));
    }

    #[test]
    fn a_wait_without_a_limit_is_a_wait() {
        let start = Reading::system();
        let mut pace = Pace::new(Timeout::Off);
        for second in 1..3 {
            pace.watch(true, start);
            assert_eq!((pace.end(), pace.since()), (Deadline::Never, Some(start)));
            pace.watch(false, start + Duration::from_secs(second));
        }
        let end = Deadline::At(start);
        assert_eq!(first(end, end), (end, UploadLimit::Total));
        assert_eq!(first(end, Deadline::Never), (end, UploadLimit::Progress));
    }
}
