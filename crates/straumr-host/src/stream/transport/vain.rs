use std::time::Duration;

/// Why a wait for a transport came back.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woke {
    /// The transport claims to be ready, or it has failed in a way that the next attempt is to find
    /// out about. That can be a mistake, which [`Vain`] looks out for.
    MaybeReady,
    /// Nothing but time has passed. That need not be all the time there was: whoever waits tries
    /// again and has the end of it itself.
    NothingSeen,
}

/// Tells a transport that says it is ready and is not. One wait proves nothing, since another
/// reader can be faster. But the second in a row that ended at once and led nowhere has whoever
/// waits leave the transport alone for a while, or the thread would spin.
///
/// It only counts. Whoever has it keeps the time, and pauses for no longer than it may wait.
#[derive(Debug)]
pub struct Vain {
    /// A wait that took so long is one that waited.
    pace: Duration,
    /// The last wait said at once that the transport is ready, and no attempt has shown yet
    /// whether that is so.
    at_once: bool,
    in_a_row: u32,
}

impl Vain {
    #[must_use]
    pub const fn new(pace: Duration) -> Self {
        Self {
            pace,
            at_once: false,
            in_a_row: 0,
        }
    }

    /// A wait has ended after so long. [`NothingSeen`](Woke::NothingSeen) is no lie, however short
    /// the wait was. One that was interrupted is neither, and is not told here.
    pub fn waited(&mut self, woke: Woke, took: Duration) {
        self.at_once = woke == Woke::MaybeReady && took < self.pace;
        if !self.at_once {
            self.in_a_row = 0;
        }
    }

    /// An attempt came to nothing. Whether to pause before anything else. That is asked for once
    /// at most for each wait, so whoever makes another attempt after the pause gets to wait then.
    #[must_use]
    pub fn failed(&mut self) -> bool {
        self.failed_after(u32::from(crate::tuning::MISSES - 1))
    }

    /// As [failed](Self::failed), allowing extra immediate attempts where
    /// a transport can make progress invisible to its caller.
    #[must_use]
    pub fn failed_after(&mut self, permitted: u32) -> bool {
        if !std::mem::take(&mut self.at_once) {
            return false;
        }
        self.in_a_row = self.in_a_row.saturating_add(1);
        self.in_a_row > permitted
    }

    /// Something went through.
    pub fn moved(&mut self) {
        *self = Self::new(self.pace);
    }
}
