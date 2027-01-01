//! The time of an engine on the clock of its driver.

use core::time::Duration;
use straumr_base::time::{Deadline, Reading};

/// Map an adopted engine's last sample onto the driver's monotonic clock.
/// Keeping an offset also works when the host clock cannot represent a
/// synthetic start far enough in the past.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Epoch {
    start: Reading,
    offset: Duration,
}

impl Epoch {
    pub(crate) fn new(conn: &crate::engine::Connection, start: Reading) -> Self {
        Self {
            start,
            offset: conn.last_sample(),
        }
    }
    pub(crate) fn elapsed(self, now: Reading) -> Duration {
        // Use Deadline's own saturation search, with a whole clock second
        // so sub-tick rounding cannot be confused with the end of time.
        if now.saturating_add(crate::tuning::CLOCK_STEP) == now {
            Duration::MAX
        } else {
            self.offset.saturating_add(
                now.saturating_duration_since(self.start)
                    .expect("one driver clock"),
            )
        }
    }
    pub(crate) fn deadline(self, at: Duration) -> Deadline {
        Deadline::after(self.start, at.saturating_sub(self.offset))
    }
}
