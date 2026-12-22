pub(crate) mod blocking;
#[cfg(feature = "tokio")]
pub mod tokio;

use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use straumr_time::{Alarm, Clock, Cutoff, Deadline};

/// A clock, and the one wait on it that is going on.
struct Timer(Alarm);

impl Timer {
    fn new(clock: Arc<dyn Clock>) -> Self {
        Self(Cutoff::after(clock, Duration::MAX).alarm())
    }

    fn now(&self) -> Instant {
        self.0.cutoff().clock().now()
    }

    /// Ready once `deadline` has passed. Otherwise `cx` is woken then, or
    /// earlier for a distant one.
    fn poll(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<()> {
        self.0.set(deadline);
        // The timer only wakes. It can be behind a clock that was moved. The
        // clock is asked again behind it, since making a timer can take a while.
        if self.0.cutoff().expired() || self.0.poll(cx).is_ready() || self.0.cutoff().expired() {
            return Poll::Ready(());
        }
        Poll::Pending
    }

    fn disarm(&mut self) {
        self.0.set(Deadline::NEVER);
    }
}
