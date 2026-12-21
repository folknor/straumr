//! A `straumr_http::Clock` that counts what the client asks of it, over
//! the system clock, so the idle workload can say how many timers its
//! connections armed and how many of them fired.
//!
//! * `armed`: every timer constructed (`sleep_on` and `sleep_until`).
//! * `cancelled`: every timer dropped before it fired. The session pump
//!   replaces its timer whenever its next deadline moves, and that drops
//!   the old one, so replacements are counted here, as are timers dropped
//!   when an exchange or a connection ends.
//! * `fired`: every timer that completed, counted once, on the first poll
//!   that found it ready.
//! * `polls`: every poll of a timer, ready or not: how often a task looked
//!   at one, whatever woke it.
//! * `reads`: every `now` and `now_on`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Instant;
use straumr_http::{Clock, Driver, Sleep, SystemClock};

/// The counts, shared by the clock and every timer it made.
#[derive(Default)]
pub struct Timers {
    armed: AtomicU64,
    cancelled: AtomicU64,
    fired: AtomicU64,
    polls: AtomicU64,
    reads: AtomicU64,
}

/// One reading of [`Timers`].
#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub armed: u64,
    pub cancelled: u64,
    pub fired: u64,
    pub polls: u64,
    pub reads: u64,
}

impl Timers {
    pub fn snapshot(&self) -> Counts {
        Counts {
            armed: self.armed.load(Relaxed),
            cancelled: self.cancelled.load(Relaxed),
            fired: self.fired.load(Relaxed),
            polls: self.polls.load(Relaxed),
            reads: self.reads.load(Relaxed),
        }
    }
}

impl Counts {
    /// The change from `earlier` to `self`.
    #[must_use]
    pub fn since(self, earlier: Self) -> Self {
        Self {
            armed: self.armed.saturating_sub(earlier.armed),
            cancelled: self.cancelled.saturating_sub(earlier.cancelled),
            fired: self.fired.saturating_sub(earlier.fired),
            polls: self.polls.saturating_sub(earlier.polls),
            reads: self.reads.saturating_sub(earlier.reads),
        }
    }
}

/// The system clock, counted into `timers`.
pub struct CountingClock {
    timers: Arc<Timers>,
}

impl CountingClock {
    pub fn new(timers: &Arc<Timers>) -> Self {
        Self {
            timers: Arc::clone(timers),
        }
    }

    fn arm(&self, inner: Sleep) -> Sleep {
        self.timers.armed.fetch_add(1, Relaxed);
        Box::pin(Counted {
            inner,
            timers: Arc::clone(&self.timers),
            fired: false,
        })
    }
}

impl Clock for CountingClock {
    fn now(&self) -> Instant {
        self.timers.reads.fetch_add(1, Relaxed);
        SystemClock.now()
    }

    fn sleep_until(&self, deadline: Instant) -> Sleep {
        self.arm(SystemClock.sleep_until(deadline))
    }

    fn now_on(&self, driver: Driver) -> Instant {
        self.timers.reads.fetch_add(1, Relaxed);
        SystemClock.now_on(driver)
    }

    fn sleep_on(&self, deadline: Instant, driver: Driver) -> Sleep {
        self.arm(SystemClock.sleep_on(deadline, driver))
    }
}

/// A system timer with its completion and early drop counted.
struct Counted {
    inner: Sleep,
    timers: Arc<Timers>,
    fired: bool,
}

impl Future for Counted {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        this.timers.polls.fetch_add(1, Relaxed);
        match this.inner.as_mut().poll(cx) {
            Poll::Ready(()) => {
                if !this.fired {
                    this.fired = true;
                    this.timers.fired.fetch_add(1, Relaxed);
                }
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        if !self.fired {
            self.timers.cancelled.fetch_add(1, Relaxed);
        }
    }
}
