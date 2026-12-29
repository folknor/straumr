#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use std::num::NonZeroU32;
use std::time::{Duration, Instant};

#[cfg(feature = "stream")]
mod ask;
#[cfg(feature = "stream")]
pub use context::apart;
mod clock;
mod context;
pub use context::{discard_foreign, foreign, repoll};
mod locks;
#[cfg(feature = "stream")]
mod loss;
#[cfg(feature = "stream")]
mod over;
mod sleeper;
#[cfg(feature = "stream")]
mod socks;
#[cfg(feature = "stream")]
pub use socks::{Socks4Reply, Socks5Reply, SocksReply};
#[cfg(feature = "socket")]
mod socket;
#[cfg(feature = "socket")]
#[doc(hidden)]
pub mod sockets;
mod system;
#[cfg(feature = "tcp")]
#[doc(hidden)]
pub mod tcp;
mod timer;
mod tuning;
#[cfg(all(unix, feature = "tokio-socket"))]
mod unix;
#[cfg(feature = "stream")]
mod waits;
#[doc(hidden)]
#[cfg(feature = "stream")]
pub use ask::put_off;
#[cfg(feature = "stream")]
pub use ask::{Asked, ask, come_again};
#[cfg(feature = "tokio")]
pub use clock::TokioClock;
pub use clock::{
    Alarm, Arm, Clock, Cutoff, CutoffSource, Sleep, WallClock, keeps_system_time, now, same_time,
    unix,
};
#[cfg(feature = "stream")]
pub use loss::{
    LAST_ANSWER_TIME, ask_past_loss, read_past_loss, read_until_loss, say_loss, simultaneous_loss,
    waits_past_loss,
};
#[doc(hidden)]
#[cfg(feature = "stream")]
pub use over::known;
#[cfg(feature = "stream")]
pub use over::{ended_by, lasting, over, poll_again, poll_stream, terminal_timeout};
pub use sleeper::{Alone, SleepOutcome, Sleeper, Watched};
#[cfg(feature = "socket")]
pub use socket::{HandoffError, Prepared, Socket, TimedSocket};
pub use system::SystemClock;
pub use timer::{BlockingClock, SystemWake, Timer, TimerWait};
#[cfg(all(unix, feature = "tokio-socket"))]
pub use unix::UnixStream;
#[cfg(feature = "stream")]
pub use waits::{
    Bound, BoundedIo, Budget, Cut, Exchanged, Operation, Opportunity, Step, TransportTimeout,
    TransportWaits, Until, Watch, Way, WritePolicy, deferred, exchange, is_deferred,
    is_news_of_loss, is_recalled, news_of_loss, recalled, without_waiting,
};

/// The longest step in waiting for a deadline. Some timers refuse or overflow
/// on a distant instant, though the clock can represent it.
pub const MAX_WAIT: Duration = crate::tuning::MAX_WAIT;

/// How often a wait that nothing may wake looks for a reason to end. Sibling crates depend on it.
#[doc(hidden)]
pub const SAMPLE: Duration = crate::tuning::SAMPLE;

/// The timeout, or None for [`Duration::MAX`], which turns it off.
///
/// ```
/// use std::time::Duration;
///
/// assert_eq!(straumr_time::limit(Duration::MAX), None);
/// let long = Duration::from_secs(u64::MAX);
/// assert_eq!(straumr_time::limit(long), Some(long));
/// ```
#[must_use]
pub const fn limit(timeout: Duration) -> Option<Duration> {
    if timeout.as_nanos() == Duration::MAX.as_nanos() {
        None
    } else {
        Some(timeout)
    }
}

/// One bounded wait, including when an indefinite wait needs periodic polling.
#[must_use]
pub fn wait_step(left: Duration) -> Duration {
    left.min(MAX_WAIT)
}

/// Growing pauses for polling, with a ceiling.
///
/// How fast they grow decides how late the end of a thing is seen, against how long it took:
/// where they double that can be as long again, and where they grow by an eighth it is about
/// an eighth.
#[derive(Clone, Debug)]
pub struct Backoff {
    next: Duration,
    longest: Duration,
    part: NonZeroU32,
}

impl Backoff {
    /// Each pause is longer than the one before by one `part`-th of it, rounded down, and by
    /// a nanosecond at least: a `part` of 1 doubles them. None is longer than `longest`, the
    /// first one included.
    #[must_use]
    pub fn new(first: Duration, longest: Duration, part: NonZeroU32) -> Self {
        Self {
            next: first.min(longest),
            longest,
            part,
        }
    }

    #[must_use]
    pub fn pause(&mut self) -> Duration {
        let pause = self.next;
        let more = (pause / self.part.get()).max(Duration::from_nanos(1));
        self.next = pause.saturating_add(more).min(self.longest);
        pause
    }
}

/// A duration that is not zero, for what is done again at that interval, and for a
/// timeout that would leave no time for anything.
///
/// ```
/// use std::time::Duration;
/// use straumr_time::NonZeroDuration;
///
/// assert_eq!(NonZeroDuration::new(Duration::ZERO), None);
/// let tick = Duration::from_nanos(1);
/// assert_eq!(NonZeroDuration::new(tick).unwrap().get(), tick);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroDuration(Duration);

impl NonZeroDuration {
    /// Off, as a timeout: that of [`Duration::MAX`].
    pub const MAX: Self = Self(Duration::MAX);

    #[must_use]
    pub const fn new(duration: Duration) -> Option<Self> {
        if duration.is_zero() {
            None
        } else {
            Some(Self(duration))
        }
    }

    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// An optional timeout. A measured span can use the entire duration range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Timeout {
    Off,
    After(Duration),
}

impl Timeout {
    pub const fn decode(value: Duration) -> Self {
        match limit(value) {
            None => Self::Off,
            Some(value) => Self::After(value),
        }
    }

    /// Encode for duration-based settings. Only here must the largest
    /// measured span round down a nanosecond to remain finite.
    pub fn encode(self) -> Duration {
        match self {
            Self::Off => Duration::MAX,
            Self::After(span) => span.min(Duration::MAX - Duration::from_nanos(1)),
        }
    }

    pub fn starting(self, start: Instant) -> Deadline {
        match self {
            Self::Off => Deadline::NEVER,
            Self::After(span) => Deadline::after_finite(start, span),
        }
    }

    pub fn share(self, count: NonZeroU32) -> Self {
        match self {
            Self::Off => Self::Off,
            Self::After(span) => Self::After(span / count.get()),
        }
    }
}

/// A recurring timer has a positive, finite period.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Interval(Duration);

impl Interval {
    pub const fn new(period: NonZeroDuration) -> Option<Self> {
        match limit(period.get()) {
            None => None,
            Some(value) => Some(Self(value)),
        }
    }

    pub const fn get(self) -> Duration {
        self.0
    }
}

/// When something ends, if ever. [`Deadline::NEVER`] is later than every
/// instant.
///
/// ```
/// use std::time::{Duration, Instant};
/// use straumr_time::Deadline;
///
/// let now = Instant::now();
/// let soon = Deadline::after(now, Duration::from_secs(1));
/// let off = Deadline::after(now, Duration::MAX);
/// assert_eq!(off, Deadline::NEVER);
/// assert_eq!(soon.min(off), soon);
/// assert_eq!(soon.left(now), Duration::from_secs(1));
/// assert!(!off.passed(now));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline(End);

// The derived order makes `Never` the latest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum End {
    At(Instant),
    Never,
}

impl Deadline {
    /// Nothing ends.
    pub const NEVER: Self = Self(End::Never);

    #[must_use]
    pub const fn at(end: Instant) -> Self {
        Self(End::At(end))
    }

    /// `timeout` after `start`: never for [`Duration::MAX`], and for a finite
    /// timeout past the end of the clock the last instant it can represent.
    #[must_use]
    pub fn after(start: Instant, timeout: Duration) -> Self {
        Timeout::decode(timeout).starting(start)
    }

    // A measured interval between two instants is finite even at Duration::MAX.
    fn after_finite(start: Instant, span: Duration) -> Self {
        Self::at(
            start
                .checked_add(span)
                .unwrap_or_else(|| last_instant(start, span)),
        )
    }

    /// None if it never ends.
    #[must_use]
    pub const fn instant(self) -> Option<Instant> {
        match self.0 {
            End::At(end) => Some(end),
            End::Never => None,
        }
    }

    #[must_use]
    pub fn passed(self, now: Instant) -> bool {
        self.instant().is_some_and(|end| now >= end)
    }

    /// The time left, as a timeout: [`Duration::MAX`] if it never ends, and
    /// zero once it has passed. A finite span of exactly [`Duration::MAX`]
    /// is rounded down one nanosecond to keep the timeout finite.
    /// Divide a deadline with [`share`](Self::share),
    /// since a fraction of `Duration::MAX` is no longer off.
    #[must_use]
    pub fn left(self, now: Instant) -> Duration {
        self.remaining(now).encode()
    }

    /// Exact remaining span, before encoding for a duration-based setting.
    pub fn remaining(self, now: Instant) -> Timeout {
        match self.instant() {
            None => Timeout::Off,
            Some(end) => Timeout::After(end.saturating_duration_since(now)),
        }
    }

    /// The first of `count` equal parts of the time left. Every part of never
    /// is never.
    #[must_use]
    pub fn share(self, now: Instant, count: NonZeroU32) -> Self {
        match self.instant() {
            None => self,
            Some(end) if end <= now => self,
            Some(_) => self.remaining(now).share(count).starting(now),
        }
    }

    /// One bounded wait, zero after expiry and None for an indefinite wait.
    #[must_use]
    pub fn step(self, now: Instant) -> Option<Duration> {
        self.instant()
            .map(|end| wait_step(end.saturating_duration_since(now)))
    }

    /// The instant to arm a timer for, at most [`MAX_WAIT`] ahead of `now`,
    /// or None if there is nothing to arm. Ask again when that instant comes
    /// before the deadline does.
    #[must_use]
    pub fn wake(self, now: Instant) -> Option<Instant> {
        let end = self.instant()?;
        Some(now.checked_add(MAX_WAIT).map_or(end, |far| far.min(end)))
    }
}

impl From<Instant> for Deadline {
    fn from(end: Instant) -> Self {
        Self::at(end)
    }
}

/// The last instant the clock can represent, given that `start + beyond` is
/// not one.
fn last_instant(start: Instant, beyond: Duration) -> Instant {
    let mut fits = Duration::ZERO;
    let mut overflows = beyond;
    let mut last = start;
    while overflows - fits > Duration::from_nanos(1) {
        let middle = fits + (overflows - fits) / 2;
        if let Some(instant) = start.checked_add(middle) {
            last = instant;
            fits = middle;
        } else {
            overflows = middle;
        }
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_grow_by_their_part_up_to_the_longest() {
        const MOST: Duration = Duration::MAX;
        let ns = Duration::from_nanos;
        for (first, longest, part, expected) in [
            (ns(2), ns(9), 1, [ns(2), ns(4), ns(8), ns(9), ns(9)]),
            (
                ns(80),
                ns(100),
                8,
                [ns(80), ns(90), ns(100), ns(100), ns(100)],
            ),
            // Rounded down.
            (
                ns(100),
                MOST,
                8,
                [ns(100), ns(112), ns(126), ns(141), ns(158)],
            ),
            // Never stuck below the longest.
            (ns(1), MOST, 8, [ns(1), ns(2), ns(3), ns(4), ns(5)]),
            (ns(0), MOST, 1, [ns(0), ns(1), ns(2), ns(4), ns(8)]),
            (ns(7), MOST, u32::MAX, [ns(7), ns(8), ns(9), ns(10), ns(11)]),
            (ns(9), ns(5), 1, [ns(5); 5]),
            (ns(9), ns(0), 1, [ns(0); 5]),
            // No sum overflows.
            (
                MOST / 4 * 3,
                MOST,
                1,
                [MOST / 4 * 3, MOST, MOST, MOST, MOST],
            ),
            (
                MOST - ns(1),
                MOST,
                8,
                [MOST - ns(1), MOST, MOST, MOST, MOST],
            ),
        ] {
            let mut pauses = Backoff::new(first, longest, NonZeroU32::new(part).unwrap());
            let found = [(); 5].map(|()| pauses.pause());
            assert_eq!(found, expected, "{first:?} {longest:?} {part}");
        }
    }

    const TICK: Duration = Duration::from_nanos(1);

    #[test]
    fn only_the_maximum_is_off() {
        let now = Instant::now();
        assert_eq!(Deadline::after(now, Duration::MAX), Deadline::NEVER);
        let almost = Deadline::after(now, Duration::MAX - TICK);
        let last = almost.instant().unwrap();
        assert!(last > now + MAX_WAIT);
        assert!(almost < Deadline::NEVER);
        // The same end from a later start, and nothing beyond it. The platform
        // clock can be coarser than a nanosecond, so step by a microsecond.
        assert!(last.checked_add(Duration::from_micros(1)).is_none());
        assert_eq!(
            Deadline::after(now + MAX_WAIT, Duration::MAX - TICK),
            almost
        );
        assert_eq!(Deadline::after(now, Duration::ZERO), Deadline::at(now));
    }

    #[test]
    fn never_does_not_pass_or_divide() {
        let now = Instant::now();
        let never = Deadline::NEVER;
        assert!(!never.passed(now));
        assert_eq!(never.left(now), Duration::MAX);
        assert_eq!(never.share(now, NonZeroU32::new(3).unwrap()), never);
        assert_eq!(never.step(now), None);
        assert_eq!(never.wake(now), None);
        // What is left makes the same deadline again.
        assert_eq!(Deadline::after(now, never.left(now)), never);
    }

    #[test]
    fn the_full_span_of_a_clock_stays_finite() {
        let half = NonZeroU32::new(2).unwrap();
        assert_eq!(
            Timeout::After(Duration::MAX).share(half),
            Timeout::After(Duration::MAX / 2)
        );
        assert_eq!(Timeout::decode(Duration::MAX).share(half), Timeout::Off);
        assert_eq!(Interval::new(NonZeroDuration::MAX), None);
        let last = Deadline::after(Instant::now(), Duration::MAX - TICK);
        let end = last.instant().unwrap();
        // Only clocks with the full range of signed seconds and nanoseconds
        // can have two instants this far apart.
        if let Some(first) = end.checked_sub(Duration::MAX) {
            assert_eq!(last.left(first), Duration::MAX - TICK);
            assert_ne!(Deadline::after(first, last.left(first)), Deadline::NEVER);
            assert_eq!(last.share(first, NonZeroU32::new(1).unwrap()), last);
        }
    }

    #[test]
    fn a_finite_deadline_passes_and_divides() {
        let now = Instant::now();
        let end = Deadline::after(now, Duration::from_secs(6));
        assert_eq!(
            end.share(now, NonZeroU32::new(3).unwrap()),
            Deadline::after(now, Duration::from_secs(2))
        );
        assert_eq!(end.share(now, NonZeroU32::new(1).unwrap()), end);
        let late = now + Duration::from_secs(6);
        assert!(!end.passed(late - Duration::from_micros(1)));
        assert!(end.passed(late));
        assert_eq!(end.left(late + MAX_WAIT), Duration::ZERO);
        assert_eq!(end.share(late + MAX_WAIT, NonZeroU32::new(2).unwrap()), end);
        let half =
            Deadline::after(now, Duration::MAX - TICK).share(now, NonZeroU32::new(2).unwrap());
        assert!(half < Deadline::NEVER && half > end);
    }

    #[test]
    fn a_wake_is_never_more_than_one_wait_ahead() {
        let now = Instant::now();
        let near = Deadline::after(now, Duration::from_secs(1));
        assert_eq!(near.wake(now), near.instant());
        let far = Deadline::after(now, MAX_WAIT * 2);
        assert_eq!(far.step(now), Some(MAX_WAIT));
        assert_eq!(near.step(now + MAX_WAIT), Some(Duration::ZERO));
        assert_eq!(far.wake(now), Some(now + MAX_WAIT));
        assert_eq!(far.wake(now + MAX_WAIT), far.instant());
        // Close to the end of the clock a whole wait does not fit.
        let last = Deadline::after(now, Duration::MAX - TICK);
        let end = last.instant().unwrap();
        assert_eq!(last.wake(end - Duration::from_secs(1)), Some(end));
        assert_eq!(last.wake(now), Some(now + MAX_WAIT));
    }
}
