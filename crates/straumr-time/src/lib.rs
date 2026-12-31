#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]

#[cfg(feature = "dns")]
pub mod dns;

use std::num::NonZeroU32;
use std::time::Duration;
mod reading;
pub use reading::{Reading, TimeBase, TimeSource};

#[cfg(feature = "stream")]
mod ask;
#[cfg(feature = "stream")]
pub use context::apart;
mod clock;

/// A socket reset can arrive as an abort on Windows. A synthetic abort
/// may instead carry our own cancellation or a terminal timeout.
#[must_use]
pub fn departed(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(error.kind(), BrokenPipe | ConnectionReset | NotConnected)
        || (error.kind() == ConnectionAborted && error.raw_os_error().is_some())
}

#[cfg(all(test, feature = "stream"))]
#[test]
fn local_aborts_are_not_departures() {
    use std::io::ErrorKind;
    assert!(!departed(&over(ErrorKind::TimedOut.into())));
    assert!(!departed(&ErrorKind::ConnectionAborted.into()));
    assert!(departed(&ErrorKind::ConnectionReset.into()));
}

mod context;
pub use context::repoll;
#[cfg(feature = "stream")]
mod ending;
mod locks;
#[cfg(feature = "stream")]
mod loss;
#[cfg(feature = "stream")]
mod over;
#[cfg(feature = "stream")]
pub use ending::{Confirmation, Delivery, OutputEnd, Punctual, WriteEnd};
mod sleeper;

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
pub use over::{
    Retry, Terminal, blocking_retry, ended_by, lasting, over, poll_again, poll_stream,
    terminal_timeout, timed_out,
};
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Timeout<T = Duration> {
    After(T),
    Off,
}

impl<T> Timeout<T> {
    #[track_caller]
    pub fn expect(self, reason: &str) -> T {
        match self {
            Self::After(value) => value,
            Self::Off => panic!("{reason}"),
        }
    }
}
impl<T> From<T> for Timeout<T> {
    fn from(value: T) -> Self {
        Self::After(value)
    }
}

impl Timeout<NonZeroDuration> {
    pub const fn get(self) -> Timeout {
        match self {
            Self::Off => Timeout::Off,
            Self::After(t) => Timeout::After(t.get()),
        }
    }
}

/// Time still available on a running budget. Only a bounded step is a span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Remaining {
    For(Duration),
    Unlimited,
}

impl From<Duration> for Remaining {
    fn from(span: Duration) -> Self {
        Self::For(span)
    }
}
impl Remaining {
    /// Elapsed time inferred from two samples of the same countdown.
    /// An unlimited budget carries no evidence of a wait.
    pub fn spent_since(self, later: Self) -> Duration {
        match (self, later) {
            (Self::For(before), Self::For(after)) => before.saturating_sub(after),
            (Self::Unlimited, Self::Unlimited) => Duration::ZERO,
            _ => panic!("different budgets"),
        }
    }

    pub fn is_zero(self) -> bool {
        self == Self::For(Duration::ZERO)
    }
    pub fn capped(self, cap: Duration) -> Duration {
        match self {
            Self::For(t) => t.min(cap),
            Self::Unlimited => cap,
        }
    }
    pub fn timeout(self) -> Timeout {
        match self {
            Self::For(t) => Timeout::After(t),
            Self::Unlimited => Timeout::Off,
        }
    }
    pub fn spend(self, elapsed: Duration) -> Self {
        match self {
            Self::For(t) => Self::For(t.saturating_sub(elapsed)),
            Self::Unlimited => self,
        }
    }
}

impl Timeout {
    pub fn is_zero(self) -> bool {
        self == Self::After(Duration::ZERO)
    }
    pub fn budget(self) -> Remaining {
        match self {
            Self::Off => Remaining::Unlimited,
            Self::After(t) => Remaining::For(t),
        }
    }

    pub fn starting(self, start: Reading) -> Deadline {
        match self {
            Self::Off => Deadline::Never,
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

/// When something ends, if ever. [`Deadline::Never`] is later than every
/// instant.
///
/// ```
/// use std::time::Duration;
/// use straumr_time::{Deadline, Reading, Timeout, Remaining};
///
/// let now = Reading::system();
/// let soon = Deadline::after(now, Duration::from_secs(1));
/// let off = Deadline::after(now, Timeout::Off);
/// assert_eq!(off, Deadline::Never);
/// assert_eq!(soon.earlier(off), Some(soon));
/// assert_eq!(soon.left(now).expect("one timer clock"), Remaining::For(Duration::from_secs(1)));
/// assert!(!off.passed(now).expect("one timer clock"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Hash, Default)]
pub enum Deadline {
    At(Reading),
    /// Later than every finite deadline.
    #[default]
    Never,
}

impl Deadline {
    /// The earlier end on a single clock. An unbounded wait belongs to any clock.
    pub fn earlier(self, other: Self) -> Option<Self> {
        Some(if self.partial_cmp(&other)?.is_le() {
            self
        } else {
            other
        })
    }
    /// The later end on a single clock.
    pub fn later(self, other: Self) -> Option<Self> {
        Some(if self.partial_cmp(&other)?.is_ge() {
            self
        } else {
            other
        })
    }
    pub fn check(self, clock: &dyn Clock) {
        if let Self::At(at) = self {
            at.check(TimeBase::of(clock));
        }
    }

    pub fn after(start: Reading, timeout: impl Into<Timeout>) -> Self {
        timeout.into().starting(start)
    }

    fn after_finite(start: Reading, span: Duration) -> Self {
        Self::At(start.saturating_add(span))
    }

    #[track_caller]
    pub fn expect(self, reason: &str) -> Reading {
        match self {
            Self::At(at) => at,
            Self::Never => panic!("{reason}"),
        }
    }

    /// None when the deadline and sample belong to different timelines.
    pub fn passed(self, now: Reading) -> Option<bool> {
        Some(self.partial_cmp(&Self::At(now))?.is_le())
    }

    /// None when the deadline and sample belong to different timelines.
    pub fn left(self, now: Reading) -> Option<Remaining> {
        Some(match self {
            Self::Never => Remaining::Unlimited,
            Self::At(at) => Remaining::For(at.saturating_duration_since(now)?),
        })
    }

    pub fn share(self, now: Reading, count: NonZeroU32) -> Option<Self> {
        Some(match self.left(now)? {
            Remaining::Unlimited | Remaining::For(Duration::ZERO) => self,
            left => left.timeout().share(count).starting(now),
        })
    }

    /// One bounded wait on this timeline. Expired deadlines yield zero.
    pub fn step(self, now: Reading) -> Option<Remaining> {
        Some(match self.left(now)? {
            Remaining::For(t) => Remaining::For(wait_step(t)),
            left => left,
        })
    }

    /// The next wake on this timeline, or None for an unrelated sample.
    pub fn wake(self, now: Reading) -> Option<Self> {
        if self == Self::Never {
            return Some(Self::Never);
        }
        self.earlier(Self::At(now.saturating_add(MAX_WAIT)))
    }
}

impl From<Reading> for Deadline {
    fn from(end: Reading) -> Self {
        Self::At(end)
    }
}

/// The last instant the clock can represent, given that `start + beyond` is
/// not one.
fn last_instant(start: Reading, beyond: Duration) -> Reading {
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
    fn even_the_maximum_is_finite() {
        let now = Reading::system();
        assert_ne!(Deadline::after(now, Duration::MAX), Deadline::Never);
        let almost = Deadline::after(now, Duration::MAX - TICK);
        let last = almost.expect("finite deadline");
        assert!(last > now + MAX_WAIT);
        assert!(almost < Deadline::Never);
        // The same end from a later start, and nothing beyond it. The platform
        // clock can be coarser than a nanosecond, so step by a microsecond.
        assert!(last.checked_add(Duration::from_micros(1)).is_none());
        assert_eq!(
            Deadline::after(now + MAX_WAIT, Duration::MAX - TICK),
            almost
        );
        assert_eq!(Deadline::after(now, Duration::ZERO), Deadline::At(now));
    }

    #[test]
    fn never_does_not_pass_or_divide() {
        let now = Reading::system();
        let never = Deadline::Never;
        assert!(!never.passed(now).expect("one timer clock"));
        assert_eq!(
            never.left(now).expect("one timer clock"),
            Remaining::Unlimited
        );
        assert_eq!(
            never
                .share(now, NonZeroU32::new(3).unwrap())
                .expect("one timer clock"),
            never
        );
        assert_eq!(
            never.step(now).expect("one timer clock"),
            Remaining::Unlimited
        );
        assert_eq!(never.wake(now).expect("one timer clock"), Deadline::Never);
        // What is left makes the same deadline again.
        assert_eq!(
            Deadline::after(now, never.left(now).expect("one timer clock").timeout()),
            never
        );
    }

    #[test]
    fn the_full_span_of_a_clock_stays_finite() {
        let half = NonZeroU32::new(2).unwrap();
        assert_eq!(
            Timeout::After(Duration::MAX).share(half),
            Timeout::After(Duration::MAX / 2)
        );
        assert_eq!(Timeout::Off.share(half), Timeout::Off);
        assert_eq!(
            Timeout::After(NonZeroDuration::new(Duration::MAX).unwrap()).get(),
            Timeout::After(Duration::MAX)
        );
        let last = Deadline::after(Reading::system(), Duration::MAX - TICK);
        let end = last.expect("finite deadline");
        // Only clocks with the full range of signed seconds and nanoseconds
        // can have two instants this far apart.
        if let Some(first) = end.checked_sub(Duration::MAX) {
            assert_eq!(
                last.left(first).expect("one timer clock"),
                Remaining::For(Duration::MAX)
            );
            assert_ne!(
                Deadline::after(first, last.left(first).expect("one timer clock").timeout()),
                Deadline::Never
            );
            assert_eq!(
                last.share(first, NonZeroU32::new(1).unwrap())
                    .expect("one timer clock"),
                last
            );
        }
    }

    #[test]
    fn a_finite_deadline_passes_and_divides() {
        let now = Reading::system();
        let end = Deadline::after(now, Duration::from_secs(6));
        assert_eq!(
            end.share(now, NonZeroU32::new(3).unwrap())
                .expect("one timer clock"),
            Deadline::after(now, Duration::from_secs(2))
        );
        assert_eq!(
            end.share(now, NonZeroU32::new(1).unwrap())
                .expect("one timer clock"),
            end
        );
        let late = now + Duration::from_secs(6);
        assert!(
            !end.passed(late - Duration::from_micros(1))
                .expect("one timer clock")
        );
        assert!(end.passed(late).expect("one timer clock"));
        assert_eq!(
            end.left(late + MAX_WAIT).expect("one timer clock"),
            Remaining::For(Duration::ZERO)
        );
        assert_eq!(
            end.share(late + MAX_WAIT, NonZeroU32::new(2).unwrap())
                .expect("one timer clock"),
            end
        );
        let half = Deadline::after(now, Duration::MAX - TICK)
            .share(now, NonZeroU32::new(2).unwrap())
            .expect("one timer clock");
        assert!(half < Deadline::Never && half > end);
    }

    #[test]
    fn a_wake_is_never_more_than_one_wait_ahead() {
        let now = Reading::system();
        let near = Deadline::after(now, Duration::from_secs(1));
        assert_eq!(near.wake(now).expect("one timer clock"), near);
        let far = Deadline::after(now, MAX_WAIT * 2);
        assert_eq!(
            far.step(now).expect("one timer clock"),
            Remaining::For(MAX_WAIT)
        );
        assert_eq!(
            near.step(now + MAX_WAIT).expect("one timer clock"),
            Remaining::For(Duration::ZERO)
        );
        assert_eq!(
            far.wake(now).expect("one timer clock"),
            Deadline::At(now + MAX_WAIT)
        );
        assert_eq!(far.wake(now + MAX_WAIT).expect("one timer clock"), far);
        // Close to the end of the clock a whole wait does not fit.
        let last = Deadline::after(now, Duration::MAX - TICK);
        let end = last.expect("finite deadline");
        assert_eq!(
            last.wake(end - Duration::from_secs(1))
                .expect("one timer clock"),
            Deadline::At(end)
        );
        assert_eq!(
            last.wake(now).expect("one timer clock"),
            Deadline::At(now + MAX_WAIT)
        );
    }
}

pub mod telemetry;
