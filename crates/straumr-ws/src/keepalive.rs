//! Keepalive and timeouts without a clock: the caller passes its monotonic
//! time in milliseconds to [`Connection::on_time`](crate::Connection::on_time)
//! and asks [`Connection::next_deadline`](crate::Connection::next_deadline)
//! when to call again, so an idle connection costs no CPU.

use core::{num::NonZeroU64, ops::Add, time::Duration};

/// A point on the caller's monotonic clock, in milliseconds. Only
/// differences matter; the origin is the caller's. Arithmetic saturates.
///
/// # Examples
///
/// ```
/// use core::time::Duration;
/// use straumr_ws::Millis;
///
/// let t = Millis(1_000) + Duration::from_secs(30);
/// assert_eq!(t, Millis(31_000));
/// assert_eq!(Millis(u64::MAX) + Duration::from_secs(1), Millis(u64::MAX));
/// assert_eq!(Millis::from_duration(Duration::from_millis(1500)).as_u64(), 1500);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Millis(pub u64);

impl Millis {
    /// A time from a duration since the caller's origin (for example
    /// `Instant::now() - start`), saturating at `u64::MAX` milliseconds.
    ///
    /// # Examples
    ///
    /// See [`Millis`].
    #[must_use]
    pub fn from_duration(since_origin: Duration) -> Self {
        Self(u64::try_from(since_origin.as_millis()).unwrap_or(u64::MAX))
    }

    /// The milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Millis(7).as_u64(), 7);
    /// ```
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl Add<Duration> for Millis {
    type Output = Self;

    fn add(self, d: Duration) -> Self {
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        Self(self.0.saturating_add(ms))
    }
}

/// Keepalive and timeout settings of a connection.
///
/// | Setting | Default | Effect when due |
/// |---|---|---|
/// | [`ping_interval`](Self::with_ping_interval) | off | no frame arrived for this long: queue a Ping carrying the time |
/// | [`idle_timeout`](Self::with_idle_timeout) | off | no byte arrived for this long: fail with [`IdleTimeout`](crate::WsError::IdleTimeout), Close 1001 queued |
/// | [`close_timeout`](Self::with_close_timeout) | 5 s | this end sent Close and the peer did not answer: fail with [`CloseTimeout`](crate::WsError::CloseTimeout), nothing more sent |
/// | [`message_timeout`](Self::with_message_timeout) | 60 s | a data message, or a frame header or control frame, stayed incomplete this long: fail with [`MessageTimeout`](crate::WsError::MessageTimeout), Close 1008 queued |
///
/// Pass [`Duration::MAX`] to turn a timer off.
///
/// Times are measured between calls to
/// [`on_time`](crate::Connection::on_time), so precision is the spacing of
/// those calls: call it after each read and at
/// [`next_deadline`](crate::Connection::next_deadline).
///
/// # Examples
///
/// ```
/// use core::time::Duration;
/// use straumr_ws::Keepalive;
///
/// // A Ping every 30 s, give up after 75 s of silence.
/// let k = Keepalive::new()
///     .with_ping_interval(Duration::from_secs(30))
///     .with_idle_timeout(Duration::from_secs(75));
/// assert_eq!(k.close_timeout(), Some(Duration::from_secs(5)));
/// assert_eq!(k.message_timeout(), Some(Duration::from_secs(60)));
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Keepalive {
    ping: Option<Duration>,
    idle: Option<Duration>,
    close: Option<Duration>,
    message: Option<Duration>,
}

impl Default for Keepalive {
    fn default() -> Self {
        Self::new()
    }
}

impl Keepalive {
    /// Pings and the idle timeout off; close timeout 5 s; message timeout
    /// 60 s, so a peer that starts a message and stops sending does not
    /// hold the connection's reassembly buffer for as long as the TCP
    /// connection lives.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    ///
    /// let k = straumr_ws::Keepalive::new();
    /// assert_eq!((k.ping_interval(), k.idle_timeout()), (None, None));
    /// assert_eq!(k.close_timeout(), Some(Duration::from_secs(5)));
    /// assert_eq!(k.message_timeout(), Some(Duration::from_secs(60)));
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ping: None,
            idle: None,
            close: Some(Duration::from_secs(5)),
            message: Some(Duration::from_secs(60)),
        }
    }

    /// Queue a Ping when no frame has arrived for `interval`. Its 8-byte
    /// payload is the `on_time` value (big-endian milliseconds), so the
    /// Pong's round trip can be measured.
    ///
    /// # Examples
    ///
    /// See [`Keepalive`].
    #[must_use]
    pub const fn with_ping_interval(mut self, interval: Duration) -> Self {
        self.ping = Some(interval);
        self
    }

    /// Fail the connection when no byte has arrived for `timeout`. Set it
    /// above the ping interval plus a round trip.
    ///
    /// It measures what was received, not whether a Ping was answered. The
    /// drivers judge it when a read finds nothing: a caller that stayed away
    /// longer than `timeout` still gets what arrived meanwhile, and loses a
    /// peer that sent nothing.
    ///
    /// # Examples
    ///
    /// See [`Keepalive`].
    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle = Some(timeout);
        self
    }

    /// How long to wait for the peer's Close after this end sent one.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// let k = straumr_ws::Keepalive::new().with_close_timeout(Duration::from_secs(1));
    /// assert_eq!(k.close_timeout(), Some(Duration::from_secs(1)));
    /// ```
    #[must_use]
    pub const fn with_close_timeout(mut self, timeout: Duration) -> Self {
        self.close = Some(timeout);
        self
    }

    /// Fail a data message that stays incomplete longer than `timeout`
    /// (a slow-message attack holds the message budget otherwise), and a
    /// frame header or control frame that does. Pings and continuations
    /// inside a message do not extend its time. The timeout is found at the
    /// first check after it passed, so a message whose last bytes are read
    /// before that check is still delivered. The default 60 s takes a full default 16 MiB message at 2.3 Mbit/s or
    /// faster; raise it for larger or slower messages, or pass
    /// [`Duration::MAX`] to never time a message out.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// let k = straumr_ws::Keepalive::new().with_message_timeout(Duration::from_secs(10));
    /// assert_eq!(k.message_timeout(), Some(Duration::from_secs(10)));
    /// ```
    #[must_use]
    pub const fn with_message_timeout(mut self, timeout: Duration) -> Self {
        self.message = Some(timeout);
        self
    }

    /// The ping interval.
    ///
    /// # Examples
    ///
    /// See [`Keepalive::new`].
    #[must_use]
    pub const fn ping_interval(&self) -> Option<Duration> {
        self.ping
    }

    /// The idle timeout.
    ///
    /// # Examples
    ///
    /// See [`Keepalive::new`].
    #[must_use]
    pub const fn idle_timeout(&self) -> Option<Duration> {
        self.idle
    }

    /// The close timeout.
    ///
    /// # Examples
    ///
    /// See [`Keepalive`].
    #[must_use]
    pub const fn close_timeout(&self) -> Option<Duration> {
        self.close
    }

    /// The message timeout.
    ///
    /// # Examples
    ///
    /// See [`Keepalive::new`].
    #[must_use]
    pub const fn message_timeout(&self) -> Option<Duration> {
        self.message
    }
}

/// What [`Connection::on_time`](crate::Connection::on_time) did.
///
/// # Examples
///
/// See [`Connection::on_time`](crate::Connection::on_time).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tick {
    /// Nothing was due.
    Nothing,
    /// A keepalive Ping was queued: write the output.
    PingQueued,
}

/// Milliseconds stored offset by one so optional clock values fit in a
/// word. Values above the representable range saturate at its endpoint.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClockMillis(NonZeroU64);

impl ClockMillis {
    pub(crate) fn new(time: Millis) -> Self {
        Self(NonZeroU64::new(time.0.saturating_add(1)).expect("offset is nonzero"))
    }

    pub(crate) fn millis(self) -> Millis {
        Millis(self.0.get() - 1)
    }
}

/// A configured delay in milliseconds.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Timeout {
    Off,
    After(ClockMillis),
}

impl Timeout {
    fn from_duration(duration: Option<Duration>) -> Self {
        match duration {
            None | Some(Duration::MAX) => Self::Off,
            Some(duration) => Self::After(ClockMillis::new(Millis::from_duration(duration))),
        }
    }

    pub(crate) fn deadline(self, start: Millis) -> Option<Millis> {
        match self {
            Self::Off => None,
            Self::After(delay) => Some(Millis(start.0.saturating_add(delay.millis().0))),
        }
    }
}

/// Once armed, the absolute deadline replaces the configured delay. It
/// survives both a change of keepalive and a change of connection phase.
#[derive(Clone, Copy, Debug)]
enum CloseTimer {
    Waiting(Timeout),
    Running(Millis),
}

/// The connection's clock state in the caller's milliseconds. A driver
/// can also supply the instant of a Close or failure between ticks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    pub(crate) ping: Timeout,
    pub(crate) idle: Timeout,
    close: CloseTimer,
    pub(crate) message: Timeout,
    /// The last tick that saw new input bytes (or the first tick).
    pub(crate) last_rx: Option<ClockMillis>,
    /// Whether a keepalive Ping went out since the last input.
    pub(crate) ping_sent: bool,
    /// The message in progress, keyed by the messages received before it.
    pub(crate) message_timer: ProgressTimer,
    /// An incomplete frame header or control frame, keyed by the frames
    /// received before it.
    pub(crate) partial_timer: ProgressTimer,
    /// The latest time seen; a clock that goes backwards is treated as no
    /// time passing.
    pub(crate) now: Millis,
}

/// A connection's timers start as [`Keepalive::new`]'s: no Ping, no idle
/// timeout, the 5 s close timeout and the 60 s message timeout, so a
/// connection whose peer never answers its Close, or never finishes a
/// message, is released without any configuration.
impl Default for Clock {
    fn default() -> Self {
        Self {
            ping: Timeout::Off,
            idle: Timeout::Off,
            close: CloseTimer::Waiting(Timeout::from_duration(Keepalive::new().close)),
            message: Timeout::from_duration(Keepalive::new().message),
            last_rx: None,
            ping_sent: false,
            message_timer: ProgressTimer::default(),
            partial_timer: ProgressTimer::default(),
            now: Millis(0),
        }
    }
}

impl Clock {
    pub(crate) fn start_ending(&mut self, now: Duration) {
        if let CloseTimer::Waiting(delay) = self.close {
            // Round the start up and observations down so a fraction of a
            // millisecond at the transition cannot shorten the wait.
            let ms = u64::try_from(now.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
            if let Some(at) = delay.deadline(Millis(ms).max(self.now)) {
                self.close = CloseTimer::Running(at);
            }
        }
    }

    pub(crate) fn close_deadline(&self) -> Option<Millis> {
        match self.close {
            CloseTimer::Waiting(_) => None,
            CloseTimer::Running(at) => Some(at),
        }
    }

    /// Before the first tick after a sans-IO Close, project from the
    /// latest observation without starting the timer.
    pub(crate) fn next_close(&self) -> Option<Millis> {
        match self.close {
            CloseTimer::Waiting(delay) => delay.deadline(self.now),
            CloseTimer::Running(at) => Some(at),
        }
    }

    pub(crate) fn set(&mut self, k: Keepalive) {
        self.ping = Timeout::from_duration(k.ping);
        self.idle = Timeout::from_duration(k.idle);
        if let CloseTimer::Waiting(delay) = &mut self.close {
            *delay = Timeout::from_duration(k.close);
        }
        self.message = Timeout::from_duration(k.message);
    }
}

/// How long one unit of input has been in progress: a message, or a frame
/// header or control frame. `seq` counts the units completed before it, so a
/// unit that completes and is followed by another starts the time over.
///
/// [`observe`](Self::observe) is the only place the start moves, and
/// [`deadline`](Self::deadline) asks the same question without moving it, so
/// the tick and the deadline cannot disagree on when a unit started.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ProgressTimer {
    started: Option<ClockMillis>,
    seq: u64,
}

impl ProgressTimer {
    /// Whether a unit that is `active`, `seq` units in, would start its time
    /// at the next observation rather than keep the one it has.
    const fn starts_over(&self, seq: u64) -> bool {
        self.started.is_none() || self.seq != seq
    }

    /// Records what is in progress at `now` and tells whether it is overdue.
    pub(crate) fn observe(&mut self, active: bool, seq: u64, now: Millis, limit: Timeout) -> bool {
        if !active {
            self.started = None;
            return false;
        }
        if self.starts_over(seq) {
            self.started = Some(ClockMillis::new(now));
            self.seq = seq;
        }
        due(self.started, limit).is_some_and(|d| d <= now)
    }

    /// When the unit in progress becomes overdue, as [`observe`](Self::observe)
    /// at `now` would start it, without recording anything.
    pub(crate) fn deadline(
        &self,
        active: bool,
        seq: u64,
        now: Millis,
        limit: Timeout,
    ) -> Option<Millis> {
        if !active {
            return None;
        }
        let since = match self.started {
            Some(started) if !self.starts_over(seq) => started.millis(),
            _ => now,
        };
        limit.deadline(since)
    }
}

/// The deadline of an armed timer.
pub(crate) fn due(at: Option<ClockMillis>, timeout: Timeout) -> Option<Millis> {
    timeout.deadline(at?.millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_progress_timer_deadline_matches_observe() {
        let limit = Timeout::After(ClockMillis::new(Millis(10)));
        let mut t = ProgressTimer::default();
        // Inactive: nothing armed, and observing clears it.
        assert_eq!(t.deadline(false, 0, Millis(5), limit), None);
        assert!(!t.observe(false, 0, Millis(5), limit));
        // Not yet observed: the deadline runs from now, as observe would start it.
        assert_eq!(t.deadline(true, 0, Millis(5), limit), Some(Millis(15)));
        assert!(!t.observe(true, 0, Millis(5), limit));
        // Same unit: the start stays.
        assert_eq!(t.deadline(true, 0, Millis(9), limit), Some(Millis(15)));
        assert!(!t.observe(true, 0, Millis(14), limit));
        assert!(t.observe(true, 0, Millis(15), limit));
        // The next unit starts over.
        assert_eq!(t.deadline(true, 1, Millis(20), limit), Some(Millis(30)));
        assert!(!t.observe(true, 1, Millis(20), limit));
        assert_eq!(t.deadline(true, 1, Millis(25), limit), Some(Millis(30)));
        // Off never fires.
        assert_eq!(t.deadline(true, 1, Millis(25), Timeout::Off), None);
        assert!(!t.observe(true, 1, Millis(u64::MAX), Timeout::Off));
    }
}
