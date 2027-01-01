//! Keepalive and timeouts without a clock: the caller passes its monotonic
//! time to [`Connection::on_time`](crate::Connection::on_time)
//! and asks [`Connection::next_deadline`](crate::Connection::next_deadline)
//! when to call again, so an idle connection costs no CPU.

use core::{ops::Add, time::Duration};
use straumr_base::time::Timeout;

/// A point on a connection's monotonic clock. Choose one origin per connection.
/// Nanoseconds and arithmetic saturate at [`Moment::MAX`] (over 584 years).
///
/// # Examples
///
/// ```
/// use core::time::Duration;
/// use straumr_ws::Moment;
/// assert_eq!(Moment::ZERO + Duration::from_secs(1), Moment::from_millis(1000));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment(core::num::NonZeroU64);

impl Moment {
    /// The origin.
    pub const ZERO: Self = Self(core::num::NonZeroU64::MIN);
    /// Last representable point.
    pub const MAX: Self = Self(core::num::NonZeroU64::MAX);

    // RFC 6455 leaves Ping contents to us. Preserve the whole-millisecond payload.
    pub(super) const fn ping_bytes(self) -> [u8; 8] {
        ((self.0.get() - 1) / 1_000_000).to_be_bytes()
    }

    /// Sample a clock relative to its origin.
    ///
    /// # Examples
    ///
    /// See [`Moment`].
    #[must_use]
    pub const fn since_origin(elapsed: Duration) -> Self {
        Self(nanos(elapsed))
    }

    /// Sample a clock counting whole milliseconds.
    ///
    /// # Examples
    ///
    /// See [`Moment`].
    #[must_use]
    pub const fn from_millis(ms: u64) -> Self {
        Self::since_origin(Duration::from_millis(ms))
    }

    /// Elapsed time, or zero if the clock moved backwards.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Moment;
    /// assert_eq!(Moment::from_millis(1).since(Moment::ZERO).as_nanos(), 1_000_000);
    /// ```
    #[must_use]
    pub const fn since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.get().saturating_sub(earlier.0.get()))
    }
}

// Leave zero for an absent timer. Every finite wait, even zero, stays distinct from Off.
pub(super) const fn nanos(time: Duration) -> core::num::NonZeroU64 {
    if time.as_nanos() >= u64::MAX as u128 {
        core::num::NonZeroU64::MAX
    } else {
        #[allow(clippy::cast_possible_truncation)] // bounded above
        core::num::NonZeroU64::new(time.as_nanos() as u64 + 1).unwrap()
    }
}

impl Add<Duration> for Moment {
    type Output = Self;
    fn add(self, delay: Duration) -> Self {
        Self::since_origin(self.since(Self::ZERO).saturating_add(delay))
    }
}

/// Keepalive and timeout settings of a connection.
///
/// | Setting | Default | Effect when due |
/// |---|---|---|
/// | [`ping_interval`](Self::with_ping_interval) | off | no byte arrived for this long: queue one Ping carrying the time, if there is room |
/// | [`idle_timeout`](Self::with_idle_timeout) | off | no byte arrived for this long: fail with [`IdleTimeout`](crate::WsError::IdleTimeout), attempt Close 1001 if still open |
/// | [`close_timeout`](Self::with_close_timeout) | [`DEFAULT_CLOSE_TIMEOUT`](Self::DEFAULT_CLOSE_TIMEOUT) | this end sent Close and the peer did not answer: fail with [`CloseTimeout`](crate::WsError::CloseTimeout), nothing more sent |
/// | [`message_timeout`](Self::with_message_timeout) | [`DEFAULT_MESSAGE_TIMEOUT`](Self::DEFAULT_MESSAGE_TIMEOUT) | a data message, or a frame header or control frame, stayed incomplete this long: fail with [`MessageTimeout`](crate::WsError::MessageTimeout), attempt Close 1008 if still open |
///
/// The write timeout is no part of this, so that a change of these settings leaves it as it
/// is: see [`ConnectionOptions::with_write_timeout`](crate::ConnectionOptions::with_write_timeout).
///
/// Pass [`straumr_base::time::Timeout::Off`] to turn a timer off.
/// Samples and finite waits retain nanosecond precision up to [`Moment::MAX`].
///
/// [`Connection::at`](crate::Connection::at) supplies the time for input,
/// sends and failures. Check [`Connection::on_time`](crate::Connection::on_time)
/// on silence and at [`Connection::next_deadline`](crate::Connection::next_deadline).
///
/// # Examples
///
/// ```
/// use core::time::Duration;
/// use straumr_ws::Keepalive;
///
/// // A Ping after 30 s of silence, give up after 75 s.
/// let k = Keepalive::new()
///     .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap())
///     .with_idle_timeout(Duration::from_secs(75));
/// assert_eq!(k.close_timeout(), straumr_base::time::Timeout::After(Keepalive::DEFAULT_CLOSE_TIMEOUT));
/// assert_eq!(k.message_timeout(), straumr_base::time::Timeout::After(Keepalive::DEFAULT_MESSAGE_TIMEOUT));
/// assert_eq!(k.with_message_timeout(straumr_base::time::Timeout::Off).message_timeout(), straumr_base::time::Timeout::Off);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Keepalive {
    ping: Timeout<straumr_base::time::NonZeroDuration>,
    idle: Timeout,
    close: Timeout,
    message: Timeout,
}

impl Default for Keepalive {
    fn default() -> Self {
        Self::new()
    }
}

impl Keepalive {
    /// Default time to wait for the peer's Close.
    pub const DEFAULT_CLOSE_TIMEOUT: Duration = crate::tuning::DEFAULT_CLOSE_TIMEOUT;
    /// Default time to complete an incoming message.
    pub const DEFAULT_MESSAGE_TIMEOUT: Duration = crate::tuning::DEFAULT_MESSAGE_TIMEOUT;

    /// Pings and the idle timeout off. The default close and message
    /// deadlines ensure that a peer that starts a message and stops sending does not
    /// hold the connection's reassembly buffer for as long as the TCP
    /// connection lives.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Keepalive;
    ///
    /// let k = Keepalive::new();
    /// assert_eq!((k.ping_interval(), k.idle_timeout()), (straumr_base::time::Timeout::Off, straumr_base::time::Timeout::Off));
    /// assert_eq!(k.close_timeout(), straumr_base::time::Timeout::After(Keepalive::DEFAULT_CLOSE_TIMEOUT));
    /// assert_eq!(k.message_timeout(), straumr_base::time::Timeout::After(Keepalive::DEFAULT_MESSAGE_TIMEOUT));
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ping: Timeout::Off,
            idle: Timeout::Off,
            close: Timeout::After(Self::DEFAULT_CLOSE_TIMEOUT),
            message: Timeout::After(Self::DEFAULT_MESSAGE_TIMEOUT),
        }
    }

    /// Queue a Ping when no byte has arrived for `interval`, not even part of
    /// a frame. There is at most one for each silence, and none if the output
    /// is full: the next can come only after something has arrived. Its 8-byte payload is the `on_time` value
    /// (big-endian milliseconds), so the Pong's round trip can be measured.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Keepalive, NonZeroDuration};
    /// use core::time::Duration;
    /// assert!(NonZeroDuration::new(Duration::ZERO).is_none());
    /// let off = straumr_base::time::Timeout::Off;
    /// assert_eq!(Keepalive::new().with_ping_interval(off).ping_interval(), straumr_base::time::Timeout::Off);
    /// ```
    #[must_use]
    pub fn with_ping_interval(
        mut self,
        interval: impl Into<Timeout<straumr_base::time::NonZeroDuration>>,
    ) -> Self {
        self.ping = interval.into();
        self
    }

    /// Fail the connection when no byte has arrived for `timeout`. Set it
    /// above the ping interval plus a round trip and scheduling delay, and
    /// allow for the time that a Ping waits behind output that is slow to leave.
    /// On the blocking driver this takes a stream that keeps to the timers, or a read
    /// timeout to add to it: see [Timers](crate::blocking#timers). An idle timeout
    /// at or below the interval can drop a quiet peer before a Ping is sent. That is not
    /// refused, since the peer may be the one that sends Pings.
    /// Idle detection also works with pings disabled.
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
    pub fn with_idle_timeout(mut self, timeout: impl Into<Timeout>) -> Self {
        self.idle = timeout.into();
        self
    }

    /// How long to wait for the peer's Close after this end sent one.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// let k = straumr_ws::Keepalive::new().with_close_timeout(Duration::from_secs(1));
    /// assert_eq!(k.close_timeout(), straumr_base::time::Timeout::After(Duration::from_secs(1)));
    /// ```
    #[must_use]
    pub fn with_close_timeout(mut self, timeout: impl Into<Timeout>) -> Self {
        self.close = timeout.into();
        self
    }

    /// Fail a data message that stays incomplete longer than `timeout`
    /// (a slow-message attack holds the message budget otherwise), and a
    /// frame header or control frame that does. Pings and continuations
    /// inside a message do not extend its time. The timeout is found at the
    /// first check after it passed, so a message whose last bytes are read
    /// before that check is still delivered. In the drivers the time of a
    /// message begins when they get to it, not while the caller is still busy
    /// with a message ahead of it. The [`default deadline`](Self::DEFAULT_MESSAGE_TIMEOUT)
    /// takes a full default message at 2.3 Mbit/s or
    /// faster; raise it for larger or slower messages, or pass
    /// [`straumr_base::time::Timeout::Off`] to never time a message out.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// let k = straumr_ws::Keepalive::new().with_message_timeout(Duration::from_secs(10));
    /// assert_eq!(k.message_timeout(), straumr_base::time::Timeout::After(Duration::from_secs(10)));
    /// ```
    #[must_use]
    pub fn with_message_timeout(mut self, timeout: impl Into<Timeout>) -> Self {
        self.message = timeout.into();
        self
    }

    /// The ping interval.
    ///
    /// # Examples
    ///
    /// See [`Keepalive::new`].
    #[must_use]
    pub const fn ping_interval(&self) -> Timeout {
        self.ping.get()
    }

    /// The idle timeout.
    ///
    /// # Examples
    ///
    /// See [`Keepalive::new`].
    #[must_use]
    pub const fn idle_timeout(&self) -> Timeout {
        self.idle
    }

    /// The close timeout.
    ///
    /// # Examples
    ///
    /// See [`Keepalive`].
    #[must_use]
    pub const fn close_timeout(&self) -> Timeout {
        self.close
    }

    /// The message timeout.
    ///
    /// # Examples
    ///
    /// See [`Keepalive::new`].
    #[must_use]
    pub const fn message_timeout(&self) -> Timeout {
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
    /// Output had no room. Wait for input before trying again.
    PingFull,
    /// The attempt failed locally. The connection remains usable.
    PingFailed(crate::engine::SendRefusal),
}
