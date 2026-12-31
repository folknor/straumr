//! Monotonic clock samples and deadlines for connection and transport progress.

use super::{Connection, GiveUp, State};
use crate::{Keepalive, Millis, Tick, WsError};
use core::time::Duration;
use straumr_base::time::Timeout;

/// Byte alignment lets optional points and finite delays keep all 64 bits
/// without seven bytes of padding per timer. Native order, never on the wire.
#[derive(Clone, Copy, Debug)]
pub(super) struct Point([u8; 8]);

impl Point {
    fn store(at: Millis) -> Self {
        Self(at.0.to_ne_bytes())
    }
    pub(super) fn load(self) -> Millis {
        Millis(u64::from_ne_bytes(self.0))
    }
}

/// A configured delay in milliseconds.
type PackedDelay = Timeout<[u8; 8]>;

trait Delay {
    fn from_duration(duration: Timeout) -> Self;
    fn deadline(self, start: Millis) -> Option<Millis>;
}

impl Delay for PackedDelay {
    fn from_duration(duration: Timeout) -> Self {
        match duration {
            Timeout::Off => Self::Off,
            Timeout::After(duration) => Self::After(Millis::ceiling(duration).0.to_ne_bytes()),
        }
    }

    fn deadline(self, start: Millis) -> Option<Millis> {
        match self {
            Self::Off => None,
            Self::After(delay) => Some(Millis(start.0.saturating_add(u64::from_ne_bytes(delay)))),
        }
    }
}

/// Once armed, the absolute deadline replaces the configured delay. It
/// survives both a change of keepalive and a change of connection phase.
#[derive(Clone, Copy, Debug)]
enum CloseTimer {
    Waiting(PackedDelay),
    Running(Option<Point>),
}

/// The connection's clock state in the caller's milliseconds. A driver
/// can also supply the instant of a Close or failure between ticks.
#[derive(Clone, Copy, Debug)]
pub(super) struct Clock {
    ping: PackedDelay,
    idle: PackedDelay,
    close: CloseTimer,
    message: PackedDelay,
    write: PackedDelay,
    /// When the transport first had no room for output, with none taken since.
    stuck: Option<Point>,
    /// Last input, or the first time sample before any input.
    last_rx: Option<Point>,
    /// Whether a keepalive Ping was attempted since the last input.
    ping_attempted: bool,
    fractional: bool,
    /// The latest time seen; a clock that goes backwards is treated as no
    /// time passing.
    now: Millis,
}

/// Use the same defaults as the handshake builders.
impl Default for Clock {
    fn default() -> Self {
        let mut clock = Self {
            ping: PackedDelay::Off,
            idle: PackedDelay::Off,
            close: CloseTimer::Waiting(PackedDelay::Off),
            message: PackedDelay::Off,
            write: PackedDelay::Off,
            stuck: None,
            last_rx: None,
            ping_attempted: false,
            fractional: false,
            now: Millis(0),
        };
        clock.set(Keepalive::new());
        clock
    }
}

impl Clock {
    // A wait starts at the next whole millisecond. Only elapsed whole
    // milliseconds can expire another wait, so never advance now to the
    // rounded start. A late sample from the other half cannot move us back.
    pub(super) fn point(&self) -> Point {
        Point::store(Millis(
            self.now.0.saturating_add(u64::from(self.fractional)),
        ))
    }

    fn sample(&mut self, elapsed: Duration) -> Point {
        let now = Millis::from_duration(elapsed);
        let fraction = Millis::ceiling(elapsed) > now;
        if now > self.now || (now == self.now && fraction) {
            self.now = now;
            self.fractional = fraction;
        }
        self.point()
    }

    pub(super) fn input(&mut self) {
        self.last_rx = Some(self.point());
        self.ping_attempted = false;
    }

    pub(super) fn end(&mut self) {
        if let CloseTimer::Waiting(delay) = self.close {
            self.close = CloseTimer::Running(delay.deadline(self.point().load()).map(Point::store));
        }
    }

    fn close_deadline(&self) -> Option<Millis> {
        match self.close {
            CloseTimer::Waiting(_) => None,
            CloseTimer::Running(at) => at.map(Point::load),
        }
    }

    pub(super) fn expired(&self) -> bool {
        self.close_deadline().is_some_and(|at| at <= self.now)
    }

    fn write_end(&self, now: Duration) -> Option<Millis> {
        let since = self
            .stuck
            .map(Point::load)
            .unwrap_or_else(|| Millis::ceiling(now));
        self.write.deadline(since)
    }

    fn set(&mut self, k: Keepalive) {
        self.ping = PackedDelay::from_duration(k.ping_interval());
        self.idle = PackedDelay::from_duration(k.idle_timeout());
        let close = PackedDelay::from_duration(k.close_timeout());
        match self.close {
            CloseTimer::Waiting(_) => self.close = CloseTimer::Waiting(close),
            // The connection is ending with the timeout off. The new one
            // counts from now.
            CloseTimer::Running(None) => {
                self.close = CloseTimer::Waiting(close);
                self.end();
            }
            CloseTimer::Running(Some(_)) => {}
        }
        self.message = PackedDelay::from_duration(k.message_timeout());
    }
}
/// The deadline of an armed timer.
fn due(at: Option<Point>, timeout: PackedDelay) -> Option<Millis> {
    timeout.deadline(at?.load())
}

impl Connection {
    /// Sets the keepalive and timeout rules (see [`Keepalive`]) of a connection
    /// before use. On an active connection this restarts the rules at the
    /// latest sample. Use [`set_keepalive`](Self::set_keepalive) to supply a new sample.
    ///
    /// # Examples
    ///
    /// See [`on_time`](Self::on_time).
    #[must_use]
    pub fn with_keepalive(mut self, keepalive: Keepalive) -> Self {
        if self.writer.clock.last_rx.is_some() {
            self.set_keepalive(keepalive, self.writer.clock.now);
        } else {
            self.writer.clock.set(keepalive);
        }
        self
    }

    /// Replaces the keepalive and timeout rules at `now`, the time of
    /// [`on_time`](Self::on_time). They count from then on: silence before that is
    /// forgotten, and so is the time that an unfinished message has taken, and a Ping can
    /// go out again. A close deadline that runs stays fixed. If the connection is already
    /// ending with the close timeout off, a new one starts now. The write timeout is not
    /// touched. Ask [`next_deadline`](Self::next_deadline) again after it.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// use straumr_ws::{Connection, Keepalive, Millis};
    ///
    /// let mut conn = Connection::server();
    /// conn.on_time(Millis(0))?;
    /// // An hour later the peer says how often it wants to hear from this end.
    /// let interval = straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap();
    /// conn.set_keepalive(Keepalive::new().with_ping_interval(interval), Millis(3_600_000));
    /// assert_eq!(conn.next_deadline(), Some(Millis(3_630_000)));
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn set_keepalive(&mut self, keepalive: Keepalive, elapsed: impl Into<Duration>) {
        let elapsed = elapsed.into();
        let clock = &mut self.writer.clock;
        let now = clock.sample(elapsed);
        clock.set(keepalive);
        clock.input();
        self.reader.restart(now);
    }

    /// Ends the connection with [`WsError::WriteTimeout`] once the transport has taken
    /// no output for `timeout`, though there was some all the time. Off without this, and
    /// with [`straumr_base::time::Timeout::Off`].
    ///
    /// It covers all that is sent: messages, and the Pongs, Pings and Closes that the
    /// connection sends by itself. Every byte that the transport takes, and every flush that
    /// is done, starts the time over. The drivers look at it when a write finds no room, so
    /// a caller that stayed away for longer has not lost a peer that has room now, and
    /// nothing ends while nobody calls. A stream that keeps bytes to itself, as TLS
    /// does, has taken them, so over one it can last up to twice as long.
    ///
    /// On the blocking driver it holds as the timers of the keepalive do, see
    /// [Timers](crate::blocking#timers). A write timeout of the stream itself still only
    /// ends the call.
    ///
    /// Without a driver, say [`output_blocked`](Self::output_blocked) and
    /// [`output_flushed`](Self::output_flushed).
    ///
    /// # Examples
    ///
    /// See [`output_blocked`](Self::output_blocked).
    #[must_use]
    pub fn with_write_timeout<T: Into<Timeout>>(self, timeout: T) -> Self {
        self.write_limit(timeout.into())
    }

    pub(super) fn write_limit(mut self, timeout: Timeout) -> Self {
        self.writer.clock.write = PackedDelay::from_duration(timeout);
        self
    }

    /// Says that an attempt to write or flush [`output`](Self::output), begun at `now`,
    /// found no room. The first one starts the time of the
    /// [write timeout](Self::with_write_timeout), and
    /// [`advance_output`](Self::advance_output) and
    /// [`output_flushed`](Self::output_flushed) stop it. At
    /// [`next_deadline`](Self::next_deadline) make the attempt again, and say so again if
    /// there is still no room: only that ends the connection, and
    /// [`on_time`](Self::on_time) does not.
    ///
    /// # Errors
    ///
    /// [`WsError::WriteTimeout`] for an attempt that was begun when the time was over.
    /// Nothing more is sent; close the transport.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// use straumr_ws::{Connection, Millis, WsError};
    ///
    /// let mut conn = Connection::server().with_write_timeout(Duration::from_secs(10));
    /// conn.send_text("hi")?;
    /// conn.output_blocked(Millis(0))?;
    /// conn.advance_output(1).unwrap(); // some room after all
    /// conn.output_blocked(Millis(7_000))?;
    /// assert_eq!(conn.next_deadline(), Some(Millis(17_000)));
    /// assert_eq!(conn.output_blocked(Millis(17_000)), Err(WsError::WriteTimeout));
    /// assert!(conn.should_close_transport());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn output_blocked(&mut self, now: Millis) -> Result<(), WsError> {
        if self.at(now.into()).output_stalled(now.into()) {
            self.give_up(GiveUp::Transport);
            return Err(WsError::WriteTimeout);
        }
        Ok(())
    }

    /// Says that the transport has flushed all that it took.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// use straumr_ws::{Connection, Millis};
    ///
    /// let mut conn = Connection::server().with_write_timeout(Duration::from_secs(10));
    /// conn.output_blocked(Millis(0))?; // a flush that waits
    /// conn.output_flushed();
    /// assert_eq!(conn.next_deadline(), None);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn output_flushed(&mut self) {
        self.writer.transport.dirty = false;
        self.writer.transport.close_out |=
            self.state() == State::Closing && self.writer.queue.prefix_written();
        self.output_moved();
    }

    pub(super) fn output_moved(&mut self) {
        self.writer.clock.stuck = None;
    }

    /// Whether an attempt begun at `begun`, which found no room, was one too many. It
    /// leaves the parser alone: a driver still delivers what was received.
    pub fn output_stalled(&mut self, begun: Duration) -> bool {
        if self.buffered_output() == 0 {
            self.flushing();
        }

        if matches!(self.writer.clock.write, PackedDelay::Off) {
            return false;
        }
        if self.write_overdue(begun) {
            self.abandon(super::OutputLoss::Stalled);
            crate::reports::Report::WriteTimeout.send(self.id());
            return true;
        }
        let begun = Millis::ceiling(begun);
        self.writer.clock.stuck.get_or_insert(Point::store(begun));
        false
    }

    /// Whether the time of output that has found no room is over.
    pub fn write_overdue(&self, now: Duration) -> bool {
        due(self.writer.clock.stuck, self.writer.clock.write)
            .is_some_and(|at| at <= Millis::from_duration(now))
    }

    /// Until when an attempt begun at `now` may wait for room.
    pub fn write_end(&self, now: Duration) -> Option<Millis> {
        self.writer.clock.write_end(now)
    }

    /// When there is an attempt to make for the write timeout. None if all that waited was
    /// withdrawn.
    fn write_deadline(&self) -> Option<Millis> {
        due(self.writer.clock.stuck, self.writer.clock.write).filter(|_| self.pending())
    }

    /// For whoever only waits for room.
    pub fn output_deadline(&self) -> Option<Millis> {
        let both = [self.close_deadline(), self.write_deadline()];
        both.into_iter().flatten().min()
    }

    /// Applies the keepalive rules at `now`, the caller's monotonic time.
    /// Call after a quiet read or at [`Self::next_deadline`]. Buffered
    /// work suppresses idle and Ping deadlines. An incomplete message can
    /// still time out while the application receives control frames.
    ///
    /// Order within one tick: a close timeout, then the idle timeout, then
    /// the message timeout, then a keepalive Ping. Poll the input you have
    /// before ticking: a message that completes in the buffered bytes is
    /// not timed out.
    ///
    /// # Errors
    ///
    /// [`WsError::IdleTimeout`] (attempt Close 1001 if still open),
    /// [`WsError::CloseTimeout`] (nothing more sent; close the transport),
    /// [`WsError::MessageTimeout`] (attempt Close 1008 if still open). Each is returned
    /// once; the connection is then [`State::Closed`] and later ticks
    /// return `Ok(Tick::Nothing)`.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::time::Duration;
    /// use straumr_ws::{Connection, Keepalive, Millis, Tick, WsError};
    ///
    /// let keepalive = Keepalive::new()
    ///     .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap())
    ///     .with_idle_timeout(Duration::from_secs(75));
    /// let mut conn = Connection::server().with_keepalive(keepalive);
    /// assert_eq!(conn.on_time(Millis(0))?, Tick::Nothing);
    /// assert_eq!(conn.next_deadline(), Some(Millis(30_000)));
    ///
    /// // Silence: a Ping carrying the time goes out at 30 s...
    /// assert_eq!(conn.on_time(Millis(30_000))?, Tick::PingQueued);
    /// assert_eq!(conn.output()[..2], [0x89, 0x08]);
    /// // ...and at 75 s the connection gives up, queuing Close 1001.
    /// assert_eq!(conn.on_time(Millis(75_000)), Err(WsError::IdleTimeout));
    /// # Ok::<(), WsError>(())
    /// ```
    pub fn on_time(&mut self, now: impl Into<Duration>) -> Result<Tick, WsError> {
        let elapsed = now.into();
        if self.watch(elapsed) && self.state() != State::Closed {
            self.give_up(GiveUp::CloseTimeout);
            return Err(WsError::CloseTimeout);
        }
        if self.state() == State::Closed {
            return Ok(Tick::Nothing);
        }
        let now = self.writer.clock.now;
        let plan = self.plan();
        let writer = &mut self.writer;
        let is_due = |at: Option<Millis>| at.is_some_and(|at| at <= now);
        if is_due(plan.idle) {
            return Err(writer.fail(WsError::IdleTimeout));
        }
        if is_due(plan.progress) {
            return Err(writer.fail(WsError::MessageTimeout));
        }
        if is_due(plan.ping) {
            // Marked as attempted even when the output is full, so the deadline
            // moves on instead of firing on every tick.
            writer.clock.ping_attempted = true;
            return Ok(match writer.queue_ping(&now.as_u64().to_be_bytes()) {
                Ok(true) => Tick::PingQueued,
                Ok(false) => Tick::PingFull,
                Err(error) => {
                    if error == crate::SendRefusal::AllocationFailed {
                        crate::reports::Report::PingAllocationFailed.send(writer.connection());
                    }
                    Tick::PingFailed(error)
                }
            });
        }
        Ok(Tick::Nothing)
    }

    /// Most recent sample rounded down to the clock resolution.
    #[must_use]
    pub fn last_sample(&self) -> Duration {
        Duration::from_millis(self.writer.clock.now.as_u64())
    }

    /// Set monotonic time for the following batch of operations, initially zero.
    /// Call before feeding, polling, sending or reporting I/O. This never fires
    /// timers. Drain buffered events before calling [`Self::on_time`] on silence.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_ws::{CloseCode, Connection, Millis};
    /// let mut conn = Connection::server();
    /// conn.at(Duration::from_secs(10)).close(CloseCode::NORMAL, "")?;
    /// assert_eq!(conn.next_deadline(), Some(Millis(15_000)));
    /// # Ok::<(), straumr_ws::SendRefusal>(())
    /// ```
    pub fn at(&mut self, elapsed: Duration) -> &mut Self {
        let start = self.writer.clock.sample(elapsed);
        self.writer.clock.last_rx.get_or_insert(start);
        self
    }

    /// Evaluate only incomplete units after an event or a productive read.
    /// The application may have paused between two buffered events.
    /// # Errors
    /// Returns [`WsError::MessageTimeout`] once when a unit is overdue.
    pub fn check_progress(&mut self, elapsed: Duration) -> Result<(), WsError> {
        self.at(elapsed);
        if self.state() != State::Closed
            && !self.ending_expired(elapsed)
            && self
                .plan()
                .progress
                .is_some_and(|at| at <= self.writer.clock.now)
        {
            return Err(self.writer.fail(WsError::MessageTimeout));
        }
        Ok(())
    }

    /// Stays available to a driver through flush and shutdown, even when
    /// there is no more work for `on_time`.
    pub fn close_deadline(&self) -> Option<Millis> {
        self.writer.clock.close_deadline()
    }

    /// Whether the close deadline is due at this sample.
    #[must_use]
    pub fn ending_expired(&self, now: Duration) -> bool {
        self.close_deadline()
            .is_some_and(|at| at <= Millis::from_duration(now).max(self.writer.clock.now))
    }

    /// The earliest time at which [`on_time`](Self::on_time) has work, or
    /// `None` when no timer is armed: sleep until then, and an idle
    /// connection costs no CPU. A Close or failure starts the closing
    /// deadline immediately. With a write timeout it can also be time to
    /// [try the output again](Self::output_blocked).
    ///
    /// # Examples
    ///
    /// See [`on_time`](Self::on_time).
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        if self.should_close_transport() {
            return None;
        }
        self.plan().next()
    }

    fn plan(&self) -> Plan {
        let c = &self.writer.clock;
        let mut plan = Plan {
            close: c.close_deadline(),
            retry_write: self.write_deadline(),
            ..Plan::default()
        };
        if self.state() != State::Closed && self.writer.transport.loss.is_none() {
            if !self.reader.has_ready_input() {
                plan.idle = due(c.last_rx, c.idle);
                if !c.ping_attempted && self.is_open() {
                    plan.ping = due(c.last_rx, c.ping);
                }
            }
            plan.progress = self
                .reader
                .waiting_since()
                .and_then(|since| c.message.deadline(since));
        }
        plan
    }
}

#[derive(Default)]
struct Plan {
    close: Option<Millis>,
    idle: Option<Millis>,
    progress: Option<Millis>,
    ping: Option<Millis>,
    retry_write: Option<Millis>,
}
impl Plan {
    fn next(&self) -> Option<Millis> {
        [
            self.close,
            self.idle,
            self.progress,
            self.ping,
            self.retry_write,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}
#[test]
fn guide_write_timer_starts_off() {
    assert!(matches!(Clock::default().write, PackedDelay::Off));
    assert!(super::settings::ConnectionSettings::new().write_timeout == Timeout::Off);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_waits_round_up_and_preserve_both_last_instants() {
        let part = Duration::from_nanos(1);
        assert_eq!(Millis::from_duration(part), Millis(0));
        assert_eq!(Millis::ceiling(part) + part, Millis(2));
        assert_eq!(
            PackedDelay::from_duration(Timeout::Off).deadline(Millis(0)),
            None
        );
        for at in [Millis(u64::MAX - 1), Millis(u64::MAX)] {
            assert_eq!(
                due(Some(Point::store(at)), PackedDelay::After([0; 8])),
                Some(at)
            );
            assert_eq!(at + part, Millis(u64::MAX));
        }
    }

    #[test]
    fn progress_deadline_matches_expiry() {
        let mut c = Connection::try_client()
            .unwrap()
            .with_keepalive(Keepalive::new().with_message_timeout(Duration::from_millis(10)));
        assert_eq!(c.next_deadline(), None);
        c.at(Duration::from_millis(5)).feed_all(&[0x89]);
        assert_eq!(c.next_deadline(), Some(Millis(15)));
        assert_eq!(c.on_time(Millis(14)), Ok(Tick::Nothing));
        assert_eq!(c.next_deadline(), Some(Millis(15)));
        c.at(Duration::from_millis(20)).feed_all(&[0, 0x89]);
        assert!(c.poll().is_ok());
        assert_eq!(c.next_deadline(), Some(Millis(30)));
        assert_eq!(c.on_time(Millis(30)), Err(WsError::MessageTimeout));
    }
}
