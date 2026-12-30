//! Monotonic clock state, timer observations and deadline projection.

use super::{
    Connection, GiveUp, State,
    recv::{Activity, Progress},
};
use crate::{Keepalive, Millis, Tick, WsError};
use core::time::Duration;

/// Byte alignment lets optional points and finite delays keep all 64 bits
/// without seven bytes of padding per timer. Native order, never on the wire.
#[derive(Clone, Copy, Debug)]
struct Point([u8; 8]);

impl Point {
    fn store(at: Millis) -> Self {
        Self(at.0.to_ne_bytes())
    }
    fn load(self) -> Millis {
        Millis(u64::from_ne_bytes(self.0))
    }
}

/// A configured delay in milliseconds.
#[derive(Clone, Copy, Debug)]
enum Timeout {
    Off,
    After([u8; 8]),
}

impl Timeout {
    fn from_duration(duration: Option<Duration>) -> Self {
        match duration {
            None => Self::Off,
            Some(duration) => Self::After(Millis::ceiling(duration).0.to_ne_bytes()),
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
    Waiting(Timeout),
    Running(Point),
}

/// The connection's clock state in the caller's milliseconds. A driver
/// can also supply the instant of a Close or failure between ticks.
#[derive(Clone, Copy, Debug)]
pub(super) struct Clock {
    ping: Timeout,
    idle: Timeout,
    close: CloseTimer,
    message: Timeout,
    write: Timeout,
    /// When the transport first had no room for output, with none taken since.
    stuck: Option<Point>,
    /// That was seen with nothing queued: it is a flush that waits.
    flush_waits: bool,
    /// When new input bytes were last noticed: by a driver as it reads them,
    /// otherwise by the tick after them. The start, before there were any.
    last_rx: Option<Point>,
    /// Whether a keepalive Ping was attempted since the last input.
    ping_attempted: bool,
    /// The message in progress, keyed by the messages received before it.
    message_timer: ProgressTimer,
    /// An incomplete frame header or control frame, keyed by the frames
    /// received before it.
    partial_timer: ProgressTimer,
    /// The latest time seen; a clock that goes backwards is treated as no
    /// time passing.
    now: Millis,
}

/// Use the same defaults as the handshake builders.
impl Default for Clock {
    fn default() -> Self {
        let mut clock = Self {
            ping: Timeout::Off,
            idle: Timeout::Off,
            close: CloseTimer::Waiting(Timeout::Off),
            message: Timeout::Off,
            write: Timeout::Off,
            stuck: None,
            flush_waits: false,
            last_rx: None,
            ping_attempted: false,
            message_timer: ProgressTimer::default(),
            partial_timer: ProgressTimer::default(),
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
    fn start(&self, elapsed: Duration) -> Millis {
        Millis::ceiling(elapsed).max(self.now)
    }

    fn sample(&mut self, elapsed: Duration) -> Millis {
        self.now = Millis::from_duration(elapsed).max(self.now);
        self.start(elapsed)
    }

    fn start_ending(&mut self, now: Duration) {
        if let CloseTimer::Waiting(delay) = self.close
            && let Some(at) = delay.deadline(self.start(now))
        {
            self.close = CloseTimer::Running(Point::store(at));
        }
    }

    fn close_deadline(&self) -> Option<Millis> {
        match self.close {
            CloseTimer::Waiting(_) => None,
            CloseTimer::Running(at) => Some(at.load()),
        }
    }

    /// Before the first tick after a sans-IO Close, project from the
    /// latest observation without starting the timer.
    fn next_close(&self) -> Option<Millis> {
        match self.close {
            CloseTimer::Waiting(delay) => delay.deadline(self.now),
            CloseTimer::Running(at) => Some(at.load()),
        }
    }

    /// When output that has no room at `now` has waited too long.
    fn write_end(&self, now: Duration) -> Option<Millis> {
        let since = self
            .stuck
            .map(Point::load)
            .unwrap_or_else(|| Millis::ceiling(now));
        self.write.deadline(since)
    }

    fn set(&mut self, k: Keepalive) {
        self.ping = Timeout::from_duration(k.ping_interval());
        self.idle = Timeout::from_duration(k.idle_timeout());
        if let CloseTimer::Waiting(delay) = &mut self.close {
            *delay = Timeout::from_duration(k.close_timeout());
        }
        self.message = Timeout::from_duration(k.message_timeout());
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
struct ProgressTimer {
    started: Option<Point>,
    seq: u8,
}

impl ProgressTimer {
    /// Whether a unit that is `active`, `seq` units in, would start its time
    /// at the next observation rather than keep the one it has.
    const fn starts_over(&self, seq: u8) -> bool {
        self.started.is_none() || self.seq != seq
    }

    /// Records what is in progress at `now` and tells whether it is overdue.
    fn observe(
        &mut self,
        active: bool,
        seq: u8,
        start: Millis,
        now: Millis,
        limit: Timeout,
    ) -> bool {
        if !active {
            self.started = None;
            return false;
        }
        self.start(seq, start);
        due(self.started, limit).is_some_and(|d| d <= now)
    }

    /// Counts from `at` in place of an earlier start.
    fn restart(&mut self, at: Millis) {
        if let Some(started) = &mut self.started
            && started.load() < at
        {
            *started = Point::store(at);
        }
    }

    fn start(&mut self, seq: u8, at: Millis) {
        if self.starts_over(seq) {
            self.started = Some(Point::store(at));
            self.seq = seq;
        }
    }

    /// When the unit in progress becomes overdue, as [`observe`](Self::observe)
    /// at `now` would start it, without recording anything.
    fn deadline(&self, active: bool, seq: u8, now: Millis, limit: Timeout) -> Option<Millis> {
        if !active {
            return None;
        }
        let since = match self.started {
            Some(started) if !self.starts_over(seq) => started.load(),
            _ => now,
        };
        limit.deadline(since)
    }
}

/// The deadline of an armed timer.
fn due(at: Option<Point>, timeout: Timeout) -> Option<Millis> {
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
        if self.clock.last_rx.is_some() {
            self.set_keepalive(keepalive, self.clock.now);
        } else {
            self.clock.set(keepalive);
        }
        self
    }

    /// Replaces the keepalive and timeout rules at `now`, the time of
    /// [`on_time`](Self::on_time). They count from then on: silence before that is
    /// forgotten, and so is the time that an unfinished message has taken, and a Ping can
    /// go out again. A close deadline that runs stays fixed, and the write timeout is not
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
    pub fn set_keepalive(&mut self, keepalive: Keepalive, now: Millis) {
        self.reset_keepalive(keepalive, Duration::from_millis(now.0));
    }

    pub(crate) fn reset_keepalive(&mut self, keepalive: Keepalive, elapsed: Duration) {
        let clock = &mut self.clock;
        clock.set(keepalive);
        let now = clock.sample(elapsed);
        clock.last_rx = Some(Point::store(now));
        clock.ping_attempted = false;
        // The new baseline already accounts for bytes fed since the last tick.
        self.reader.arrived = false;
        clock.message_timer.restart(now);
        clock.partial_timer.restart(now);
        // Poll may have begun a new unit since the last timer observation.
        self.start_progress(now);
    }

    /// Ends the connection with [`WsError::WriteTimeout`] once the transport has taken
    /// no output for `timeout`, though there was some all the time. Off without this, and
    /// with [`Duration::MAX`].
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
    pub fn with_write_timeout(self, timeout: Duration) -> Self {
        self.write_limit(straumr_time::limit(timeout))
    }

    pub(super) fn write_limit(mut self, timeout: Option<Duration>) -> Self {
        self.clock.write = Timeout::from_duration(timeout);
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
        if self.output_stalled(Duration::from_millis(now.0)) {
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
        self.output_moved();
    }

    pub(super) fn output_moved(&mut self) {
        self.clock.stuck = None;
        self.clock.flush_waits = false;
    }

    /// Whether an attempt begun at `begun`, which found no room, was one too many. It
    /// leaves the parser alone: a driver still delivers what was received.
    pub(crate) fn output_stalled(&mut self, begun: Duration) -> bool {
        if matches!(self.clock.write, Timeout::Off) {
            return false;
        }
        if self.write_overdue(begun) {
            self.output_moved();
            crate::reports::Report::WriteTimeout.send(self.id());
            return true;
        }
        let begun = Millis::ceiling(begun);
        self.clock.stuck.get_or_insert(Point::store(begun));
        self.clock.flush_waits |= self.buffered_output() == 0;
        false
    }

    /// Whether the time of output that has found no room is over.
    pub(crate) fn write_overdue(&self, now: Duration) -> bool {
        due(self.clock.stuck, self.clock.write).is_some_and(|at| at <= Millis::from_duration(now))
    }

    /// Until when an attempt begun at `now` may wait for room.
    pub(crate) fn write_end(&self, now: Duration) -> Option<Millis> {
        self.clock.write_end(now)
    }

    /// When there is an attempt to make for the write timeout. None if all that waited was
    /// withdrawn.
    fn write_deadline(&self) -> Option<Millis> {
        due(self.clock.stuck, self.clock.write)
            .filter(|_| self.clock.flush_waits || self.buffered_output() > 0)
    }

    /// For whoever only waits for room.
    #[cfg(any(feature = "tokio", test))]
    pub(crate) fn output_deadline(&self) -> Option<Millis> {
        let both = [self.close_deadline(), self.write_deadline()];
        both.into_iter().flatten().min()
    }

    /// Applies the keepalive rules at `now`, the caller's monotonic time.
    /// Call it after each read and at [`next_deadline`](Self::next_deadline);
    /// with nothing due it does almost nothing. Any input byte since the
    /// last call counts as activity.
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
    pub fn on_time(&mut self, now: Millis) -> Result<Tick, WsError> {
        self.tick(Duration::from_millis(now.0))
    }

    pub(crate) fn last_sample(&self) -> Duration {
        Duration::from_millis(self.clock.now.as_u64())
    }

    /// Establish the idle baseline without judging the peer. Even a zero
    /// timeout has to let the driver poll buffered input before it ticks.
    pub(crate) fn start_driver(&mut self) -> bool {
        self.record_input(self.last_sample());
        if !self.is_open() {
            self.start_ending(self.last_sample());
        }
        // A previous writer cannot furnish evidence of a transport flush.
        self.stats().bytes_out != 0
    }

    /// A driver knows when the bytes arrived, even when it returns an
    /// event and the next read that finds silence comes much later.
    pub(crate) fn record_input(&mut self, elapsed: Duration) {
        if self.reader.arrived || self.clock.last_rx.is_none() {
            self.reader.arrived = false;
            let start = self.clock.sample(elapsed);
            self.clock.last_rx = Some(Point::store(start));
            self.clock.ping_attempted = false;
        }
    }

    /// Drivers keep the fractional millisecond for a failure on this tick.
    /// They check expiry against the same sample before calling this, so
    /// the parser stays live for their late search.
    pub(crate) fn tick(&mut self, elapsed: Duration) -> Result<Tick, WsError> {
        let start = self.clock.sample(elapsed);
        let now = self.clock.now;
        if !self.is_open() && !self.should_close_transport() {
            self.start_ending(elapsed);
            if self.ending_expired(elapsed) {
                if self.state() == State::Closing {
                    self.give_up(GiveUp::CloseTimeout);
                    return Err(WsError::CloseTimeout);
                }
                // Only draining or waiting for EOF. The protocol outcome
                // was already delivered, so there is no second error.
                self.expire_transport(false);
            }
        }
        if self.state() == State::Closed {
            return Ok(Tick::Nothing);
        }
        self.record_input(elapsed);
        let progress = self.reader.observe_progress();
        self.clock.observe_progress(progress, start);
        let plan = self.plan(progress);
        let clock = &mut self.clock;
        let writer = &mut self.writer;
        let is_due = |at: Option<Millis>| at.is_some_and(|at| at <= now);
        if is_due(plan.idle) {
            clock.start_ending(elapsed);
            return Err(writer.fail(WsError::IdleTimeout));
        }
        if is_due(plan.progress) {
            clock.start_ending(elapsed);
            return Err(writer.fail(WsError::MessageTimeout));
        }
        if is_due(plan.ping) {
            // Marked as attempted even when the output is full, so the deadline
            // moves on instead of firing on every tick.
            clock.ping_attempted = true;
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

    /// Parsing bytes from the upgrade or behind a previous event can
    /// leave a partial unit before this call has done any I/O. Count the
    /// wait for the next read, but let that read complete the message.
    ///
    /// Not from when those bytes came: until this call the application was
    /// busy with what was ahead of them, and a peer that nobody reads from
    /// may have had no room to send the rest.
    pub(crate) fn before_read(&mut self, elapsed: Duration) {
        let at = self.clock.start(elapsed);
        self.start_progress(at);
    }

    fn start_progress(&mut self, at: Millis) {
        let progress = self.reader.observe_progress();
        if progress.message != Activity::Idle {
            self.clock
                .message_timer
                .start(progress.message_generation, at);
        }
        if progress.frame == Activity::Waiting {
            self.clock
                .partial_timer
                .start(progress.frame_generation, at);
        }
    }

    /// Runs only the clocks that bound an unfinished message and an
    /// unfinished frame header or control frame. A driver calls it
    /// after an event, where [`on_time`](Self::on_time) would be wrong: an
    /// application that was slow between two buffered events is not an idle
    /// peer.
    pub(crate) fn check_progress(&mut self, elapsed: Duration) -> Result<(), WsError> {
        if self.state() == State::Closed || self.ending_expired(elapsed) {
            return Ok(());
        }
        let start = self.clock.sample(elapsed);
        let now = self.clock.now;
        let progress = self.reader.observe_progress();
        self.clock.observe_progress(progress, start);
        if self
            .clock
            .progress_date(progress)
            .is_some_and(|at| at <= now)
        {
            self.start_ending(elapsed);
            return Err(self.writer.fail(WsError::MessageTimeout));
        }
        Ok(())
    }

    /// The first Close or failure starts one deadline, including a write
    /// failure while buffered input is still being delivered.
    pub(crate) fn start_ending(&mut self, now: Duration) {
        self.clock.start_ending(now);
    }

    /// Stays available to a driver through flush and shutdown, even when
    /// there is no more work for `on_time`.
    pub(crate) fn close_deadline(&self) -> Option<Millis> {
        self.clock.close_deadline()
    }

    pub(crate) fn ending_expired(&self, now: Duration) -> bool {
        self.close_deadline()
            .is_some_and(|at| at <= Millis::from_duration(now).max(self.clock.now))
    }

    /// The earliest time at which [`on_time`](Self::on_time) has work, or
    /// `None` when no timer is armed: sleep until then, and an idle
    /// connection costs no CPU. A fresh connection has no deadline. Call
    /// `on_time` after a Close or failure to start the close timer. Until
    /// then its deadline is projected from the latest tick. With a write timeout it
    /// can also be time to [try the output again](Self::output_blocked).
    ///
    /// # Examples
    ///
    /// See [`on_time`](Self::on_time).
    #[must_use]
    pub fn next_deadline(&self) -> Option<Millis> {
        if self.should_close_transport() {
            return None;
        }
        self.plan(self.reader.progress()).next()
    }

    fn plan(&self, p: Progress) -> Plan {
        let c = &self.clock;
        let close = if self.is_open() {
            c.close_deadline()
        } else {
            c.next_close()
        };
        let mut plan = Plan {
            close,
            retry_write: self.write_deadline(),
            ..Plan::default()
        };
        if self.state() != State::Closed {
            plan.idle = due(c.last_rx, c.idle);
            if !c.ping_attempted && self.is_open() {
                plan.ping = due(c.last_rx, c.ping);
            }
            plan.progress = c.progress_date(p);
        }
        plan
    }
}

/// Close is projected before the first tick but only the armed clock may
/// end a connection. Retry wakes the writer and never declares a stall.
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
impl Clock {
    fn progress_date(&self, p: Progress) -> Option<Millis> {
        let message = self.message_timer.deadline(
            p.message == Activity::Waiting,
            p.message_generation,
            self.now,
            self.message,
        );
        let frame = self.partial_timer.deadline(
            p.frame == Activity::Waiting,
            p.frame_generation,
            self.now,
            self.message,
        );
        [message, frame].into_iter().flatten().min()
    }
    fn observe_progress(&mut self, p: Progress, start: Millis) {
        self.message_timer.observe(
            p.message == Activity::Waiting,
            p.message_generation,
            start,
            self.now,
            self.message,
        );
        self.partial_timer.observe(
            p.frame == Activity::Waiting,
            p.frame_generation,
            start,
            self.now,
            self.message,
        );
    }
}

#[test]
fn guide_write_timer_starts_off() {
    assert!(matches!(Clock::default().write, Timeout::Off));
    assert!(
        super::settings::ConnectionSettings::new()
            .write_timeout
            .is_none()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_waits_round_up_and_preserve_both_last_instants() {
        let part = Duration::from_nanos(1);
        assert_eq!(Millis::from_duration(part), Millis(0));
        assert_eq!(Millis::ceiling(part) + part, Millis(2));
        assert_eq!(Timeout::from_duration(None).deadline(Millis(0)), None);
        for at in [Millis(u64::MAX - 1), Millis(u64::MAX)] {
            assert_eq!(
                due(Some(Point::store(at)), Timeout::After([0; 8])),
                Some(at)
            );
            assert_eq!(at + part, Millis(u64::MAX));
        }
    }

    #[test]
    fn test_progress_timer_deadline_matches_observe() {
        let limit = Timeout::After(10_u64.to_ne_bytes());
        let mut t = ProgressTimer::default();
        // Inactive: nothing armed, and observing clears it.
        assert_eq!(t.deadline(false, 0, Millis(5), limit), None);
        assert!(!t.observe(false, 0, Millis(5), Millis(5), limit));
        // Not yet observed: the deadline runs from now, as observe would start it.
        assert_eq!(t.deadline(true, 0, Millis(5), limit), Some(Millis(15)));
        assert!(!t.observe(true, 0, Millis(5), Millis(5), limit));
        // Same unit: the start stays.
        assert_eq!(t.deadline(true, 0, Millis(9), limit), Some(Millis(15)));
        assert!(!t.observe(true, 0, Millis(14), Millis(14), limit));
        assert!(t.observe(true, 0, Millis(15), Millis(15), limit));
        // The next unit starts over.
        assert_eq!(t.deadline(true, 1, Millis(20), limit), Some(Millis(30)));
        assert!(!t.observe(true, 1, Millis(20), Millis(20), limit));
        assert_eq!(t.deadline(true, 1, Millis(25), limit), Some(Millis(30)));
        // Off never fires.
        assert_eq!(t.deadline(true, 1, Millis(25), Timeout::Off), None);
        assert!(!t.observe(true, 1, Millis(u64::MAX), Millis(u64::MAX), Timeout::Off));
    }
}
