//! Transport completion and delivery order for both WebSocket pumps.
//! Each entry runs until it needs one transport operation or has a result.
//! Only the connection and its outcomes survive cancellation. The pump owns
//! the attempts of one call, including which directions would block.

use std::{io, sync::Arc, task::Poll, time::Duration};

use straumr_time::{LAST_ANSWER_TIME, is_news_of_loss, over};

use crate::{
    OwnedCloseFrame,
    close::CloseCode,
    conn::{Connection, Drain, GiveUp, Polled, State},
    error::{Error, WsError, explanation, is_timeout},
    keepalive::Millis,
    tuning::{SEARCH_READ, SEARCH_RETRIES},
};

/// Map an adopted engine's last sample onto the driver's monotonic clock.
/// Keeping an offset also works when the host clock cannot represent a
/// synthetic start far enough in the past.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Epoch {
    start: std::time::Instant,
    offset: Duration,
}

impl Epoch {
    pub(crate) fn new(conn: &Connection, start: std::time::Instant) -> Self {
        Self {
            start,
            offset: conn.last_sample(),
        }
    }
    pub(crate) fn elapsed(self, now: std::time::Instant) -> Duration {
        // Use Deadline's own saturation search, with a whole clock second
        // so sub-tick rounding cannot be confused with the end of time.
        if straumr_time::Deadline::after(now, Duration::from_secs(1)).instant() == Some(now) {
            Duration::MAX
        } else {
            self.offset
                .saturating_add(now.saturating_duration_since(self.start))
        }
    }
    pub(crate) fn deadline(self, at: Duration) -> straumr_time::Deadline {
        straumr_time::Deadline::after(self.start, at.saturating_sub(self.offset))
    }
}

impl Connection {
    /// Driver admission samples the start before encoding, including a slow mask refill.
    pub(crate) fn enqueue_at(
        &mut self,
        now: Duration,
        send: impl FnOnce(&mut Self) -> Result<(), WsError>,
    ) -> Result<(), WsError> {
        send(self)?;
        if self.state() == State::Closing {
            self.start_ending(now);
        }
        Ok(())
    }
}

/// Input is still read, for a Close only, until there is none or the search
/// has cost its allowance. A late caller can find an answer given in time,
/// and a peer that floods cannot keep the connection.
#[derive(Clone, Copy, Debug)]
struct Ending {
    left: usize,
}

impl Ending {
    const fn new(allowance: usize) -> Self {
        Self { left: allowance }
    }

    /// Accounts for one read of `n` bytes after the deadline.
    fn searched(&mut self, n: usize) {
        self.left = self.left.saturating_sub(n.max(SEARCH_READ));
    }

    /// The maximum size of the next read.
    const fn remaining(&self) -> usize {
        self.left
    }

    /// Whether the search is over.
    const fn exhausted(&self) -> bool {
        self.left == 0
    }
}

/// A request suspends the operation. A completed error belongs to its caller.
pub(crate) type Suspension<T> = Result<Result<T, Error>, Request>;

/// A pump sees an explicit request or completion. Inside the engine
/// Suspension propagates nested requests with the question mark operator.
pub(crate) enum Step<T> {
    Done(Result<T, Error>),
    Need(Request),
}
impl<T> From<Suspension<T>> for Step<T> {
    fn from(value: Suspension<T>) -> Self {
        match value {
            Ok(r) => Self::Done(r),
            Err(r) => Self::Need(r),
        }
    }
}
use std::num::NonZeroUsize;
use straumr_time::{Way, WritePolicy};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limit {
    pub at: Millis,
    pub write: WritePolicy,
}
#[derive(Debug, Clone, Copy)]
pub(crate) enum OutputOp {
    Write,
    Flush,
}
#[derive(Debug, Clone, Copy)]
pub(crate) enum ReadPlan {
    Frame,
    Search(NonZeroUsize),
    Discard,
}
impl ReadPlan {
    pub(crate) fn max(self) -> Option<usize> {
        match self {
            Self::Search(n) => Some(n.get()),
            Self::Frame | Self::Discard => None,
        }
    }
}
#[derive(Debug)]
pub(crate) enum Request {
    Output(OutputOp),
    Read(ReadPlan),
    Shutdown,
    /// Wait for progress. A blocking driver exchanges stalled output
    /// against an input opportunity. A pollable one registers the wake.
    Wait(Option<Millis>),
}

/// Bytes have already been fed or committed by the pump. A short read
/// costs one attempt even if feeding those bytes took several commits.
#[derive(Debug)]
pub(crate) enum ReadFeedback {
    Bytes(usize),
    Eof,
    Failed(io::Error),
    Timeout(io::Error),
    NoRoom,
    /// A blocking read was given up to tell of a [loss](Driver::lost), and is made again. A pump
    /// sees to what is left of the stream's timeout.
    News(io::Error),
    /// A blocking read has found nothing by the time of a timer. That is the driver's
    /// to see to, and nothing to return.
    Due(io::Error),
    #[cfg(any(feature = "tokio", test))]
    Pending,
    #[cfg(any(feature = "tokio", test))]
    Yielded,
    #[cfg(any(feature = "tokio", test))]
    Skipped,
}

impl ReadFeedback {
    /// What a read of a blocking stream came to.
    pub(crate) fn of(read: io::Result<usize>) -> Self {
        match read {
            Ok(0) => Self::Eof,
            Ok(n) => Self::Bytes(n),
            Err(e) if straumr_time::is_recalled(&e) => Self::Failed(e),
            Err(e) if is_news_of_loss(&e) => Self::News(e),
            Err(e) if is_timeout(&e) => Self::Timeout(e),
            Err(e) => Self::Failed(e),
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Call {
    #[default]
    Ordinary,
    ExplicitFlush,
    Reply,
    Finish,
}
#[derive(Default, Clone, Copy)]
enum Wait {
    #[default]
    Poll,
    Blocking {
        bounded: bool,
    },
}
#[derive(Default)]
pub(crate) enum LatestWrite {
    #[default]
    Ready,
    Pending,
    Timeout(io::Error),
}
impl LatestWrite {
    pub(crate) fn take_timeout(&mut self) -> Option<io::Error> {
        if matches!(self, Self::Timeout(_))
            && let Self::Timeout(e) = std::mem::take(self)
        {
            Some(e)
        } else {
            None
        }
    }
}
#[derive(Default)]
pub(crate) struct Attempts {
    wait: Wait,
    call: Call,
    pub(crate) latest: LatestWrite,
    pub(crate) shutdown: Option<Poll<io::Result<()>>>,
    /// The timeout of a write to a transport that can wait in both directions at
    /// once. For the rest of the call no input is given up for a write.
    pub(crate) stuck: Option<io::Error>,
    wrote: bool,
    read: Option<ReadFeedback>,
    /// When the last read was asked for.
    pub(crate) asked: Duration,
    /// When the last write or flush was begun.
    pub(crate) begun: Duration,
    /// A timer ended the wait of the last write or flush, and not the stream.
    pub(crate) cut: bool,
    /// The write is one of a call that reads, whose timers all go on meanwhile.
    receiving: bool,
    /// It only sends what it can of a reply, behind a message that is about to be
    /// returned.
    flushed: bool,
}

impl Attempts {
    pub(crate) fn set_bounded(&mut self, bounded: bool) {
        self.wait = Wait::Blocking { bounded };
    }
    fn is_blocking(&self) -> bool {
        matches!(self.wait, Wait::Blocking { .. })
    }

    pub(crate) fn blocking() -> Self {
        Self {
            wait: Wait::Blocking { bounded: false },
            ..Self::default()
        }
    }

    pub(crate) fn explicit_flush() -> Self {
        Self {
            call: Call::ExplicitFlush,
            ..Self::blocking()
        }
    }

    pub(crate) fn reply() -> Self {
        Self {
            call: Call::Reply,
            ..Self::blocking()
        }
    }

    fn quiet(&self) -> bool {
        #[cfg(any(feature = "tokio", test))]
        if matches!(self.read, Some(ReadFeedback::Pending)) {
            return true;
        }
        matches!(self.read, Some(ReadFeedback::Timeout(_)))
    }
}

enum Delivery {
    Reading,
    /// No more parsing. Hold the outcome across pending writes and shutdown.
    Last(Result<Option<OwnedCloseFrame>, Error>),
    /// One remaining error at most, including a failed echo or shutdown. It stays here
    /// while [`finish`](Driver::finish) or [`end`](Driver::end) tears the stream down, so a
    /// receive can still tell it if that call is given up.
    Ended(Option<Error>),
}

enum Abandoned {
    /// Shared by everybody who asks.
    Write(Arc<io::Error>),
    /// It took nothing for the write timeout.
    Stalled,
    Deadline,
    Transport,
}

impl Abandoned {
    fn error(&self) -> Error {
        match self {
            Self::Write(e) => Error::Io(Arc::clone(e)),
            Self::Stalled => WsError::WriteTimeout.into(),
            Self::Deadline => WsError::CloseTimeout.into(),
            Self::Transport => Error::Closed,
        }
    }
}

pub(crate) struct Driver {
    pub(crate) conn: Connection,
    search: Ending,
    delivery: Delivery,
    abandoned: Option<Abandoned>,
    /// Until when input is waited for once the output was lost.
    answer_end: Option<Millis>,
    /// Looks after that which were put off or interrupted.
    unheard: usize,
    dirty: bool,
    /// This end's Close was written and flushed while the peer's was awaited.
    /// Only a Pong can follow it.
    close_out: bool,
    read_done: bool,
    /// The peer left after the last delivery without the goodbye of TLS. Ours
    /// reaches nobody then, see [`departed`](Self::departed).
    gone: bool,
    shut: bool,
    /// The deadline was seen to be over, which ends the wait for an EOF.
    expired: bool,
    /// [`finish`](Self::finish) succeeded, perhaps without an EOF or a shutdown.
    finished: bool,
    /// The stream was lost after the last delivery, with work left for `finish`,
    /// which still has to tell.
    cut_short: Option<Arc<io::Error>>,
}

impl Driver {
    pub(crate) fn new(mut conn: Connection, leftover: &[u8]) -> Self {
        conn.feed_all(leftover);
        let dirty = conn.start_driver();
        Self {
            search: Ending::new(conn.limits().close_search()),
            conn,
            delivery: Delivery::Reading,
            abandoned: None,
            answer_end: None,
            unheard: 0,
            dirty,
            close_out: false,
            read_done: false,
            gone: false,
            shut: false,
            expired: false,
            finished: false,
            cut_short: None,
        }
    }

    /// Whether we still owe the peer a read after the handshake. Abort can
    /// inspect this without sampling a clock that may itself have failed.
    fn lingers(&self) -> bool {
        self.abandoned.is_none() && !self.read_done && !self.expired
    }

    fn wait_for_peer(&mut self, now: Duration) -> bool {
        self.lingers() && !self.watch(now)
    }

    /// A poll or setter panicked, which leaves the state of the transport unknown. No more
    /// I/O is safe, including a shutdown that might flush bytes.
    ///
    /// A failed write and an outcome that is held stay what they are. So nothing
    /// is dropped here that somebody else made while handling the first panic.
    #[cfg(feature = "tokio")]
    pub(crate) fn abort(&mut self, cause: crate::DriverAborted) {
        let teardown = !self.finished && (self.lingers() || self.can_shut_down());
        self.conn.give_up(GiveUp::Transport);
        // budget: fixed: one error
        let error = Arc::new(io::Error::other(cause));
        if self.write_failure().is_none() {
            self.abandoned = Some(Abandoned::Write(Arc::clone(&error)));
        }
        match self.delivery {
            Delivery::Reading => self.delivery = Delivery::Ended(self.write_failure()),
            // Not an earlier failure of a write, which was told.
            Delivery::Ended(None) if teardown => self.cut_short = Some(error),
            _ => {}
        }
        self.shut = true;
    }

    /// Whether nothing more is written, which both halves have to hear of. The state of the
    /// connection need not change with it: the parser can still be open, or closed already.
    #[cfg(feature = "tokio")]
    pub(crate) fn output_abandoned(&self) -> bool {
        self.abandoned.is_some()
    }

    /// Whether both Closes are through, as far as this end can know: the peer's has come, and
    /// the transport has taken and flushed ours. The connection was closed cleanly then,
    /// whatever becomes of the transport (RFC 6455 section 7.1.4).
    pub(crate) fn handshake_done(&self) -> bool {
        self.conn.closed_by_peer() && self.abandoned.is_none() && !self.pending()
    }

    /// Whether `error` says only that the peer has left, when there was nothing more to tell it.
    /// A peer that drops its socket once it has our Close answers our goodbye with a reset, and
    /// whether that comes before the goodbye, behind it or not at all is a race. It never said
    /// that anything had arrived. Windows can say of such a reset that the connection was aborted.
    /// Without a code of the system a `ConnectionAborted` is not taken for that: a timeout that has
    /// ended a stream is one, and so is a server's own end of a connection.
    fn departed(&self, error: &io::Error) -> bool {
        use io::ErrorKind::{
            BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected, UnexpectedEof,
        };
        match error.kind() {
            BrokenPipe | ConnectionReset | NotConnected => self.gone || self.handshake_done(),
            ConnectionAborted if error.raw_os_error().is_some() => {
                self.gone || self.handshake_done()
            }
            // A TLS stream repeats the end it found to whoever closes it.
            UnexpectedEof => self.gone,
            _ => false,
        }
    }

    fn pending(&self) -> bool {
        self.dirty || self.conn.buffered_output() != 0
    }

    /// Also observes a Close queued before adoption.
    fn watch(&mut self, now: Duration) -> bool {
        if !self.conn.is_open() {
            self.conn.start_ending(now);
        }
        if !self.conn.ending_expired(now) {
            return false;
        }
        self.expired = true;
        self.conn.withdraw_pong();
        if self.pending() && self.abandoned.is_none() {
            self.abandoned = Some(Abandoned::Deadline);
        }
        self.conn.expire_transport(self.dirty);
        true
    }

    pub(crate) fn write_failure(&self) -> Option<Error> {
        match &self.abandoned {
            Some(why @ (Abandoned::Write(_) | Abandoned::Stalled)) => Some(why.error()),
            _ => None,
        }
    }

    /// The stream has found in a read that it can send nothing any more. That is a failed write.
    /// It comes before what was read is parsed, and not beside a read that failed for good: that
    /// knows the reason itself, or a better one.
    pub(crate) fn lost(&mut self, now: Duration, turn: &mut Attempts, loss: io::Error) {
        if self.abandoned.is_none() {
            // budget: fixed: one error
            self.abandon(now, turn, Abandoned::Write(Arc::new(over(loss))));
        }
    }

    /// Whether no more input is waited for since the output was lost, though more is needed.
    ///
    /// The peer may have said why it left, or have sent messages, and that can still be on its
    /// way. So whoever receives waits for it, [`LAST_ANSWER_TIME`] at most and never past the
    /// close deadline. The time runs from the first look and not from the failure, which a
    /// sender can have found long before, and nothing starts it over: a peer that says
    /// something now and then would otherwise put off the word of the failure for ever. What is
    /// there when it is over is still read, up to the first look that finds nothing.
    ///
    /// A call that only ends the connection has nobody to give an answer to. And a blocking
    /// stream that keeps to no time could hold it for ever.
    fn unanswered(&mut self, now: Duration, turn: &Attempts) -> bool {
        if self.write_failure().is_none() {
            return false;
        }
        if turn.call == Call::Finish || matches!(turn.wait, Wait::Blocking { bounded: false }) {
            return true;
        }
        self.answer_end.get_or_insert_with(|| {
            // Rounded up, or a part of a millisecond would be missing.
            Millis::ceiling(now) + LAST_ANSWER_TIME
        });
        turn.quiet() && self.answer_due(now) || self.unheard >= SEARCH_RETRIES
    }

    fn answer_due(&self, now: Duration) -> bool {
        self.answer_end
            .is_some_and(|end| end <= Millis::from_duration(now))
    }

    /// A look was put off or cut short, so nobody knows whether there is input. It only counts
    /// once there is no time left.
    fn unheard(&mut self, now: Duration) {
        self.unheard += usize::from(self.answer_due(now));
    }

    /// Whether the peer is still held to its times: that it says something, and gets a message
    /// done. It is not once it cannot be told. What ends the connection then is the time for its
    /// last words, however they are cut.
    fn judges(&self) -> bool {
        self.write_failure().is_none()
    }

    /// When there is something to do though nothing has come.
    fn next_timer(&self) -> Option<Millis> {
        if self.judges() {
            self.conn.next_deadline()
        } else {
            [self.conn.close_deadline(), self.answer_end]
                .into_iter()
                .flatten()
                .min()
        }
    }

    fn check_progress(&mut self, now: Duration) -> Result<(), WsError> {
        if self.judges() {
            self.conn.check_progress(now)
        } else {
            Ok(())
        }
    }

    pub(crate) fn sendable(&mut self, now: Duration) -> Result<(), Error> {
        self.watch(now);
        if let Some(error) = self.write_failure() {
            return Err(error);
        }
        if self.conn.is_open() {
            Ok(())
        } else {
            Err(Error::Closed)
        }
    }

    /// A successful write always dirties the stream, even if it emptied
    /// the engine queue. Only a subsequent successful flush clears it.
    pub(crate) fn wrote(&mut self, now: Duration, turn: &mut Attempts, result: io::Result<usize>) {
        turn.wrote = true;
        match result {
            Ok(0) => self.write_error(now, turn, io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                if let Err(error) = self.conn.advance_output(n) {
                    if matches!(self.delivery, Delivery::Reading) {
                        self.hold(now, Err(error));
                    }
                }
                self.dirty = true;
            }
            Err(e) => self.write_error(now, turn, e),
        }
    }

    pub(crate) fn flushed(&mut self, now: Duration, turn: &mut Attempts, result: io::Result<()>) {
        turn.wrote = true;
        match result {
            Ok(()) => {
                self.dirty = false;
                self.conn.output_flushed();
                turn.flushed = true;
                // A flush is asked for only once the queue is empty.
                self.close_out |= self.conn.state() == State::Closing;
            }
            Err(e) => {
                // Even an explicit flush of a clean queue can find transport
                // output waiting. Keep the work alongside its write timer.
                if turn.is_blocking() && e.kind() == io::ErrorKind::WouldBlock {
                    self.dirty = true;
                }
                self.write_error(now, turn, e);
            }
        }
    }

    fn write_error(&mut self, now: Duration, turn: &mut Attempts, e: io::Error) {
        if e.kind() == io::ErrorKind::Interrupted {
            // Retry immediately, but no bytes moved and no flush completed.
            // Repeated interruptions must not keep restarting the write timer.
            self.no_room(now, turn);
            return;
        }
        // Only this says that the call can be made again. A write that timed
        // out has ended the stream, as on Windows, and a pollable one has no
        // business blocking.
        if turn.is_blocking() && e.kind() == io::ErrorKind::WouldBlock {
            if self.no_room(now, turn) {
                return;
            }
            if turn.cut && turn.call != Call::Reply {
                // A call that reads looks for input before it takes this for silence.
                turn.stuck = Some(e);
            } else {
                turn.latest = LatestWrite::Timeout(e);
            }
            return;
        }
        // budget: fixed: one error
        self.abandon(now, turn, Abandoned::Write(Arc::new(over(e))));
    }

    /// The last write or flush found no room. Whether that was once too often, which
    /// both halves have to hear of.
    pub(crate) fn no_room(&mut self, now: Duration, turn: &mut Attempts) -> bool {
        let stalled = self.conn.output_stalled(turn.begun);
        if stalled {
            self.abandon(now, turn, Abandoned::Stalled);
        }
        stalled
    }

    fn abandon(&mut self, now: Duration, turn: &mut Attempts, why: Abandoned) {
        self.conn.start_ending(now);
        self.abandoned = Some(why);
        // A quiet read before the write cannot settle what came with its failure.
        if !turn.is_blocking() && turn.quiet() {
            turn.read = None;
        }
        if self.conn.state() == State::Closed {
            self.conn.give_up(GiveUp::Transport);
        }
    }

    /// What there is to send, if anything still may be sent and the driver still
    /// reads for a message.
    pub(crate) fn offer(&mut self, now: Duration) -> Option<OutputOp> {
        let offers = !self.watch(now)
            && self.abandoned.is_none()
            && self.pending()
            && matches!(self.delivery, Delivery::Reading);
        offers.then(|| self.output_request())
    }

    fn output_request(&self) -> OutputOp {
        if self.conn.buffered_output() > 0 {
            OutputOp::Write
        } else {
            OutputOp::Flush
        }
    }

    /// Sender entry. Never consumes an outcome belonging to receive.
    pub(crate) fn drain(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        let late = self.watch(now);
        if let Some(why) = &self.abandoned {
            return Ok(Err(why.error()));
        }
        if let Some(e) = turn.latest.take_timeout() {
            return Ok(Err(e.into()));
        }
        if late || !(self.pending() || turn.call == Call::ExplicitFlush && !turn.flushed) {
            return Ok(Ok(()));
        }
        #[cfg(any(feature = "tokio", test))]
        if matches!(turn.latest, LatestWrite::Pending) {
            return Err(Request::Wait(self.conn.output_deadline()));
        }
        turn.receiving = turn.call == Call::Reply;
        Err(Request::Output(self.output_request()))
    }

    /// Until when a blocking call may wait on the stream, and whether past that nothing
    /// more is to be written. `write` is for a write or a flush.
    pub(crate) fn limit(&self, now: Duration, turn: &Attempts, way: Way) -> Option<Limit> {
        let write = matches!(way, Way::Write);
        let close = self.conn.close_deadline();
        let timers = if !write || turn.receiving {
            self.next_timer()
        } else {
            None
        };
        let room = if write {
            self.conn.write_end(now)
        } else {
            None
        };
        let first = [close, timers, room].into_iter().flatten().min()?;
        Some(Limit {
            at: first,
            write: if close == Some(first) {
                WritePolicy::HardStop
            } else {
                WritePolicy::FinalAttempt
            },
        })
    }

    /// Idempotent across retry and cancellation, including Sink::poll_close.
    pub(crate) fn close(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
        code: CloseCode,
        reason: &str,
    ) -> Suspension<()> {
        if self.sendable(now).is_ok()
            && let Err(e) = self.conn.enqueue_at(now, |conn| conn.close(code, reason))
        {
            return Ok(Err(Error::refused(e)));
        }
        self.drain(now, turn)
    }

    fn hold(&mut self, now: Duration, outcome: Result<Option<OwnedCloseFrame>, WsError>) {
        self.conn.start_ending(now);
        self.delivery =
            Delivery::Last(outcome.map_err(|e| self.write_failure().unwrap_or(Error::Protocol(e))));
        if self.write_failure().is_some() {
            self.conn.give_up(GiveUp::Transport);
        }
    }

    fn give_up(&mut self, now: Duration, why: GiveUp, error: Error) {
        self.conn.start_ending(now);
        let error = match self.write_failure() {
            Some(lost) => explanation(error).unwrap_or(lost),
            None => error,
        };
        self.conn.give_up(if self.write_failure().is_some() {
            GiveUp::Transport
        } else {
            why
        });
        self.abandoned.get_or_insert(Abandoned::Transport);
        self.delivery = Delivery::Ended(Some(error));
    }

    /// Feed back exactly once per Read request, even on an interrupted
    /// attempt. A budget skip never spends the search allowance.
    pub(crate) fn read(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
        plan: ReadPlan,
        result: ReadFeedback,
    ) {
        turn.wrote = false;
        #[cfg(any(feature = "tokio", test))]
        if matches!(result, ReadFeedback::Skipped) {
            turn.read = Some(result);
            return;
        }
        if matches!(plan, ReadPlan::Search(_)) {
            self.search.searched(match result {
                ReadFeedback::Bytes(n) => n,
                _ => 0,
            });
        }
        let lingering = matches!(self.delivery, Delivery::Ended(_));
        match result {
            ReadFeedback::Eof => {
                self.read_done = true;
                self.conn.feed_eof();
            }
            // A pollable stream has the timers beside it. A blocking one is asked
            // again, and signals that come often enough would put them off for
            // ever. The peer was silent when the read began. It is not known to
            // be now: the process may have been stopped since, and what came
            // meanwhile lies there unread.
            ReadFeedback::Failed(e) if e.kind() == io::ErrorKind::Interrupted => {
                self.unheard(now);
                if turn.is_blocking() {
                    self.silent(turn.asked);
                }
            }
            ReadFeedback::Failed(e) => {
                self.read_done = true;
                if lingering && e.kind() == io::ErrorKind::UnexpectedEof {
                    // TLS says so of a peer that closed without close_notify,
                    // as many do. That guards against a truncation, and all
                    // that this end reads has been delivered: with a Close
                    // before it the connection ended cleanly (RFC 6455
                    // section 7.1.4).
                    self.gone = true;
                    self.conn.feed_eof();
                } else if lingering && self.departed(&e) {
                    self.conn.give_up(GiveUp::Transport);
                    self.give_up_shutdown();
                } else if lingering {
                    self.conn.give_up(GiveUp::Transport);
                    // The Close has already been delivered. Only finish
                    // is still reading, and it owns this failure.
                    // budget: fixed: one error
                    self.cut_short = Some(Arc::new(over(e)));
                } else {
                    // A blocking timeout is a `Timeout`, so this is the end.
                    self.give_up(now, GiveUp::Transport, over(e).into());
                }
            }
            ReadFeedback::Bytes(_) => {
                self.conn.record_input(now);
                turn.latest = LatestWrite::Ready;
                turn.read = Some(result);
            }
            #[cfg(any(feature = "tokio", test))]
            ReadFeedback::Yielded => {
                self.unheard(now);
                turn.read = Some(result);
            }
            ReadFeedback::NoRoom => {
                turn.read = Some(result);
            }
            ReadFeedback::News(_) => {}
            ReadFeedback::Due(e) => {
                self.silent(now);
                // With nothing in `turn.read` the call goes on, in both directions. Past
                // the close deadline, or that of an answer, it was the last look.
                if self.watch(now) || self.answer_due(now) {
                    turn.read = Some(ReadFeedback::Timeout(e));
                }
            }
            quiet => {
                turn.read = Some(quiet);
                self.silent(now);
            }
        }
    }

    /// A read found that nothing had come by `now`.
    fn silent(&mut self, now: Duration) {
        if !matches!(self.delivery, Delivery::Ended(_))
            && !self.watch(now)
            && self.judges()
            && let Err(e) = self.conn.tick(now)
        {
            self.hold(now, Err(e));
        }
    }

    /// A read and a write alternate on a pollable transport. A blocking
    /// transport must finish the write before waiting for a reply. If the
    /// write itself timed out it does both together.
    fn input(&self, now: Duration, late: bool, turn: &mut Attempts) -> Request {
        #[cfg(any(feature = "tokio", test))]
        if matches!(turn.read, Some(ReadFeedback::Skipped)) {
            return Request::Wait(None);
        }
        let stuck = matches!(turn.latest, LatestWrite::Timeout(_)) || turn.stuck.is_some();
        if (turn.is_blocking() || !turn.wrote || turn.read.is_some())
            && self.pending()
            && self.abandoned.is_none()
            && !matches!(turn.latest, LatestWrite::Pending)
        {
            // A timeout of the stream is returned to the caller, who may not come back. If
            // the write timeout is over as well, one more attempt has to tell first.
            if !stuck || (turn.is_blocking() && turn.quiet() && self.conn.write_overdue(now)) {
                turn.receiving = true;
                return Request::Output(self.output_request());
            }
            if turn.read.is_none() {
                return Request::Wait(self.next_timer());
            }
        }
        if turn.read.is_some() {
            // A yielding stream has arranged its own wake. Returning an
            // already due timer here could spend the whole search in one poll.
            return Request::Wait(if turn.quiet() {
                self.next_timer()
            } else {
                None
            });
        }
        Request::Read(if late {
            ReadPlan::Search(
                NonZeroUsize::new(self.search.remaining())
                    .expect("exhausted search ends before input"),
            )
        } else {
            ReadPlan::Frame
        })
    }

    pub(crate) fn receive<T>(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
        mut poll: impl FnMut(&mut Connection) -> Result<Polled<T>, WsError>,
        wrap_close: impl FnOnce(Option<OwnedCloseFrame>) -> T,
    ) -> Suspension<T> {
        let late = self.watch(now);
        let fresh = matches!(
            turn.read,
            Some(ReadFeedback::Bytes(_) | ReadFeedback::NoRoom)
        );
        if fresh {
            turn.read = None;
        }
        while matches!(self.delivery, Delivery::Reading) {
            // A late search must never touch the caller's receive buffer.
            let event = if late {
                self.conn.poll_close_search()
            } else {
                poll(&mut self.conn)
            };
            match event {
                Ok(Polled::Close(close)) => self.hold(now, Ok(close)),
                Err(e) => self.hold(now, Err(e)),
                Ok(Polled::Closed) => self.delivery = Delivery::Ended(None),
                Ok(Polled::Message(message)) => {
                    // A caller-owned buffer has already changed. Return it
                    // immediately, even if the next message is overdue.
                    if let Err(e) = self.check_progress(now) {
                        self.hold(now, Err(e));
                    }
                    return Ok(Ok(message));
                }
                Ok(Polled::Discarded) => {
                    // finish discards complete events even before expiry.
                    if late {
                        // What was discarded may have been a Ping. Its
                        // answer would be a write past the deadline.
                        self.conn.withdraw_pong();
                    } else if let Err(e) = self.check_progress(now) {
                        self.hold(now, Err(e));
                    }
                }
                Ok(Polled::NeedInput) => {
                    let quiet = turn.quiet();
                    if (late && (quiet || self.search.exhausted())) || self.unanswered(now, turn) {
                        self.give_up(now, GiveUp::CloseTimeout, WsError::CloseTimeout.into());
                        break;
                    }
                    if fresh
                        && !late
                        && let Err(e) = self.check_progress(now)
                    {
                        self.hold(now, Err(e));
                        break;
                    }
                    let request = self.input(now, late, turn);
                    if matches!(request, Request::Read(_))
                        || (matches!(request, Request::Wait(_))
                            && turn.is_blocking()
                            && turn.read.is_none())
                    {
                        turn.asked = now;
                        if !fresh && !late {
                            self.conn.before_read(now);
                        }
                    }
                    if turn.is_blocking()
                        && matches!(request, Request::Wait(_))
                        && let Some(ReadFeedback::Timeout(e)) = turn.read.take()
                    {
                        return Ok(Err(e.into()));
                    }
                    return Err(request);
                }
            }
        }
        self.deliver(now, turn).map(|result| result.map(wrap_close))
    }

    fn deliver(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
    ) -> Suspension<Option<OwnedCloseFrame>> {
        if let Delivery::Ended(error) = &mut self.delivery {
            if let Some(e) = error.take() {
                return Ok(Err(e));
            }
            // A blocking timeout writing a protocol failure's Close may
            // leave bytes to retry after the error has been delivered.
            if self.pending()
                && self.abandoned.is_none()
                && let Err(e) = self.drain(now, turn)?
                && e.is_timeout()
            {
                return Ok(Err(e));
            }
            return Ok(Err(Error::Closed));
        }
        let failure = match self.drain(now, turn)? {
            Err(e)
                if turn.is_blocking()
                    && e.is_timeout()
                    && matches!(self.delivery, Delivery::Last(Ok(_))) =>
            {
                return Ok(Err(e));
            }
            Err(e) => Some(e),
            Ok(()) => self.shutdown(now, turn)?.err(),
        };
        self.conn.release_memory();
        let Delivery::Last(outcome) = std::mem::replace(&mut self.delivery, Delivery::Ended(None))
        else {
            unreachable!("an outcome is held until delivery");
        };
        if outcome.is_ok() {
            self.delivery = Delivery::Ended(failure);
        }
        Ok(outcome)
    }

    /// A graceful shutdown could flush abandoned bytes. Leave the transport for
    /// drop in that case.
    fn can_shut_down(&self) -> bool {
        let drain = if self.abandoned.is_some() {
            Drain::Abandoned
        } else if self.pending() {
            Drain::Pending
        } else {
            Drain::Drained
        };
        self.conn.transport_end(drain) && !self.dirty && !self.shut
    }

    fn shutdown(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        let late = self.watch(now);
        // Read + Write has no shutdown.
        if turn.is_blocking() || !self.can_shut_down() {
            return Ok(Ok(()));
        }
        match turn.shutdown.take() {
            None => Err(Request::Shutdown),
            Some(Poll::Pending) if late => Ok(Err(WsError::CloseTimeout.into())),
            Some(Poll::Pending) => Err(Request::Wait(self.conn.close_deadline())),
            Some(Poll::Ready(Err(e))) if e.kind() == io::ErrorKind::Interrupted => {
                if late {
                    Ok(Err(WsError::CloseTimeout.into()))
                } else {
                    Err(Request::Shutdown)
                }
            }
            Some(Poll::Ready(said)) => Ok(self.said_goodbye(said)),
        }
    }

    /// What has come of the end of the output, for good.
    fn said_goodbye(&mut self, said: io::Result<()>) -> Result<(), Error> {
        let Err(error) = said else {
            self.shut = true;
            return Ok(());
        };
        let departed = self.departed(&error);
        self.give_up_shutdown();
        if departed {
            Ok(())
        } else {
            Err(over(error).into())
        }
    }

    /// The end cannot be said to the peer any more. It is not tried again, and nobody
    /// waits for an answer to it.
    fn give_up_shutdown(&mut self) {
        self.shut = true;
        self.read_done = true;
    }

    /// The closing handshake, up to its outcome. What it failed with is held in
    /// [`Delivery::Ended`], for [`told`](Self::told). An error returned from here has
    /// settled nothing: the Close was refused, or a blocking stream timed out.
    fn handshake(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        turn.call = Call::Finish;
        if self.sendable(now).is_ok() {
            if let Err(e) = self
                .conn
                .enqueue_at(now, |conn| conn.close(CloseCode::NORMAL, ""))
            {
                return Ok(Err(Error::refused(e)));
            }
        }
        // A blocking read could wait forever for the answer to a Close
        // still waiting to leave. This also holds when finish is retried
        // after the stream returned WouldBlock on a write or flush. Behind
        // the Close a Pong without room holds back nothing: the peer may
        // have stopped reading because its own Close is already here.
        if turn.is_blocking()
            && self.conn.state() == State::Closing
            && !self.close_out
            && self.abandoned.is_none()
            && let Err(e) = self.drain(now, turn)?
            && e.is_timeout()
        {
            return Ok(Err(e));
        }
        while !matches!(self.delivery, Delivery::Ended(Some(_))) {
            match self.receive(now, turn, Connection::poll_close_search, drop)? {
                Ok(()) => {}
                Err(Error::Closed) => break,
                Err(e) if e.is_timeout() => return Ok(Err(e)),
                Err(e) => self.delivery = Delivery::Ended(Some(e)),
            }
        }
        // A blocking timeout can have left the Close of a failure to retry.
        if self.pending()
            && self.abandoned.is_none()
            && let Err(e) = self.drain(now, turn)?
            && e.is_timeout()
        {
            return Ok(Err(e));
        }
        Ok(Ok(()))
    }

    /// The first failure of the end that nobody has heard of, told once.
    fn told(&mut self) -> Result<(), Error> {
        let held = match &mut self.delivery {
            Delivery::Ended(error) => error.take(),
            _ => None,
        };
        let cut_short = self.cut_short.take().map(Error::Io);
        held.or(cut_short).map_or(Ok(()), Err)
    }

    /// The closing handshake, and for a pollable stream the end of it: unread input is
    /// dropped until EOF or expiry, then the stream is shut down. Whatever failed is told
    /// at last. A blocking caller owns transport teardown.
    pub(crate) fn finish(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        if let Err(e) = self.handshake(now, turn)? {
            return Ok(Err(e));
        }
        if !turn.is_blocking() && self.wait_for_peer(now) {
            return Err(match turn.read {
                // More can be there already, and nothing else would wake this call for it.
                None | Some(ReadFeedback::Bytes(_)) => Request::Read(ReadPlan::Discard),
                Some(_) => Request::Wait(self.conn.close_deadline()),
            });
        }
        let ended = self.shutdown(now, turn)?;
        self.finished = ended.is_ok();
        Ok(self.told().and(ended))
    }

    /// `finish` for a blocking stream that can be ended, and then that end, in the order
    /// of a pollable one: a server ends its output first and waits for the peer to do the
    /// same, a client the other way round. Whatever failed is told at last. A timeout of the
    /// stream comes back at once, and another call goes on.
    pub(crate) fn end(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        if let Err(e) = self.handshake(now, turn)? {
            return Ok(Err(e));
        }
        if !self.conn.transport_broken()
            && self.can_shut_down()
            && let Err(e) = self.goodbye(now, turn)?
        {
            if e.is_timeout() {
                return Ok(Err(e));
            }
            self.give_up_shutdown();
            if let Delivery::Ended(held) = &mut self.delivery {
                held.get_or_insert(e);
            }
        }
        // After a failed write nothing is on its way that a reset could still cost.
        if self.wait_for_peer(now) {
            if let Some(ReadFeedback::Timeout(e)) = turn.read.take() {
                return Ok(Err(e.into()));
            }
            return Err(Request::Read(ReadPlan::Discard));
        }
        Ok(self.told())
    }

    /// Ends the output of a blocking stream. At the deadline there is one attempt that
    /// does not wait.
    fn goodbye(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        use io::ErrorKind::{Interrupted, WouldBlock};
        let Some(Poll::Ready(said)) = turn.shutdown.take() else {
            return Err(Request::Shutdown);
        };
        match said {
            Err(e) if matches!(e.kind(), Interrupted | WouldBlock) => {
                if self.watch(now) {
                    Ok(Err(WsError::CloseTimeout.into()))
                } else if e.kind() == Interrupted || turn.cut {
                    Err(Request::Shutdown)
                } else {
                    Ok(Err(e.into()))
                }
            }
            said => Ok(self.said_goodbye(said)),
        }
    }
}

#[cfg(test)]
mod tests;
