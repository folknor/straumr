//! Transport completion and delivery order for both WebSocket pumps.
//! Each entry runs until it needs one transport operation or has a result.
//! Only the connection and its outcomes survive cancellation. The pump owns
//! the attempts of one call, including which directions would block.

use std::{io, task::Poll, time::Duration};

use straumr_time::{LAST_ANSWER_TIME, is_news_of_loss, over};

use crate::{
    Interruption, IoFailure, IoOperation, OwnedCloseFrame,
    close::CloseCode,
    conn::{Connection, Drain, GiveUp, Polled, State},
    error::{Error, WsError, explanation, is_timeout},
    keepalive::Millis,
    tuning::{SEARCH_READ, SEARCH_RETRIES},
};

pub(crate) mod opening;
mod output;
mod receive;
mod teardown;
#[cfg(test)]
use crate::keepalive::Epoch;
use receive::Search;
#[cfg(any(feature = "dial", feature = "tokio"))]
pub(crate) use teardown::OutputEnd;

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
    last_output: Option<IoOperation>,
    pub(crate) shutdown: Option<Poll<io::Result<()>>>,
    /// The timeout of a write to a transport that can wait in both directions at
    /// once. For the rest of the call no input is given up for a write.
    pub(crate) stuck: Option<io::Error>,
    wrote: bool,
    read: Option<ReadFeedback>,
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
    pub(crate) fn interrupted(&self, op: IoOperation, e: io::Error) -> Error {
        let resume = if self.call == Call::Finish {
            Interruption::ResumeTeardown
        } else if op == IoOperation::Read {
            Interruption::RetryRead
        } else {
            Interruption::FlushAccepted
        };
        Error::interrupted(op, e, resume)
    }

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
    Write(IoFailure),
    /// It took nothing for the write timeout.
    Stalled,
    Deadline,
    Transport,
}

impl Abandoned {
    fn error(&self) -> Error {
        match self {
            Self::Write(e) => Error::Io(e.clone()),
            Self::Stalled => WsError::WriteTimeout.into(),
            Self::Deadline => WsError::CloseTimeout.into(),
            Self::Transport => Error::Closed,
        }
    }
}

pub(crate) struct Driver {
    pub(crate) conn: Connection,
    search: Search,
    delivery: Delivery,
    output: Output,
    listening: Listening,
    transport: Transport,
}

/// The connection owns the queued suffix. A dirty prefix accepted by the
/// transport survives even when the suffix is empty or withdrawn. Abandonment
/// overrides both obligations without losing evidence about accepted bytes.
#[derive(Default)]
struct Output {
    abandoned: Option<Abandoned>,
    dirty: bool,
    close_out: bool,
}
#[derive(Default)]
struct Listening {
    answer_end: Option<Millis>,
    unheard: usize,
}
#[derive(Default)]
struct Transport {
    read_done: bool,
    /// The peer left after the last delivery without the goodbye of TLS. Ours
    /// reaches nobody then, see [`departed`](Driver::departed).
    gone: bool,
    shut: bool,
    /// The deadline was seen to be over, which ends the wait for an EOF.
    expired: bool,
    /// [`finish`](Driver::finish) succeeded, perhaps without an EOF or a shutdown.
    finished: bool,
    /// The stream was lost after the last delivery, with work left for `finish`,
    /// which still has to tell.
    cut_short: Option<IoFailure>,
}

impl Driver {
    pub(crate) fn new(mut conn: Connection, leftover: &[u8]) -> Self {
        conn.feed_all(leftover);
        let dirty = conn.start_driver();
        Self {
            search: Search::new(conn.limits().close_search()),
            conn,
            delivery: Delivery::Reading,
            output: Output {
                dirty,
                ..Output::default()
            },
            listening: Listening::default(),
            transport: Transport::default(),
        }
    }

    /// Whether we still owe the peer a read after the handshake. Abort can
    /// inspect this without sampling a clock that may itself have failed.
    fn lingers(&self) -> bool {
        self.output.abandoned.is_none() && !self.transport.read_done && !self.transport.expired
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
        let teardown = !self.transport.finished && (self.lingers() || self.can_shut_down());
        self.conn.give_up(GiveUp::Transport);
        // budget: fixed: one error
        let error = IoFailure::new(IoOperation::Other, io::Error::other(cause));
        if self.write_failure().is_none() {
            self.output.abandoned = Some(Abandoned::Write(error.clone()));
        }
        match self.delivery {
            Delivery::Reading => self.delivery = Delivery::Ended(self.write_failure()),
            // Not an earlier failure of a write, which was told.
            Delivery::Ended(None) if teardown => self.transport.cut_short = Some(error),
            _ => {}
        }
        self.transport.shut = true;
    }

    /// Whether nothing more is written, which both halves have to hear of. The state of the
    /// connection need not change with it: the parser can still be open, or closed already.
    #[cfg(feature = "tokio")]
    pub(crate) fn output_abandoned(&self) -> bool {
        self.output.abandoned.is_some()
    }

    /// Whether both Closes are through, as far as this end can know: the peer's has come, and
    /// the transport has taken and flushed ours. The connection was closed cleanly then,
    /// whatever becomes of the transport (RFC 6455 section 7.1.4).
    pub(crate) fn handshake_done(&self) -> bool {
        self.conn.closed_by_peer() && self.output.abandoned.is_none() && !self.pending()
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
            BrokenPipe | ConnectionReset | NotConnected => {
                self.transport.gone || self.handshake_done()
            }
            ConnectionAborted if error.raw_os_error().is_some() => {
                self.transport.gone || self.handshake_done()
            }
            // A TLS stream repeats the end it found to whoever closes it.
            UnexpectedEof => self.transport.gone,
            _ => false,
        }
    }

    fn pending(&self) -> bool {
        self.output.dirty || self.conn.buffered_output() != 0
    }

    /// Also observes a Close queued before adoption.
    fn watch(&mut self, now: Duration) -> bool {
        if !self.conn.is_open() {
            self.conn.start_ending(now);
        }
        if !self.conn.ending_expired(now) {
            return false;
        }
        self.transport.expired = true;
        self.conn.withdraw_pong();
        if self.pending() && self.output.abandoned.is_none() {
            self.output.abandoned = Some(Abandoned::Deadline);
        }
        self.conn.expire_transport(self.output.dirty);
        true
    }

    pub(crate) fn write_failure(&self) -> Option<Error> {
        match &self.output.abandoned {
            Some(why @ (Abandoned::Write(_) | Abandoned::Stalled)) => Some(why.error()),
            _ => None,
        }
    }

    /// The stream has found in a read that it can send nothing any more. That is a failed write.
    /// It comes before what was read is parsed, and not beside a read that failed for good: that
    /// knows the reason itself, or a better one.
    pub(crate) fn lost(&mut self, now: Duration, turn: &mut Attempts, loss: io::Error) {
        if self.output.abandoned.is_none() {
            // budget: fixed: one error
            self.abandon(
                now,
                turn,
                Abandoned::Write(IoFailure::new(IoOperation::Write, over(loss))),
            );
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
        self.listening.answer_end.get_or_insert_with(|| {
            // Rounded up, or a part of a millisecond would be missing.
            Millis::ceiling(now) + LAST_ANSWER_TIME
        });
        turn.quiet() && self.answer_due(now) || self.listening.unheard >= SEARCH_RETRIES
    }

    fn answer_due(&self, now: Duration) -> bool {
        self.listening
            .answer_end
            .is_some_and(|end| end <= Millis::from_duration(now))
    }

    /// A look was put off or cut short, so nobody knows whether there is input. It only counts
    /// once there is no time left.
    fn unheard(&mut self, now: Duration) {
        self.listening.unheard += usize::from(self.answer_due(now));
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
            [self.conn.close_deadline(), self.listening.answer_end]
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
}

#[cfg(test)]
mod tests;
