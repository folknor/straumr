//! Sans-IO session. A turn holds only transient scheduling decisions.
//! Complete each request before asking again. A new poll may start a
//! different operation, leaving buffered data and held outcomes intact.

use std::{io, time::Duration};

use straumr_host::{LAST_ANSWER_TIME, conclude};

use crate::{
    IoFailure, IoOperation, OwnedCloseFrame, Resume,
    close::CloseCode,
    conn::{Connection, GiveUp, OutputLoss, Polled},
    error::{Error, WsError, explanation},
    keepalive::Millis,
    tuning::{SEARCH_READ, SEARCH_RETRIES},
};

pub(crate) mod opening;
mod outcome;
pub(crate) mod port;
pub(crate) use outcome::HandBack;
pub use outcome::{Goodbye, Output};
mod output;
mod receive;
mod teardown;
#[cfg(test)]
use crate::keepalive::Epoch;
#[cfg(any(feature = "dial", feature = "tokio"))]
pub(crate) use port::OutputEnd;
use receive::Search;

/// A request suspends the operation. A completed error belongs to its caller.
pub type Suspension<T> = Result<Result<T, Error>, Request>;

/// A pump sees an explicit request or completion. Inside the engine
/// Suspension propagates nested requests with the question mark operator.
pub enum Step<T> {
    /// The call completed.
    Done(Result<T, Error>),
    /// Perform this operation and resume.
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
use straumr_host::{Way, WritePolicy};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Deadline and retry policy for one blocking attempt.
pub struct Limit {
    /// Absolute time on the connection clock.
    pub at: Millis,
    /// Whether to allow an attempt at the deadline.
    pub write: WritePolicy,
}
#[derive(Debug, Clone, Copy)]
/// The output operation to attempt.
pub enum OutputOp {
    /// Write the current output slice.
    Write,
    /// Flush the transport.
    Flush,
}
#[derive(Debug, Clone, Copy)]
/// How to use bytes from the next read.
pub enum ReadPlan {
    /// Read into the connection.
    Frame,
    /// Read at most this many bytes in the final search.
    Search(NonZeroUsize),
    /// Discard bytes while waiting for EOF.
    Discard,
}
impl ReadPlan {
    /// Maximum read size imposed by a late search.
    #[must_use]
    pub fn max(self) -> Option<usize> {
        match self {
            Self::Search(n) => Some(n.get()),
            Self::Frame | Self::Discard => None,
        }
    }
}
#[derive(Debug, Clone, Copy)]
/// One operation for the transport.
pub enum Request<R = ReadPlan, L = Option<Limit>, X = io::Error, W = Option<Millis>> {
    /// Write or flush.
    Output(OutputOp, L),
    /// Read according to the plan.
    Read(R, L),
    /// End transport output.
    Shutdown(Goodbye, L),
    /// Give a stalled write and a read a chance together.
    Exchange(X, L),
    /// Sleep until readiness or the indicated time.
    Wait(W),
}

/// Bytes have already been fed or committed by the pump. A short read
/// costs one attempt even if feeding those bytes took several commits.
#[derive(Debug)]
pub enum ReadFeedback {
    /// Number of bytes received.
    Bytes(usize),
    /// The peer ended input.
    Eof,
    /// Retry without inferring silence.
    Interrupted,
    /// Permanent read failure.
    Failed(io::Error),
    /// The stream reached its own timeout.
    Timeout(io::Error),
    /// Poll the engine for an allocation failure.
    NoRoom,
    /// A blocking read was given up to tell of a [loss](Session::lost), and is made again. A pump
    /// sees to what is left of the stream's timeout.
    News(io::Error),
    /// A blocking read has found nothing by the time of a timer. That is the driver's
    /// to see to, and nothing to return.
    Due(io::Error),
    /// A poll found no bytes and registered a wake.
    Pending,
    /// The stream asked to be polled again.
    Yielded,
    /// The poll budget ended before the attempt.
    Skipped,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Call {
    #[default]
    Ordinary,
    ExplicitFlush,
    Reply,
    Finish,
}
#[derive(Default)]
enum Room {
    #[default]
    Ready,
    Pending,
    Timeout(OutputOp, io::Error),
    Exchange(io::Error),
}

/// A single blocking call or poll. Only the session changes its scheduling state.
pub struct Attempts<const BLOCKS: bool = false> {
    bounded: bool,
    call: Call,
    room: Room,
    shutdown: Option<Output<()>>,
    wrote: bool,
    read: Option<ReadFeedback>,
    flushed: bool,
}

impl<const B: bool> Attempts<B> {
    fn new(bounded: bool, call: Call) -> Self {
        Self {
            bounded,
            call,
            room: Room::Ready,
            shutdown: None,
            wrote: false,
            read: None,
            flushed: false,
        }
    }
    fn reconsider(&mut self) {
        if !B && self.quiet() {
            self.read = None;
        }
    }
    /// Complete an end-of-output request.
    pub fn ended(&mut self, outcome: Output<()>) {
        self.shutdown = Some(outcome);
    }

    /// Describe an interrupted attempt and the operation to resume.
    pub(crate) fn interrupted(&self, op: IoOperation, e: HandBack) -> Error {
        let resume = if self.call == Call::Finish {
            Resume::Teardown
        } else if op == IoOperation::Read {
            Resume::RetryRead
        } else {
            Resume::FlushAccepted
        };
        Error::interrupted(op, e, resume)
    }

    fn quiet(&self) -> bool {
        if matches!(self.read, Some(ReadFeedback::Pending)) {
            return true;
        }
        matches!(self.read, Some(ReadFeedback::Timeout(_)))
    }
}

impl Attempts<true> {
    /// Start a blocking call with the deadline capability of the next read.
    #[must_use]
    pub fn blocking(bounded: bool) -> Self {
        Self::new(bounded, Call::Ordinary)
    }
    /// Refresh the capability if it changes between operations.
    pub fn set_bounded(&mut self, bounded: bool) {
        self.bounded = bounded;
    }
    pub(crate) fn reply() -> Self {
        Self::new(false, Call::Reply)
    }
    pub(crate) fn stalled(&mut self) -> Option<io::Error> {
        match std::mem::take(&mut self.room) {
            Room::Exchange(e) => Some(e),
            _ => None,
        }
    }
    /// An exchange has ended with nothing more to send, and what found no room in it is out or
    /// given up. Left there, it would keep back what is queued next.
    pub(crate) fn unblocked(&mut self) {
        self.room = Room::Ready;
    }
    pub(crate) fn exchanged(&mut self, e: io::Error) {
        self.room = Room::Exchange(e);
    }
    pub(crate) fn blocked(&mut self, op: OutputOp, e: io::Error) {
        self.room = Room::Timeout(op, e);
    }
}
impl Attempts<false> {
    /// Start a poll with no previous readiness observations.
    #[must_use]
    pub fn polled() -> Self {
        Self::new(true, Call::Ordinary)
    }
}

enum Delivery {
    Reading,
    /// No more parsing. Hold the outcome across pending writes and shutdown.
    Last(Result<Option<OwnedCloseFrame>, Error>),
    /// One remaining error at most, including a failed echo or shutdown. It stays here
    /// while [`finish`](Session::finish)  tears the stream down, so a
    /// receive can still tell it if that call is given up.
    Ended(Option<Error>),
}

/// A session advances by transport requests. The opening consumes its
/// HTTP parser on upgrade and transfers the same engine into [`Open`].
/// An external upgrader can enter this phase directly with [`Session::new`].
pub struct Session<P = Open> {
    /// Current protocol state.
    pub phase: P,
}

/// Framed traffic, held results and the remaining teardown allowance.
pub struct Open {
    /// The same engine throughout the exchange.
    pub conn: Connection,
    search: Search,
    delivery: Delivery,

    listening: Listening,
    cut_short: Option<IoFailure>,
    /// How often the transport has been flushed, whoever asked for it.
    flushes: u64,
}

#[derive(Default)]
struct Listening {
    answer_end: Option<Millis>,
    unheard: usize,
}
impl Session {
    /// Adopt a connection with any bytes left by the opening handshake.
    pub fn new(mut conn: Connection, leftover: &[u8]) -> Self {
        conn.feed_all(leftover);
        conn.at(conn.last_sample());
        Self {
            phase: Open {
                search: Search::new(conn.limits().close_search()),
                conn,
                delivery: Delivery::Reading,
                listening: Listening::default(),
                cut_short: None,
                flushes: 0,
            },
        }
    }

    fn wait_for_peer(&mut self, now: Duration) -> bool {
        self.phase.conn.lingers() && !self.phase.conn.watch(now)
    }

    /// A poll or setter panicked, which leaves the state of the transport unknown. No more
    /// I/O is safe, including a shutdown that might flush bytes.
    ///
    /// A failed write and an outcome that is held stay what they are. So nothing
    /// is dropped here that somebody else made while handling the first panic.
    pub fn abort(&mut self, cause: crate::DriverAborted) {
        let teardown = self.phase.conn.lingers() || self.can_shut_down();

        // budget: fixed: one error
        let error = IoFailure::new(IoOperation::Other, io::Error::other(cause));
        if self.phase.conn.write_failure().is_none() {
            self.phase.conn.abandon(OutputLoss::Write(error.clone()));
        }
        self.phase.conn.give_up(GiveUp::Transport);
        match self.phase.delivery {
            Delivery::Reading => {
                self.phase.delivery = Delivery::Ended(self.phase.conn.write_failure());
            }
            // Not an earlier failure of a write, which was told.
            Delivery::Ended(None) if teardown => self.phase.cut_short = Some(error),
            _ => {}
        }
        self.phase.conn.shutdown_failed();
    }

    /// Whether `error` says only that the peer has left, when there was nothing more to tell it.
    /// A peer that drops its socket once it has our Close answers our goodbye with a reset, and
    /// whether that comes before the goodbye, behind it or not at all is a race. It never said
    /// that anything had arrived. Windows can say of such a reset that the connection was aborted.
    /// Without a code of the system a `ConnectionAborted` is not taken for that: a timeout that has
    /// ended a stream is one, and so is a server's own end of a connection.
    fn departed(&self, error: &io::Error) -> bool {
        #[cfg(feature = "tls")]
        if matches!(
            straumr_tls::tls::Error::of(error),
            Some(straumr_tls::tls::Error::Truncated)
        ) {
            return self.phase.conn.handshake_done();
        }
        straumr_host::departed(error)
            && (self.phase.conn.gone() || self.phase.conn.handshake_done())
    }

    /// The stream has found in a read that it can send nothing any more. That is a failed write.
    /// It comes before what was read is parsed, and not beside a read that failed for good: that
    /// knows the reason itself, or a better one.
    pub fn lost<const B: bool>(&mut self, now: Duration, turn: &mut Attempts<B>, loss: io::Error) {
        if self.phase.conn.output_loss().is_none() {
            // budget: fixed: one error
            self.abandon(
                now,
                turn,
                OutputLoss::Write(IoFailure::new(IoOperation::Write, conclude(loss))),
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
    fn unanswered<const B: bool>(&mut self, now: Duration, turn: &Attempts<B>) -> bool {
        if self.phase.conn.write_failure().is_none() {
            return false;
        }
        if turn.call == Call::Finish || B && !turn.bounded {
            return true;
        }
        self.phase.listening.answer_end.get_or_insert_with(|| {
            // Rounded up, or a part of a millisecond would be missing.
            Millis::ceiling(now) + LAST_ANSWER_TIME
        });
        turn.quiet() && self.answer_due(now) || self.phase.listening.unheard >= SEARCH_RETRIES
    }

    fn answer_due(&self, now: Duration) -> bool {
        self.phase
            .listening
            .answer_end
            .is_some_and(|end| end <= Millis::from_duration(now))
    }

    /// A look was put off or cut short, so nobody knows whether there is input. It only counts
    /// once there is no time left.
    fn unheard(&mut self, now: Duration) {
        self.phase.listening.unheard += usize::from(self.answer_due(now));
    }

    fn next_timer(&self) -> Option<Millis> {
        [
            self.phase.conn.next_deadline(),
            self.phase.listening.answer_end,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Sample time before a send.
    /// # Errors
    /// Returns the stored write failure or a closed connection.
    pub fn sendable(&mut self, now: Duration) -> Result<(), Error> {
        self.phase.conn.watch(now);
        if let Some(error) = self.phase.conn.write_failure() {
            return Err(error);
        }
        if self.phase.conn.is_open() {
            Ok(())
        } else {
            Err(Error::Closed)
        }
    }

    /// Until when a blocking call may wait on the stream, and whether past that nothing
    /// more is to be written. `write` is for a write or a flush.
    fn limit(&self, now: Duration, way: Way, receiving: bool) -> Option<Limit> {
        let write = matches!(way, Way::Write);
        let close = self.phase.conn.close_deadline();
        let timers = if !write || receiving {
            self.next_timer()
        } else {
            None
        };
        let room = if write {
            self.phase.conn.write_end(now)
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

    fn outgoing(&self, now: Duration, receiving: bool) -> Request {
        Request::Output(
            self.output_request(),
            self.limit(now, Way::Write, receiving),
        )
    }
    fn incoming(&self, now: Duration, plan: ReadPlan) -> Request {
        Request::Read(plan, self.limit(now, Way::Read, true))
    }
    fn end_request(&self) -> Request {
        let goodbye = if self.phase.conn.handshake_done() {
            Goodbye::Exchanged
        } else {
            Goodbye::Required
        };
        Request::Shutdown(
            goodbye,
            // Framing can be over while the transport still owes its goodbye.
            self.phase.conn.close_deadline().map(|at| Limit {
                at,
                write: WritePolicy::FinalAttempt,
            }),
        )
    }

    /// Idempotent across retry and cancellation, including Sink::poll_close.
    pub fn close<const B: bool>(
        &mut self,
        now: Duration,
        turn: &mut Attempts<B>,
        code: CloseCode,
        reason: &str,
    ) -> Suspension<()> {
        if self.sendable(now).is_ok()
            && let Err(e) = self.phase.conn.close(code, reason)
        {
            return Ok(Err(Error::from(e)));
        }
        self.drain(now, turn)
    }
}

#[cfg(test)]
mod tests;
