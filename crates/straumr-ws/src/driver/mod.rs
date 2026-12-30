//! Sans-IO pump for a connection on a blocking or pollable stream.
//!
//! Keep one [`Pump`] across calls. Use fresh [`Attempts`] for each blocking
//! call or poll. Repeat the same operation after satisfying each [`Request`].
//! Feed input with [`Connection::at`] and [`Connection::commit`] or
//! [`Connection::feed_all`] before reporting [`Pump::read`]. For output, set
//! [`Attempts::begun`] before the attempt and report [`Pump::wrote`],
//! [`Pump::flushed`] or [`Pump::no_room`]. Report shutdown through
//! [`Attempts::shutdown`]. On a wait, arrange a wake on readiness or the
//! indicated deadline. A new poll resumes even if the last call was cancelled.
//!
//! Each entry runs until it needs one transport operation or has a result.
//! Only the connection and its outcomes survive cancellation. The pump owns
//! the attempts of one call, including which directions would block.

use std::{io, task::Poll, time::Duration};

use straumr_time::{LAST_ANSWER_TIME, is_news_of_loss, over};

use crate::{
    IoFailure, IoOperation, OwnedCloseFrame, Resume,
    close::CloseCode,
    conn::{Connection, GiveUp, OutputLoss, Polled},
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
pub use teardown::OutputEnd;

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
use straumr_time::{Way, WritePolicy};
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
#[derive(Debug)]
/// One operation for the transport.
pub enum Request {
    /// Write or flush.
    Output(OutputOp),
    /// Read according to the plan.
    Read(ReadPlan),
    /// End transport output.
    Shutdown,
    /// Wait for progress. A blocking driver exchanges stalled output
    /// against an input opportunity. A pollable one registers the wake.
    Wait(Option<Millis>),
}

/// Bytes have already been fed or committed by the pump. A short read
/// costs one attempt even if feeding those bytes took several commits.
#[derive(Debug)]
pub enum ReadFeedback {
    /// Number of bytes received.
    Bytes(usize),
    /// The peer ended input.
    Eof,
    /// Read error, including interruption.
    Failed(io::Error),
    /// The stream reached its own timeout.
    Timeout(io::Error),
    /// Poll the engine for an allocation failure.
    NoRoom,
    /// A blocking read was given up to tell of a [loss](Pump::lost), and is made again. A pump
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

impl ReadFeedback {
    /// What a read of a blocking stream came to.
    pub fn of(read: io::Result<usize>) -> Self {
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
/// Whether output can be retried within this call.
pub enum LatestWrite {
    #[default]
    /// An attempt is possible.
    Ready,
    /// A wake is registered for output.
    Pending,
    /// The blocking attempt timed out.
    Timeout(io::Error),
}
impl LatestWrite {
    /// Remove a retryable timeout.
    pub fn take_timeout(&mut self) -> Option<io::Error> {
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
/// Scratch for one operation. Default selects pollable I/O.
pub struct Attempts {
    wait: Wait,
    call: Call,
    /// Last output attempt in this call.
    pub latest: LatestWrite,
    last_output: Option<IoOperation>,
    /// Result of the requested shutdown attempt.
    pub shutdown: Option<Poll<io::Result<()>>>,
    /// The timeout of a write to a transport that can wait in both directions at
    /// once. For the rest of the call no input is given up for a write.
    pub stuck: Option<io::Error>,
    wrote: bool,
    read: Option<ReadFeedback>,
    /// When the last write or flush was begun.
    pub begun: Duration,
    /// A timer ended the wait of the last write or flush, and not the stream.
    pub cut: bool,
    /// The write is one of a call that reads, whose timers all go on meanwhile.
    receiving: bool,
    /// A successful transport flush already satisfied this call.
    flushed: bool,
}

impl Attempts {
    /// Describe an interrupted attempt and the operation to resume.
    pub fn interrupted(&self, op: IoOperation, e: io::Error) -> Error {
        let resume = if self.call == Call::Finish {
            Resume::Teardown
        } else if op == IoOperation::Read {
            Resume::RetryRead
        } else {
            Resume::FlushAccepted
        };
        Error::stream_error(op, e, resume)
    }

    /// Whether the blocking stream honors deadlines.
    pub fn set_bounded(&mut self, bounded: bool) {
        self.wait = Wait::Blocking { bounded };
    }
    fn is_blocking(&self) -> bool {
        matches!(self.wait, Wait::Blocking { .. })
    }

    /// Start a blocking call.
    #[must_use]
    pub fn blocking() -> Self {
        Self {
            wait: Wait::Blocking { bounded: false },
            ..Self::default()
        }
    }

    /// Try automatic replies after a blocking receive.
    #[must_use]
    pub fn reply() -> Self {
        Self {
            call: Call::Reply,
            ..Self::blocking()
        }
    }

    fn quiet(&self) -> bool {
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
    /// while [`finish`](Pump::finish) or [`end`](Pump::end) tears the stream down, so a
    /// receive can still tell it if that call is given up.
    Ended(Option<Error>),
}

/// Connection, undelivered results and the remaining read allowance.
/// The caller supplies the time and performs all transport I/O.
pub struct Pump {
    /// The same engine throughout the exchange.
    pub conn: Connection,
    search: Search,
    delivery: Delivery,

    listening: Listening,
    cut_short: Option<IoFailure>,
}

#[derive(Default)]
struct Listening {
    answer_end: Option<Millis>,
    unheard: usize,
}
impl Pump {
    /// Adopt a connection with any bytes left by the opening handshake.
    pub fn new(mut conn: Connection, leftover: &[u8]) -> Self {
        conn.feed_all(leftover);
        conn.at(conn.last_sample());
        Self {
            search: Search::new(conn.limits().close_search()),
            conn,
            delivery: Delivery::Reading,
            listening: Listening::default(),
            cut_short: None,
        }
    }

    fn wait_for_peer(&mut self, now: Duration) -> bool {
        self.conn.lingers() && !self.conn.watch(now)
    }

    /// A poll or setter panicked, which leaves the state of the transport unknown. No more
    /// I/O is safe, including a shutdown that might flush bytes.
    ///
    /// A failed write and an outcome that is held stay what they are. So nothing
    /// is dropped here that somebody else made while handling the first panic.
    pub fn abort(&mut self, cause: crate::DriverAborted) {
        let teardown = self.conn.lingers() || self.can_shut_down();

        // budget: fixed: one error
        let error = IoFailure::new(IoOperation::Other, io::Error::other(cause));
        if self.conn.write_failure().is_none() {
            self.conn.abandon(OutputLoss::Write(error.clone()));
        }
        self.conn.give_up(GiveUp::Transport);
        match self.delivery {
            Delivery::Reading => self.delivery = Delivery::Ended(self.conn.write_failure()),
            // Not an earlier failure of a write, which was told.
            Delivery::Ended(None) if teardown => self.cut_short = Some(error),
            _ => {}
        }
        self.conn.shutdown_failed();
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
                self.conn.gone() || self.conn.handshake_done()
            }
            ConnectionAborted if error.raw_os_error().is_some() => {
                self.conn.gone() || self.conn.handshake_done()
            }
            // A TLS stream repeats the end it found to whoever closes it.
            UnexpectedEof => self.conn.gone(),
            _ => false,
        }
    }

    /// The stream has found in a read that it can send nothing any more. That is a failed write.
    /// It comes before what was read is parsed, and not beside a read that failed for good: that
    /// knows the reason itself, or a better one.
    pub fn lost(&mut self, now: Duration, turn: &mut Attempts, loss: io::Error) {
        if self.conn.output_loss().is_none() {
            // budget: fixed: one error
            self.abandon(
                now,
                turn,
                OutputLoss::Write(IoFailure::new(IoOperation::Write, over(loss))),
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
        if self.conn.write_failure().is_none() {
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

    fn next_timer(&self) -> Option<Millis> {
        [self.conn.next_deadline(), self.listening.answer_end]
            .into_iter()
            .flatten()
            .min()
    }

    /// Sample time before a send.
    /// # Errors
    /// Returns the stored write failure or a closed connection.
    pub fn sendable(&mut self, now: Duration) -> Result<(), Error> {
        self.conn.watch(now);
        if let Some(error) = self.conn.write_failure() {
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
    pub fn limit(&self, now: Duration, turn: &Attempts, way: Way) -> Option<Limit> {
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
    pub fn close(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
        code: CloseCode,
        reason: &str,
    ) -> Suspension<()> {
        if self.sendable(now).is_ok()
            && let Err(e) = self.conn.close(code, reason)
        {
            return Ok(Err(Error::from(e)));
        }
        self.drain(now, turn)
    }
}

#[cfg(test)]
mod tests;
