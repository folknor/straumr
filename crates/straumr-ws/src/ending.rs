//! Transport completion and delivery order for both WebSocket pumps.
//! Each entry runs until it needs one transport operation or has a result.
//! Only the connection and its outcomes survive cancellation. The pump owns
//! the attempts of one call, including which directions would block.

use std::{io, sync::Arc, task::Poll, time::Duration};

use straumr_time::over;

use crate::{
    close::CloseCode,
    conn::{Connection, Drain, GiveUp, Polled, State},
    error::{Error, WsError, is_timeout},
    keepalive::Millis,
    message::Message,
    tuning::SEARCH_READ,
};

/// At the last representable instant all finite timers are due, even
/// those whose requested delay still lies beyond the clock's range.
pub(crate) fn elapsed(start: std::time::Instant, now: std::time::Instant) -> Duration {
    // A platform can round a nanosecond down to zero.
    let step = Duration::from_micros(1);
    if now.checked_add(step).is_none()
        && straumr_time::Deadline::after(now, step).instant() == Some(now)
    {
        Duration::MAX
    } else {
        now.saturating_duration_since(start)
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
pub(crate) type Step<T> = Result<Result<T, Error>, Request>;

#[derive(Debug)]
pub(crate) enum Request {
    Write,
    Flush,
    /// A limit is present only during a late search. Discard reads drain
    /// the stream after protocol delivery and never enter the parser.
    Read {
        max: Option<usize>,
        discard: bool,
    },
    /// The output is stuck. Goes on with it and reads, whichever is possible
    /// first. Only a blocking driver is asked for it.
    Exchange,
    Shutdown,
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
    /// The stream has ended the read for its caller to look up, and nothing is known of the
    /// peer. A pump returns it, and the driver never sees it.
    Recalled(io::Error),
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
            Err(e) if straumr_time::is_recalled(&e) => Self::Recalled(e),
            Err(e) if is_timeout(&e) => Self::Timeout(e),
            Err(e) => Self::Failed(e),
        }
    }
}

#[derive(Default)]
pub(crate) struct Attempts {
    blocking: bool,
    /// An explicit blocking flush also flushes a clean stream.
    flush_stream: bool,
    pub(crate) write_pending: bool,
    pub(crate) shutdown: Option<Poll<io::Result<()>>>,
    pub(crate) write_timeout: Option<io::Error>,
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
    pub(crate) receiving: bool,
    /// It only sends what it can of a reply, behind a message that is about to be
    /// returned.
    reply: bool,
}

impl Attempts {
    pub(crate) fn blocking() -> Self {
        Self {
            blocking: true,
            ..Self::default()
        }
    }

    pub(crate) fn explicit_flush() -> Self {
        Self {
            flush_stream: true,
            ..Self::blocking()
        }
    }

    pub(crate) fn reply() -> Self {
        Self {
            reply: true,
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
    Last(Result<Message, Error>),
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
        conn.start_driver();
        Self {
            search: Ending::new(conn.limits().close_search()),
            conn,
            delivery: Delivery::Reading,
            abandoned: None,
            dirty: false,
            close_out: false,
            read_done: false,
            gone: false,
            shut: false,
            expired: false,
            finished: false,
            cut_short: None,
        }
    }

    /// A poll panicked, which leaves the state of the transport unknown. No more
    /// I/O is safe, including a shutdown that might flush bytes.
    ///
    /// A failed write and an outcome that is held stay what they are. So nothing
    /// is dropped here that somebody else made while handling the first panic.
    #[cfg(feature = "tokio")]
    pub(crate) fn abort(&mut self) {
        let lingers = self.abandoned.is_none() && !self.read_done && !self.expired;
        let teardown = !self.finished && (lingers || self.can_shut_down());
        self.conn.give_up(GiveUp::Transport);
        // budget: fixed: one error
        let error = Arc::new(io::Error::other("a poll of the connection panicked"));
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
    /// that anything had arrived. A `ConnectionAborted` is not taken for that: a timeout that has
    /// ended a stream is one, and so is a server's own end of a connection.
    fn departed(&self, error: &io::Error) -> bool {
        use io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected, UnexpectedEof};
        match error.kind() {
            BrokenPipe | ConnectionReset | NotConnected => self.gone || self.handshake_done(),
            // A TLS stream repeats the end it found to whoever closes it.
            UnexpectedEof => self.gone,
            _ => false,
        }
    }

    fn pending(&self) -> bool {
        self.dirty || self.conn.buffered_output() != 0
    }

    /// Also observes a Close queued via blocking's connection_mut.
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
                self.conn.advance_output(n);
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
                turn.flush_stream = false;
                // A flush is asked for only once the queue is empty.
                self.close_out |= self.conn.state() == State::Closing;
            }
            Err(e) => self.write_error(now, turn, e),
        }
    }

    fn write_error(&mut self, now: Duration, turn: &mut Attempts, e: io::Error) {
        if e.kind() == io::ErrorKind::Interrupted {
            return;
        }
        // Only this says that the call can be made again. A write that timed
        // out has ended the stream, as on Windows, and a pollable one has no
        // business blocking.
        if turn.blocking && e.kind() == io::ErrorKind::WouldBlock {
            if self.no_room(now, turn) {
                return;
            }
            if turn.cut && !turn.reply {
                // A call that reads looks for input before it takes this for silence.
                turn.stuck = Some(e);
            } else {
                turn.write_timeout = Some(e);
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
        if !turn.blocking && turn.quiet() {
            turn.read = None;
        }
        if self.conn.state() == State::Closed {
            self.conn.give_up(GiveUp::Transport);
        }
    }

    /// What there is to send, if anything still may be sent and the driver still
    /// reads for a message.
    pub(crate) fn offer(&mut self, now: Duration) -> Option<Request> {
        let offers = !self.watch(now)
            && self.abandoned.is_none()
            && self.pending()
            && matches!(self.delivery, Delivery::Reading);
        offers.then(|| self.output_request())
    }

    fn output_request(&self) -> Request {
        if self.conn.buffered_output() > 0 {
            Request::Write
        } else {
            Request::Flush
        }
    }

    /// Sender entry. Never consumes an outcome belonging to receive.
    pub(crate) fn drain(&mut self, now: Duration, turn: &mut Attempts) -> Step<()> {
        let late = self.watch(now);
        if let Some(why) = &self.abandoned {
            return Ok(Err(why.error()));
        }
        if let Some(e) = turn.write_timeout.take() {
            return Ok(Err(e.into()));
        }
        if late || !(self.pending() || turn.flush_stream) {
            return Ok(Ok(()));
        }
        #[cfg(any(feature = "tokio", test))]
        if turn.write_pending {
            return Err(Request::Wait(self.conn.output_deadline()));
        }
        turn.receiving = turn.reply;
        Err(self.output_request())
    }

    /// Until when a blocking call may wait on the stream, and whether past that nothing
    /// more is to be written. `write` is for a write or a flush.
    pub(crate) fn limit(
        &self,
        now: Duration,
        turn: &Attempts,
        write: bool,
    ) -> Option<(Millis, bool)> {
        let close = self.conn.close_deadline();
        let timers = if !write || turn.receiving {
            self.conn.next_deadline()
        } else {
            None
        };
        let room = if write {
            self.conn.write_end(now)
        } else {
            None
        };
        let first = [close, timers, room].into_iter().flatten().min()?;
        Some((first, close == Some(first)))
    }

    /// Idempotent across retry and cancellation, including Sink::poll_close.
    pub(crate) fn close(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
        code: CloseCode,
        reason: &str,
    ) -> Step<()> {
        if self.sendable(now).is_ok()
            && let Err(e) = self.conn.close(code, reason)
        {
            return Ok(Err(Error::refused(e)));
        }
        self.drain(now, turn)
    }

    fn hold(&mut self, now: Duration, outcome: Result<Message, WsError>) {
        self.conn.start_ending(now);
        self.delivery =
            Delivery::Last(outcome.map_err(|e| self.write_failure().unwrap_or(Error::Protocol(e))));
        if self.write_failure().is_some() {
            self.conn.give_up(GiveUp::Transport);
        }
    }

    fn give_up(&mut self, now: Duration, error: Error) {
        self.conn.start_ending(now);
        let error = self.write_failure().unwrap_or(error);
        self.conn.give_up(match error {
            Error::Io(_) | Error::Protocol(WsError::WriteTimeout) => GiveUp::Transport,
            _ => GiveUp::CloseTimeout,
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
        limited: bool,
        result: ReadFeedback,
    ) {
        turn.wrote = false;
        #[cfg(any(feature = "tokio", test))]
        if matches!(result, ReadFeedback::Skipped) {
            turn.read = Some(result);
            return;
        }
        if limited {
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
                if turn.blocking {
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
                    self.give_up(now, over(e).into());
                }
            }
            ReadFeedback::Bytes(_) => {
                self.conn.record_input(now);
                turn.write_timeout = None;
                turn.write_pending = false;
                turn.read = Some(result);
            }
            #[cfg(any(feature = "tokio", test))]
            ReadFeedback::Yielded => turn.read = Some(result),
            ReadFeedback::Recalled(_) => unreachable!("the pump returns it"),
            ReadFeedback::Due(e) => {
                self.silent(now);
                // With nothing in `turn.read` the call goes on, in both directions. Past
                // the close deadline it was the last look.
                if self.watch(now) {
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
            && self.write_failure().is_none()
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
        let stuck = turn.write_timeout.is_some() || turn.stuck.is_some();
        if (turn.blocking || !turn.wrote || turn.read.is_some())
            && self.pending()
            && self.abandoned.is_none()
            && !turn.write_pending
        {
            // A timeout of the stream is returned to the caller, who may not come back. If
            // the write timeout is over as well, one more attempt has to tell first.
            if !stuck || (turn.blocking && turn.quiet() && self.conn.write_overdue(now)) {
                turn.receiving = true;
                return self.output_request();
            }
            if turn.read.is_none() {
                return Request::Exchange;
            }
        }
        if turn.read.is_some() {
            // A yielding stream has arranged its own wake. Returning an
            // already due timer here could spend the whole search in one poll.
            return Request::Wait(if turn.quiet() {
                self.conn.next_deadline()
            } else {
                None
            });
        }
        Request::Read {
            max: late.then(|| self.search.remaining()),
            discard: false,
        }
    }

    pub(crate) fn receive<T>(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
        mut poll: impl FnMut(&mut Connection) -> Result<Polled<T>, WsError>,
        wrap_close: impl FnOnce(Message) -> T,
    ) -> Step<T> {
        let late = self.watch(now);
        let fresh = matches!(turn.read, Some(ReadFeedback::Bytes(_)));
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
                    if let Err(e) = self.conn.check_progress(now) {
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
                    } else if let Err(e) = self.conn.check_progress(now) {
                        self.hold(now, Err(e));
                    }
                }
                Ok(Polled::NeedInput) => {
                    let quiet = turn.quiet();
                    if (late && (quiet || self.search.exhausted()))
                        || ((turn.blocking || quiet) && self.write_failure().is_some())
                    {
                        self.give_up(now, WsError::CloseTimeout.into());
                        break;
                    }
                    if fresh
                        && !late
                        && let Err(e) = self.conn.check_progress(now)
                    {
                        self.hold(now, Err(e));
                        break;
                    }
                    let request = self.input(now, late, turn);
                    if matches!(request, Request::Read { .. } | Request::Exchange) {
                        turn.asked = now;
                        if !fresh && !late {
                            self.conn.before_read(now);
                        }
                    }
                    if turn.blocking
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

    fn deliver(&mut self, now: Duration, turn: &mut Attempts) -> Step<Message> {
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
                if turn.blocking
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

    fn shutdown(&mut self, now: Duration, turn: &mut Attempts) -> Step<()> {
        let late = self.watch(now);
        // Read + Write has no shutdown.
        if turn.blocking || !self.can_shut_down() {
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
    fn handshake(&mut self, now: Duration, turn: &mut Attempts) -> Step<()> {
        if self.sendable(now).is_ok() {
            if let Err(e) = self.conn.close(CloseCode::NORMAL, "") {
                return Ok(Err(Error::refused(e)));
            }
            self.conn.start_ending(now);
        }
        // A blocking read could wait forever for the answer to a Close
        // still waiting to leave. This also holds when finish is retried
        // after the stream returned WouldBlock on a write or flush. Behind
        // the Close a Pong without room holds back nothing: the peer may
        // have stopped reading because its own Close is already here.
        if turn.blocking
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
    pub(crate) fn finish(&mut self, now: Duration, turn: &mut Attempts) -> Step<()> {
        if let Err(e) = self.handshake(now, turn)? {
            return Ok(Err(e));
        }
        if !turn.blocking && !self.read_done && self.abandoned.is_none() && !self.watch(now) {
            return Err(match turn.read {
                // More can be there already, and nothing else would wake this call for it.
                None | Some(ReadFeedback::Bytes(_)) => Request::Read {
                    max: None,
                    discard: true,
                },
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
    pub(crate) fn end(&mut self, now: Duration, turn: &mut Attempts) -> Step<()> {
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
        if !self.read_done && self.abandoned.is_none() && !self.watch(now) {
            if let Some(ReadFeedback::Timeout(e)) = turn.read.take() {
                return Ok(Err(e.into()));
            }
            return Err(Request::Read {
                max: None,
                discard: true,
            });
        }
        Ok(self.told())
    }

    /// Ends the output of a blocking stream. At the deadline there is one attempt that
    /// does not wait.
    fn goodbye(&mut self, now: Duration, turn: &mut Attempts) -> Step<()> {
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
mod tests {
    use super::*;

    #[test]
    fn test_ending_search_is_bounded_in_bytes_and_reads() {
        for (n, reads) in [(0, 1024), (1, 1024), (64 * 1024, 16)] {
            let mut e = Ending::new(1024 * 1024);
            for _ in 0..reads {
                assert!(!e.exhausted());
                e.searched(n);
            }
            assert!(e.exhausted());
        }
    }

    const CLOSE: &[u8] = &[0x88, 0x80, 0, 0, 0, 0];
    const NOW: Duration = Duration::ZERO;
    const LATE: Duration = Duration::from_secs(5);

    fn receive(driver: &mut Driver, now: Duration, turn: &mut Attempts) -> Step<Message> {
        driver.receive(now, turn, Connection::poll_message, core::convert::identity)
    }

    fn closing(allowance: usize, leftover: &[u8]) -> Driver {
        let conn =
            Connection::server().with_limits(crate::Limits::new().with_close_search(allowance));
        let mut driver = Driver::new(conn, leftover);
        let turn = &mut Attempts::default();
        assert!(matches!(
            driver.close(NOW, turn, CloseCode::NORMAL, ""),
            Err(Request::Write)
        ));
        driver.wrote(NOW, turn, Ok(4));
        assert!(matches!(driver.drain(NOW, turn), Err(Request::Flush)));
        driver.flushed(NOW, turn, Ok(()));
        driver.drain(NOW, turn).unwrap().unwrap();
        driver
    }

    #[test]
    fn starting_the_driver_does_not_tick_before_the_first_read() {
        let conn =
            Connection::server().with_keepalive(crate::Keepalive::new().with_idle_timeout(NOW));
        let mut d = Driver::new(conn, &[0x81, 0x80, 0, 0, 0, 0]);
        let t = &mut Attempts::blocking();
        assert_eq!(receive(&mut d, NOW, t).unwrap().unwrap(), Message::text(""));
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read { .. })));
        d.read(
            NOW,
            t,
            false,
            ReadFeedback::Timeout(io::ErrorKind::TimedOut.into()),
        );
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
        d.wrote(NOW, t, Err(io::ErrorKind::BrokenPipe.into()));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Protocol(WsError::IdleTimeout)))
        ));
        assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
    }

    /// Signals that come before every timeout of the stream hold up no timer. The
    /// time after the read began does not count yet: with the process stopped,
    /// input can have come that nobody has looked for.
    #[test]
    fn an_interrupted_blocking_read_ticks_as_of_its_beginning() {
        let conn = Connection::server().with_keepalive(
            crate::Keepalive::new()
                .with_ping_interval(crate::NonZeroDuration::new(Duration::from_millis(10)).unwrap())
                .with_idle_timeout(Duration::from_millis(30)),
        );
        let mut d = Driver::new(conn, &[]);
        let interrupted = || ReadFeedback::Failed(io::ErrorKind::Interrupted.into());
        let later = |millis: u64| Duration::from_millis(3_600_000 + millis);

        let t = &mut Attempts::blocking();
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read { .. })));
        d.read(later(0), t, false, interrupted());
        assert!(matches!(
            receive(&mut d, later(0), t),
            Err(Request::Read { .. })
        ));
        assert_eq!(d.conn.feed(&[0x81, 0x80, 0, 0, 0, 0]), 6);
        d.read(later(0), t, false, ReadFeedback::Bytes(6));
        assert_eq!(
            receive(&mut d, later(0), t).unwrap().unwrap(),
            Message::text("")
        );

        let t = &mut Attempts::blocking();
        assert!(matches!(
            receive(&mut d, later(12), t),
            Err(Request::Read { .. })
        ));
        d.read(later(13), t, false, interrupted());
        assert!(matches!(receive(&mut d, later(13), t), Err(Request::Write)));
        assert_eq!(d.conn.output()[0], 0x89, "a Ping");
        let n = d.conn.output().len();
        d.wrote(later(13), t, Ok(n));
        assert!(matches!(receive(&mut d, later(13), t), Err(Request::Flush)));
        d.flushed(later(13), t, Ok(()));
        for asked in [14, 30] {
            assert!(matches!(
                receive(&mut d, later(asked), t),
                Err(Request::Read { .. })
            ));
            d.read(later(30), t, false, interrupted());
        }
        assert!(matches!(receive(&mut d, later(30), t), Err(Request::Write)));
        d.wrote(later(30), t, Err(io::ErrorKind::BrokenPipe.into()));
        assert!(matches!(
            receive(&mut d, later(30), t),
            Ok(Err(Error::Protocol(WsError::IdleTimeout)))
        ));
    }

    #[test]
    fn search_charges_attempts_and_parses_the_last_byte() {
        let mut d = closing(1024 + CLOSE.len(), &[]);
        for (feedback, left) in [(ReadFeedback::Skipped, 1030), (ReadFeedback::Yielded, 6)] {
            let t = &mut Attempts::default();
            assert!(matches!(
                receive(&mut d, LATE, t),
                Err(Request::Read {
                    max: Some(1030),
                    discard: false
                })
            ));
            d.read(LATE, t, true, feedback);
            assert!(matches!(receive(&mut d, LATE, t), Err(Request::Wait(None))));
            assert_eq!(d.search.remaining(), left);
        }
        let t = &mut Attempts::blocking();
        assert!(matches!(
            receive(&mut d, LATE, t),
            Err(Request::Read {
                max: Some(6),
                discard: false
            })
        ));
        for byte in CLOSE {
            d.conn.read_buf()[0] = *byte;
            d.conn.commit(1);
        }
        d.read(LATE, t, true, ReadFeedback::Bytes(CLOSE.len()));
        assert_eq!(d.search.remaining(), 0);
        assert_eq!(
            receive(&mut d, LATE, t).unwrap().unwrap(),
            Message::Close(None)
        );

        let mut d = closing(0, CLOSE);
        assert_eq!(
            receive(&mut d, LATE, t).unwrap().unwrap(),
            Message::Close(None)
        );
    }

    /// Past the deadline a Ping is not answered, and a Pong still unwritten by
    /// then is no output lost. The peer's Close is found either way, and
    /// nothing is reported after it.
    #[test]
    fn a_pong_past_the_deadline_is_neither_written_nor_missed() {
        const PING: &[u8] = &[0x89, 0x80, 0, 0, 0, 0];
        for early in [false, true] {
            let mut d = closing(4096, &[]);
            let t = &mut Attempts::blocking();
            let mut now = if early { NOW } else { LATE };
            for piece in [PING, CLOSE] {
                assert!(matches!(receive(&mut d, now, t), Err(Request::Read { .. })));
                assert_eq!(d.conn.feed(piece), piece.len());
                d.read(now, t, now == LATE, ReadFeedback::Bytes(piece.len()));
                if now == NOW {
                    assert!(matches!(receive(&mut d, now, t), Ok(Ok(Message::Ping(_)))));
                    assert!(matches!(d.drain(now, t), Err(Request::Write)));
                    now = LATE;
                }
            }
            assert_eq!(
                receive(&mut d, now, t).unwrap().unwrap(),
                Message::Close(None)
            );
            assert!(matches!(receive(&mut d, now, t), Ok(Err(Error::Closed))));
            d.finish(now, t).unwrap().unwrap();
        }
    }

    #[test]
    fn sender_cannot_take_the_receivers_outcome_or_flush_abandoned_bytes() {
        let mut d = Driver::new(Connection::server(), CLOSE);
        let recv = &mut Attempts::default();
        assert!(matches!(receive(&mut d, NOW, recv), Err(Request::Write)));
        let send = &mut Attempts::default();
        assert!(matches!(d.drain(NOW, send), Err(Request::Write)));
        d.wrote(NOW, send, Ok(2));
        assert!(matches!(d.drain(NOW, send), Err(Request::Flush)));
        send.write_pending = true;
        assert!(matches!(
            d.drain(NOW, send),
            Err(Request::Wait(Some(Millis(5000))))
        ));
        assert!(matches!(
            d.drain(LATE, send),
            Ok(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert_eq!(
            receive(&mut d, LATE, recv).unwrap().unwrap(),
            Message::Close(None)
        );
        assert!(matches!(
            receive(&mut d, LATE, recv),
            Ok(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert!(matches!(
            receive(&mut d, LATE, recv),
            Ok(Err(Error::Closed))
        ));
        // No Shutdown request, even from finish.
        d.finish(LATE, recv).unwrap().unwrap();
    }

    #[test]
    fn only_quiescence_ends_pollable_input_after_a_write_failure() {
        for blocking in [false, true] {
            let mut d = Driver::new(Connection::server(), &[]);
            d.conn.send_text("data").unwrap();
            let send = &mut Attempts::default();
            assert!(matches!(d.drain(NOW, send), Err(Request::Write)));
            d.wrote(NOW, send, Err(io::ErrorKind::BrokenPipe.into()));
            if !blocking {
                for feedback in [ReadFeedback::Skipped, ReadFeedback::Yielded] {
                    let t = &mut Attempts::default();
                    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read { .. })));
                    d.read(NOW, t, false, feedback);
                    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Wait(None))));
                    assert!(d.conn.is_open());
                }
            }
            let t = &mut Attempts {
                blocking,
                ..Attempts::default()
            };
            if !blocking {
                assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read { .. })));
                d.read(NOW, t, false, ReadFeedback::Pending);
            }
            assert!(
                matches!(receive(&mut d, NOW, t), Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe)
            );
            assert_eq!(d.conn.state(), State::Closed);
            assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
        }
    }

    #[test]
    fn echo_write_or_flush_failure_follows_the_peer_close_once() {
        for flush in [false, true] {
            let mut d = Driver::new(Connection::server(), CLOSE);
            let t = &mut Attempts::default();
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
            let error = io::ErrorKind::BrokenPipe.into();
            if flush {
                d.wrote(NOW, t, Ok(2));
                assert!(matches!(receive(&mut d, NOW, t), Err(Request::Flush)));
                d.flushed(NOW, t, Err(error));
            } else {
                d.wrote(NOW, t, Err(error));
            }
            assert_eq!(
                receive(&mut d, NOW, t).unwrap().unwrap(),
                Message::Close(None)
            );
            assert!(matches!(
                receive(&mut d, NOW, t),
                Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe
            ));
            assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
        }
    }

    #[test]
    fn first_write_failure_wins_over_later_input_failure() {
        #[cfg(feature = "tokio")]
        let reports = crate::reports::Reports::begin();
        for eof in [false, true] {
            let mut d = Driver::new(Connection::server(), &[]);
            d.conn.send_text("data").unwrap();
            let t = &mut Attempts::default();
            assert!(matches!(d.drain(NOW, t), Err(Request::Write)));
            d.wrote(NOW, t, Err(io::ErrorKind::BrokenPipe.into()));
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read { .. })));
            if eof {
                d.read(NOW, t, false, ReadFeedback::Eof);
            } else {
                assert_eq!(d.conn.feed(&[0x81, 0]), 2);
                d.read(NOW, t, false, ReadFeedback::Bytes(2));
            }
            assert!(matches!(
                receive(&mut d, NOW, t),
                Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe
            ));
            assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
        }
        #[cfg(feature = "tokio")]
        {
            use crate::{Role, reports::Report};
            use straumr_diagnostics::WsFailure;
            reports.expect(&[
                Report::Failed(Role::Server, WsFailure::Protocol),
                Report::Failed(Role::Server, WsFailure::UnexpectedEof),
            ]);
        }
    }

    #[test]
    fn protocol_failure_survives_an_expired_flush() {
        let mut d = Driver::new(Connection::server(), &[0x81, 0]);
        let t = &mut Attempts::default();
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
        assert_eq!(d.conn.output(), [0x88, 2, 0x03, 0xea]);
        d.wrote(NOW, t, Ok(4));
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Flush)));
        t.write_pending = true;
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Wait(Some(Millis(5000))))
        ));
        assert!(matches!(
            receive(&mut d, LATE, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
        assert!(matches!(receive(&mut d, LATE, t), Ok(Err(Error::Closed))));
        d.finish(LATE, t).unwrap().unwrap();
    }

    #[test]
    fn late_search_passes_an_overdue_partial_frame() {
        let conn = Connection::server()
            .with_keepalive(crate::Keepalive::new().with_message_timeout(Duration::from_secs(1)));
        // A masked two-byte text frame with its final byte still missing.
        let mut d = Driver::new(conn, &[0x81, 0x82, 0, 0, 0, 0, b'a']);
        let t = &mut Attempts::blocking();
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read { .. })));
        assert!(matches!(
            d.close(NOW, t, CloseCode::NORMAL, ""),
            Err(Request::Write)
        ));
        d.wrote(NOW, t, Ok(4));
        assert!(matches!(d.drain(NOW, t), Err(Request::Flush)));
        d.flushed(NOW, t, Ok(()));
        for piece in [b"b".as_slice(), CLOSE] {
            assert!(matches!(
                receive(&mut d, LATE, t),
                Err(Request::Read { max: Some(_), .. })
            ));
            assert_eq!(d.conn.feed(piece), piece.len());
            d.read(LATE, t, true, ReadFeedback::Bytes(piece.len()));
        }
        assert_eq!(
            receive(&mut d, LATE, t).unwrap().unwrap(),
            Message::Close(None)
        );
        assert!(matches!(receive(&mut d, LATE, t), Ok(Err(Error::Closed))));
    }

    #[test]
    fn close_starts_one_deadline_without_ticking_idle_time() {
        let conn = Connection::server().with_keepalive(
            crate::Keepalive::new()
                .with_idle_timeout(Duration::from_millis(1))
                .with_close_timeout(Duration::from_millis(100)),
        );
        let start = Duration::from_micros(1500);
        let deadline = Duration::from_millis(102);
        let mut d = Driver::new(conn, &[]);
        let t = &mut Attempts::blocking();
        assert!(matches!(
            d.close(start, t, CloseCode::NORMAL, ""),
            Err(Request::Write)
        ));
        assert_eq!(d.conn.close_deadline(), Some(Millis(102)));
        assert_eq!(d.conn.feed(CLOSE), CLOSE.len());
        assert!(matches!(
            receive(&mut d, deadline - Duration::from_millis(1), t),
            Err(Request::Write)
        ));
        assert_eq!(d.conn.close_deadline(), Some(Millis(102)));
        assert_eq!(
            receive(&mut d, deadline, t).unwrap().unwrap(),
            Message::Close(None)
        );
        assert!(matches!(
            receive(&mut d, deadline, t),
            Ok(Err(Error::Protocol(WsError::CloseTimeout)))
        ));

        let mut d = closing(0, &[]);
        assert!(matches!(
            receive(&mut d, LATE, t),
            Ok(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert_eq!(d.conn.state(), State::Closed);
    }

    #[test]
    fn exhausted_search_ends_receive_and_finish() {
        for finish in [false, true] {
            let mut d = closing(1024, &[]);
            let t = &mut Attempts::blocking();
            let step = |d: &mut Driver, t: &mut Attempts| {
                if finish {
                    d.finish(LATE, t)
                } else {
                    receive(d, LATE, t).map(|r| r.map(drop))
                }
            };
            assert!(matches!(
                step(&mut d, t),
                Err(Request::Read {
                    max: Some(1024),
                    discard: false
                })
            ));
            assert_eq!(d.conn.feed(&[0x81, 0x80, 0, 0, 0, 0]), 6);
            d.read(LATE, t, true, ReadFeedback::Bytes(6));
            assert!(matches!(
                step(&mut d, t),
                Ok(Err(Error::Protocol(WsError::CloseTimeout)))
            ));
            assert_eq!(d.conn.state(), State::Closed);
            assert!(d.conn.should_close_transport());
            assert_eq!(d.conn.next_deadline(), None);
        }
    }

    #[test]
    fn failed_client_shuts_down_without_waiting_for_eof() {
        let mut d = Driver::new(Connection::try_client().unwrap(), CLOSE);
        let t = &mut Attempts::default();
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
        let n = d.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Flush)));
        d.flushed(NOW, t, Ok(()));
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Shutdown)));
        t.shutdown = Some(Poll::Ready(Ok(())));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Protocol(WsError::MaskedFrame)))
        ));
        assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
    }

    /// A server that shut down waits for the peer's end until the deadline. What
    /// breaks after that cuts nothing short.
    #[cfg(feature = "tokio")]
    #[test]
    fn abort_fails_a_finish_only_while_it_has_work() {
        for late in [false, true] {
            let mut d = Driver::new(Connection::server(), &[0x88, 0x80, 0, 0, 0, 0]);
            let t = &mut Attempts::default();
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
            let n = d.conn.output().len();
            d.wrote(NOW, t, Ok(n));
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Flush)));
            d.flushed(NOW, t, Ok(()));
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Shutdown)));
            t.shutdown = Some(Poll::Ready(Ok(())));
            assert!(matches!(receive(&mut d, NOW, t), Ok(Ok(Message::Close(_)))));
            let now = if late { LATE } else { NOW };
            let t = &mut Attempts::default();
            assert!(matches!(d.drain(now, t), Ok(Ok(()))));
            d.abort();
            let told = d.finish(NOW, t).unwrap();
            if late {
                told.unwrap();
            } else {
                assert!(matches!(told, Err(Error::Io(_))));
            }
            assert!(matches!(d.finish(NOW, t), Ok(Ok(()))));
        }
    }

    /// TLS calls it a truncation when the peer leaves without its goodbye. Behind
    /// the last delivery there is nothing left to cut off, in either role.
    #[test]
    fn finish_takes_an_end_without_a_goodbye_for_an_end() {
        let cut = || io::Error::from(io::ErrorKind::UnexpectedEof);
        for client in [false, true] {
            let (conn, close): (_, &[u8]) = if client {
                (Connection::try_client().unwrap(), &[0x88, 0])
            } else {
                (Connection::server(), CLOSE)
            };
            let mut d = Driver::new(conn, close);
            let t = &mut Attempts::default();
            assert!(matches!(d.finish(NOW, t), Err(Request::Write)));
            let n = d.conn.output().len();
            d.wrote(NOW, t, Ok(n));
            assert!(matches!(d.finish(NOW, t), Err(Request::Flush)));
            d.flushed(NOW, t, Ok(()));
            if !client {
                assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown)));
                t.shutdown = Some(Poll::Ready(Ok(())));
            }
            assert!(matches!(
                d.finish(NOW, t),
                Err(Request::Read { discard: true, .. })
            ));
            d.read(NOW, t, false, ReadFeedback::Failed(cut()));
            if client {
                assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown)));
                t.shutdown = Some(Poll::Ready(Err(cut())));
            }
            d.finish(NOW, t).unwrap().unwrap();
            d.finish(NOW, t).unwrap().unwrap();
        }

        // Before the peer's Close the same end is a failure.
        let mut d = closing(1024, &[]);
        let t = &mut Attempts::default();
        assert!(matches!(d.finish(NOW, t), Err(Request::Read { .. })));
        d.read(NOW, t, false, ReadFeedback::Failed(cut()));
        assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown)));
        t.shutdown = Some(Poll::Ready(Err(cut())));
        assert!(matches!(
            d.finish(NOW, t),
            Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[test]
    fn finish_discards_until_eof_or_expiry_then_shuts_down() {
        for eof in [false, true] {
            let mut d = Driver::new(Connection::try_client().unwrap(), &[0x88, 0]);
            let t = &mut Attempts::default();
            assert!(matches!(d.finish(NOW, t), Err(Request::Write)));
            let n = d.conn.output().len();
            d.wrote(NOW, t, Ok(n));
            assert!(matches!(d.finish(NOW, t), Err(Request::Flush)));
            d.flushed(NOW, t, Ok(()));
            for _ in 0..2 {
                assert!(matches!(
                    d.finish(NOW, t),
                    Err(Request::Read { discard: true, .. })
                ));
                d.read(NOW, t, false, ReadFeedback::Bytes(16));
            }
            assert!(matches!(
                d.finish(NOW, t),
                Err(Request::Read { discard: true, .. })
            ));
            let now = if eof {
                d.read(NOW, t, false, ReadFeedback::Eof);
                NOW
            } else {
                d.read(NOW, t, false, ReadFeedback::Pending);
                assert!(matches!(
                    d.finish(NOW, t),
                    Err(Request::Wait(Some(Millis(5000))))
                ));
                LATE
            };
            assert!(matches!(d.finish(now, t), Err(Request::Shutdown)));
            t.shutdown = Some(Poll::Ready(Ok(())));
            d.finish(now, t).unwrap().unwrap();
            d.finish(now, t).unwrap().unwrap();
        }
    }

    fn refused(kind: io::ErrorKind) -> Option<Poll<io::Result<()>>> {
        Some(Poll::Ready(Err(kind.into())))
    }

    /// The timeouts of the stream come first, wherever they strike, and the violation is
    /// told once: behind them, or by the read before.
    #[test]
    fn the_end_keeps_the_first_failure_across_timeouts() {
        for read_first in [false, true] {
            end_with_timeouts(read_first);
        }
    }

    fn end_with_timeouts(read_first: bool) {
        let mut d = Driver::new(Connection::server(), &[0x81, 0]);
        if read_first {
            // Its Close finds no room, and is still to be sent.
            let t = &mut Attempts::blocking();
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
            blocked(&mut d, NOW, t, false, false);
            assert!(matches!(
                receive(&mut d, NOW, t),
                Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
            ));
        }
        let t = &mut Attempts::blocking();
        assert!(matches!(d.end(NOW, t), Err(Request::Write)));
        blocked(&mut d, NOW, t, false, false);
        assert!(d.end(NOW, t).unwrap().unwrap_err().is_timeout());

        let t = &mut Attempts::blocking();
        assert!(matches!(d.end(NOW, t), Err(Request::Write)));
        d.wrote(NOW, t, Ok(4));
        assert!(matches!(d.end(NOW, t), Err(Request::Flush)));
        d.flushed(NOW, t, Ok(()));
        assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
        t.shutdown = refused(io::ErrorKind::WouldBlock);
        assert!(d.end(NOW, t).unwrap().unwrap_err().is_timeout());

        let t = &mut Attempts::blocking();
        assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
        t.shutdown = Some(Poll::Ready(Ok(())));
        assert!(matches!(
            d.end(NOW, t),
            Err(Request::Read { discard: true, .. })
        ));
        let silence = || ReadFeedback::Timeout(io::ErrorKind::WouldBlock.into());
        d.read(NOW, t, false, silence());
        assert!(d.end(NOW, t).unwrap().unwrap_err().is_timeout());

        let t = &mut Attempts::blocking();
        for feedback in [ReadFeedback::Bytes(9), ReadFeedback::Eof] {
            assert!(matches!(
                d.end(NOW, t),
                Err(Request::Read { discard: true, .. })
            ));
            d.read(NOW, t, false, feedback);
        }
        if !read_first {
            assert!(matches!(
                d.end(NOW, t),
                Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
            ));
        }
        assert!(matches!(d.end(NOW, t), Ok(Ok(()))));
    }

    /// `finish` goes on with the Close that a read could not send with its error.
    #[test]
    fn a_blocking_finish_sends_the_close_a_read_has_left() {
        let mut d = Driver::new(Connection::server(), &[0x81, 0]);
        let t = &mut Attempts::blocking();
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
        blocked(&mut d, NOW, t, false, false);
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
        for room in [false, true] {
            let t = &mut Attempts::blocking();
            assert!(matches!(d.finish(NOW, t), Err(Request::Write)));
            if room {
                d.wrote(NOW, t, Ok(4));
                assert!(matches!(d.finish(NOW, t), Err(Request::Flush)));
                d.flushed(NOW, t, Ok(()));
                d.finish(NOW, t).unwrap().unwrap();
            } else {
                blocked(&mut d, NOW, t, false, false);
                assert!(d.finish(NOW, t).unwrap().unwrap_err().is_timeout());
            }
        }
    }

    /// A Pong is stuck halfway, so it cannot be withdrawn, when a violation comes. The
    /// timeout of the stream is told first, and the violation once the Pong is out.
    #[test]
    fn a_blocking_finish_tells_a_violation_behind_what_was_queued() {
        let mut d = closing(1024, &[0x89, 0x80, 0, 0, 0, 0]);
        let t = &mut Attempts::blocking();
        assert!(matches!(d.finish(NOW, t), Err(Request::Write)));
        d.wrote(NOW, t, Ok(1));
        assert!(matches!(d.finish(NOW, t), Err(Request::Write)));
        blocked(&mut d, NOW, t, false, false);
        assert!(matches!(d.finish(NOW, t), Err(Request::Exchange)));
        assert_eq!(d.conn.feed(&[0x81, 0]), 2);
        d.read(NOW, t, false, ReadFeedback::Bytes(2));
        for _ in 0..2 {
            assert!(matches!(d.finish(NOW, t), Err(Request::Write)));
            blocked(&mut d, NOW, t, false, false);
        }
        assert!(d.finish(NOW, t).unwrap().unwrap_err().is_timeout());
        let t = &mut Attempts::blocking();
        assert!(matches!(d.finish(NOW, t), Err(Request::Write)));
        let n = d.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(d.finish(NOW, t), Err(Request::Flush)));
        d.flushed(NOW, t, Ok(()));
        assert!(matches!(
            d.finish(NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
        d.finish(NOW, t).unwrap().unwrap();
    }

    /// A violation that the end has found and not told yet, since the stream timed out, is
    /// there for a read, and then the end has nothing to tell.
    #[test]
    fn a_read_tells_what_an_unfinished_end_holds() {
        let mut d = Driver::new(Connection::server(), &[0x81, 0]);
        let t = &mut Attempts::blocking();
        assert!(matches!(d.end(NOW, t), Err(Request::Write)));
        d.wrote(NOW, t, Ok(4));
        assert!(matches!(d.end(NOW, t), Err(Request::Flush)));
        d.flushed(NOW, t, Ok(()));
        assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
        t.shutdown = refused(io::ErrorKind::WouldBlock);
        assert!(d.end(NOW, t).unwrap().unwrap_err().is_timeout());
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
        assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
        t.shutdown = Some(Poll::Ready(Ok(())));
        assert!(matches!(d.end(NOW, t), Err(Request::Read { .. })));
        d.read(NOW, t, false, ReadFeedback::Eof);
        d.end(NOW, t).unwrap().unwrap();
    }

    /// A client that waits for the server to end the stream.
    fn waiting_client() -> (Driver, Attempts) {
        let mut d = Driver::new(Connection::try_client().unwrap(), &[0x88, 0]);
        let mut t = Attempts::blocking();
        assert!(matches!(d.end(NOW, &mut t), Err(Request::Write)));
        let n = d.conn.output().len();
        d.wrote(NOW, &mut t, Ok(n));
        assert!(matches!(d.end(NOW, &mut t), Err(Request::Flush)));
        d.flushed(NOW, &mut t, Ok(()));
        assert!(matches!(
            d.end(NOW, &mut t),
            Err(Request::Read { discard: true, .. })
        ));
        (d, t)
    }

    #[test]
    fn a_client_says_goodbye_behind_the_server_and_not_into_a_reset() {
        use io::ErrorKind::{
            BrokenPipe, ConnectionAborted, ConnectionReset, TimedOut, UnexpectedEof,
        };
        // With and without the goodbye of the server, whose lack excuses that ours fails.
        let (mut d, mut t) = waiting_client();
        d.read(NOW, &mut t, false, ReadFeedback::Eof);
        assert!(matches!(d.end(NOW, &mut t), Err(Request::Shutdown)));
        t.shutdown = Some(Poll::Ready(Ok(())));
        d.end(NOW, &mut t).unwrap().unwrap();

        let (mut d, mut t) = waiting_client();
        d.read(
            NOW,
            &mut t,
            false,
            ReadFeedback::Failed(UnexpectedEof.into()),
        );
        assert!(matches!(d.end(NOW, &mut t), Err(Request::Shutdown)));
        t.shutdown = refused(BrokenPipe);
        d.end(NOW, &mut t).unwrap().unwrap();

        let (mut d, mut t) = waiting_client();
        d.read(
            NOW,
            &mut t,
            false,
            ReadFeedback::Failed(ConnectionReset.into()),
        );
        d.end(NOW, &mut t).unwrap().unwrap();
        d.end(NOW, &mut t).unwrap().unwrap();

        // Neither a timeout nor a server that ends the connection is a peer that has left.
        for kind in [ConnectionAborted, TimedOut] {
            let (mut d, mut t) = waiting_client();
            d.read(NOW, &mut t, false, ReadFeedback::Failed(kind.into()));
            assert!(matches!(
                d.end(NOW, &mut t),
                Ok(Err(Error::Io(e))) if e.kind() == ConnectionAborted
            ));
            d.end(NOW, &mut t).unwrap().unwrap();
        }
        let (mut d, mut t) = waiting_client();
        let cut = ReadFeedback::Failed(UnexpectedEof.into());
        d.read(NOW, &mut t, false, cut);
        assert!(matches!(d.end(NOW, &mut t), Err(Request::Shutdown)));
        t.shutdown = refused(ConnectionAborted);
        assert!(matches!(d.end(NOW, &mut t), Ok(Err(Error::Io(_)))));
    }

    /// The peer has broken the protocol, and the reset can have cost it the Close that says so.
    #[test]
    fn a_reset_is_told_unless_both_closes_are_through() {
        for in_goodbye in [false, true] {
            let mut d = Driver::new(Connection::server(), &[0x81, 0]);
            let t = &mut Attempts::blocking();
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
            d.wrote(NOW, t, Ok(4));
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Flush)));
            d.flushed(NOW, t, Ok(()));
            assert!(matches!(
                receive(&mut d, NOW, t),
                Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
            ));
            assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
            if in_goodbye {
                t.shutdown = refused(io::ErrorKind::ConnectionReset);
            } else {
                t.shutdown = Some(Poll::Ready(Ok(())));
                assert!(matches!(d.end(NOW, t), Err(Request::Read { .. })));
                let reset = ReadFeedback::Failed(io::ErrorKind::ConnectionReset.into());
                d.read(NOW, t, false, reset);
            }
            assert!(matches!(d.end(NOW, t), Ok(Err(Error::Io(_)))));
            d.end(NOW, t).unwrap().unwrap();
        }
    }

    /// The server never ends the stream, which is no error if ours can still be ended.
    #[test]
    fn at_the_deadline_the_goodbye_has_one_attempt() {
        use io::ErrorKind::{BrokenPipe, Interrupted, PermissionDenied, WouldBlock};
        for refusal in [None, Some(WouldBlock), Some(Interrupted)] {
            let (mut d, mut t) = waiting_client();
            let due = ReadFeedback::Due(WouldBlock.into());
            d.read(LATE, &mut t, false, due);
            assert!(matches!(d.end(LATE, &mut t), Err(Request::Shutdown)));
            t.cut = refusal.is_some();
            t.shutdown = refusal.map_or(Some(Poll::Ready(Ok(()))), refused);
            let ended = d.end(LATE, &mut t).unwrap();
            if refusal.is_some() {
                assert!(matches!(ended, Err(Error::Protocol(WsError::CloseTimeout))));
            } else {
                ended.unwrap();
            }
            d.end(LATE, &mut t).unwrap().unwrap();
        }
        for (last, failure) in [(PermissionDenied, true), (BrokenPipe, false)] {
            // Before it, a wait that only the bound has cut goes on.
            let mut d = Driver::new(Connection::server(), CLOSE);
            let t = &mut Attempts::blocking();
            assert!(matches!(d.end(NOW, t), Err(Request::Write)));
            let n = d.conn.output().len();
            d.wrote(NOW, t, Ok(n));
            assert!(matches!(d.end(NOW, t), Err(Request::Flush)));
            d.flushed(NOW, t, Ok(()));
            for refusal in [WouldBlock, Interrupted] {
                assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
                t.cut = refusal == WouldBlock;
                t.shutdown = refused(refusal);
            }
            assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
            // One that fails for good is not made again, and nobody is waited for. That the
            // peer has left by then is no failure.
            t.shutdown = refused(last);
            assert_eq!(d.end(NOW, t).unwrap().is_err(), failure);
            d.end(NOW, t).unwrap().unwrap();
        }
    }

    const LIMIT: Duration = Duration::from_secs(2);

    /// An attempt begun at `now` finds no room, by the time of a timer if `cut`.
    fn blocked(d: &mut Driver, now: Duration, t: &mut Attempts, flush: bool, cut: bool) {
        (t.begun, t.cut) = (now, cut);
        let error = io::Error::from(io::ErrorKind::WouldBlock);
        if flush {
            d.flushed(now, t, Err(error));
        } else {
            d.wrote(now, t, Err(error));
        }
    }

    /// What is told once a write has waited too long: a Close that is held first, and a
    /// failure of the peer in place of it.
    #[test]
    fn a_stalled_echo_follows_the_peer_close_once() {
        for (input, close) in [(CLOSE, true), (&[0x81, 0], false)] {
            let conn = Connection::server().with_write_timeout(LIMIT);
            let mut d = Driver::new(conn, input);
            let t = &mut Attempts::blocking();
            for now in [NOW, LIMIT] {
                assert!(matches!(receive(&mut d, now, t), Err(Request::Write)));
                blocked(&mut d, now, t, false, true);
            }
            let first = receive(&mut d, LIMIT, t).unwrap();
            if close {
                assert_eq!(first.unwrap(), Message::Close(None));
                assert!(matches!(
                    receive(&mut d, LIMIT, t),
                    Ok(Err(Error::Protocol(WsError::WriteTimeout)))
                ));
            } else {
                assert!(matches!(
                    first,
                    Err(Error::Protocol(WsError::UnmaskedFrame))
                ));
            }
            assert!(matches!(receive(&mut d, LIMIT, t), Ok(Err(Error::Closed))));
            assert!(matches!(
                d.drain(LIMIT, t),
                Ok(Err(Error::Protocol(WsError::WriteTimeout)))
            ));
        }
    }

    /// A Pong that is taken back behind a Close that still waits to be flushed is no progress.
    #[test]
    fn a_withdrawn_pong_does_not_start_the_write_timeout_over() {
        let mut d = Driver::new(Connection::server().with_write_timeout(LIMIT), &[]);
        let t = &mut Attempts::blocking();
        assert!(matches!(
            d.close(NOW, t, CloseCode::NORMAL, ""),
            Err(Request::Write)
        ));
        d.wrote(NOW, t, Ok(4));
        assert!(matches!(d.drain(NOW, t), Err(Request::Flush)));
        blocked(&mut d, NOW, t, true, false);
        assert_eq!(d.conn.output_deadline(), Some(Millis(2000)));
        assert_eq!(d.conn.feed(&[0x89, 0x80, 0, 0, 0, 0]), 6);
        assert!(matches!(d.conn.poll(), Ok(crate::Event::Ping(_))));
        d.conn.withdraw_pong();
        let t = &mut Attempts::blocking();
        assert!(matches!(d.drain(LIMIT, t), Err(Request::Flush)));
        blocked(&mut d, LIMIT, t, true, false);
        assert!(matches!(
            d.drain(LIMIT, t),
            Ok(Err(Error::Protocol(WsError::WriteTimeout)))
        ));
    }

    /// The stream's own timeout comes back late, with the write timeout over too. Whoever
    /// gets it may not call again, so there is one more attempt before that.
    #[test]
    fn a_read_timeout_does_not_hide_a_stalled_write() {
        for room in [false, true] {
            let mut d = Driver::new(Connection::server().with_write_timeout(LIMIT), &[]);
            d.conn.send_text("data").unwrap();
            let t = &mut Attempts::blocking();
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Write)));
            blocked(&mut d, NOW, t, false, true);
            assert!(matches!(receive(&mut d, NOW, t), Err(Request::Exchange)));
            let silence = ReadFeedback::Timeout(io::ErrorKind::WouldBlock.into());
            d.read(LATE, t, false, silence);
            assert!(matches!(receive(&mut d, LATE, t), Err(Request::Write)));
            if room {
                d.wrote(LATE, t, Ok(1));
                assert!(receive(&mut d, LATE, t).unwrap().unwrap_err().is_timeout());
            } else {
                blocked(&mut d, LATE, t, false, true);
                assert!(matches!(
                    receive(&mut d, LATE, t),
                    Ok(Err(Error::Protocol(WsError::WriteTimeout)))
                ));
            }
        }
    }

    /// The time of a timer is no timeout to return, unless it is the last of them.
    #[test]
    fn a_due_timer_goes_on_reading() {
        let interval = crate::NonZeroDuration::new(LIMIT).unwrap();
        let conn = Connection::server()
            .with_keepalive(crate::Keepalive::new().with_ping_interval(interval));
        let mut d = Driver::new(conn, &[]);
        let t = &mut Attempts::blocking();
        let due = || ReadFeedback::Due(io::ErrorKind::WouldBlock.into());
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read { .. })));
        assert_eq!(d.limit(NOW, t, false), Some((Millis(2000), false)));
        d.read(LIMIT, t, false, due());
        assert!(matches!(receive(&mut d, LIMIT, t), Err(Request::Write)));
        let n = d.conn.output().len();
        d.wrote(LIMIT, t, Ok(n));
        assert!(matches!(receive(&mut d, LIMIT, t), Err(Request::Flush)));
        d.flushed(LIMIT, t, Ok(()));
        assert!(matches!(
            receive(&mut d, LIMIT, t),
            Err(Request::Read { .. })
        ));
        assert_eq!(d.limit(LIMIT, t, false), None);

        let mut d = closing(4096, &[]);
        let t = &mut Attempts::blocking();
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read { .. })));
        assert_eq!(d.limit(NOW, t, true), Some((Millis(5000), true)));
        d.read(LATE, t, false, due());
        assert!(matches!(
            receive(&mut d, LATE, t),
            Ok(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
    }
}
