use super::error::explanation;
use super::*;

/// Input is still read, for a Close only, until there is none or the search
/// has cost its allowance. A late caller can find an answer given in time,
/// and a peer that floods cannot keep the connection.
#[derive(Clone, Copy, Debug)]
pub(super) struct Search {
    left: usize,
}

impl Search {
    pub(super) const fn new(allowance: usize) -> Self {
        Self { left: allowance }
    }

    /// Accounts for one read of `n` bytes after the deadline.
    pub(super) fn searched(&mut self, n: usize) {
        self.left = self
            .left
            .saturating_sub(n.max(crate::engine::ConnectionOptions::MIN_CLOSE_SEARCH_READ));
    }

    /// The maximum size of the next read.
    pub(super) const fn remaining(&self) -> usize {
        self.left
    }

    /// Whether the search is over.
    pub(super) const fn exhausted(&self) -> bool {
        self.left == 0
    }
}

impl Session {
    pub(super) fn hold(&mut self, outcome: Result<Option<OwnedCloseFrame>, WsError>) {
        self.phase.delivery = Delivery::Last(outcome.map_err(|e| {
            self.phase
                .conn
                .write_failure()
                .map_or(Error::Protocol(e), Error::from)
        }));
    }

    pub(super) fn give_up(&mut self, now: Moment, why: GiveUp, error: Error) {
        self.phase.conn.at(now);
        let error = match self.phase.conn.write_failure() {
            Some(lost) => {
                let lost = Error::from(lost);
                explanation(error).unwrap_or(lost)
            }
            None => error,
        };
        self.phase.conn.give_up(why);
        self.phase.delivery = Delivery::Ended(Some(error));
    }

    /// Feed back exactly once per Read request, even on an interrupted
    /// attempt. A budget skip never spends the search allowance.
    pub fn read<const B: bool>(
        &mut self,
        now: Moment,
        turn: &mut Attempts<B>,
        plan: ReadPlan,
        result: ReadFeedback,
    ) {
        self.phase.conn.at(now);
        turn.wrote = false;
        if matches!(result, ReadFeedback::Skipped) {
            turn.read = Some(result);
            return;
        }
        if matches!(plan, ReadPlan::Search(_)) {
            self.phase.search.searched(match result {
                ReadFeedback::Bytes(n) => n,
                _ => 0,
            });
        }
        let lingering = matches!(self.phase.delivery, Delivery::Ended(_));
        match result {
            ReadFeedback::Eof => {
                self.phase.conn.feed_eof();
            }
            // Even the start of an interrupted read may have had input waiting.
            ReadFeedback::Interrupted => {
                self.unheard(now);
            }
            ReadFeedback::Failed(e) => {
                if lingering && e.kind() == io::ErrorKind::UnexpectedEof {
                    // Still end our output even if the peer omitted close_notify.
                    if !self.departed(&e) {
                        self.phase.cut_short =
                            Some(TransportFailure::new(IoOperation::Read, e.into_io()));
                    }
                    self.phase.conn.departed();
                } else if lingering && self.departed(&e) {
                    self.phase.conn.give_up(GiveUp::Transport);
                    self.phase.conn.shutdown_failed();
                } else if lingering {
                    self.phase.conn.give_up(GiveUp::Transport);
                    // The Close has already been delivered. Only finish
                    // is still reading, and it owns this failure.
                    self.phase.cut_short =
                        Some(TransportFailure::new(IoOperation::Read, e.into_io()));
                } else {
                    // A blocking timeout is a `Timeout`, so this is the end.
                    self.give_up(
                        now,
                        GiveUp::Transport,
                        Error::transport(IoOperation::Read, e.into_io()),
                    );
                }
            }
            ReadFeedback::Bytes(_) => {
                if matches!(turn.room, Room::Timeout(..)) {
                    turn.room = Room::Ready;
                }
                turn.read = Some(result);
            }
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
                if self.phase.conn.watch(now) || self.answer_due(now) {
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
    pub(super) fn silent(&mut self, now: Moment) {
        if !matches!(self.phase.delivery, Delivery::Ended(_))
            && !self.phase.conn.watch(now)
            && let Err(e) = self.phase.conn.on_time(now)
        {
            self.hold(Err(e));
        }
    }

    /// A read and a write alternate on a pollable transport. A blocking
    /// transport must finish the write before waiting for a reply. If the
    /// write itself timed out it does both together.
    pub(super) fn input<const B: bool>(
        &self,
        now: Moment,
        late: bool,
        turn: &mut Attempts<B>,
    ) -> Request {
        if matches!(turn.read, Some(ReadFeedback::Skipped)) {
            return Request::Wait(None);
        }
        let stuck = matches!(turn.room, Room::Timeout(..) | Room::Exchange(_));
        if (B || !turn.wrote || turn.read.is_some())
            && self.phase.conn.pending()
            && !matches!(turn.room, Room::Pending)
        {
            // A timeout of the stream is returned to the caller, who may not come back. If
            // the write timeout is over as well, one more attempt has to tell first.
            if !stuck || (B && turn.quiet() && self.phase.conn.write_overdue(now)) {
                return self.outgoing(now, true);
            }
            if turn.read.is_none()
                && let Room::Timeout(_, e) | Room::Exchange(e) = std::mem::take(&mut turn.room)
            {
                return Request::Exchange(e, self.limit(now, Way::Read, true));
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
        self.incoming(
            now,
            if late {
                ReadPlan::Search(
                    NonZeroUsize::new(self.phase.search.remaining())
                        .expect("exhausted search ends before input"),
                )
            } else {
                ReadPlan::Frame
            },
        )
    }

    /// Advance an owned receive until completion or one I/O request.
    pub fn message<const B: bool>(
        &mut self,
        now: Moment,
        turn: &mut Attempts<B>,
    ) -> Suspension<crate::engine::Message> {
        self.receive(
            now,
            turn,
            Connection::poll_message,
            crate::engine::Message::Close,
        )
    }

    /// As [`Self::message`], reusing caller storage for data.
    pub fn receive_into<const B: bool>(
        &mut self,
        now: Moment,
        turn: &mut Attempts<B>,
        into: &mut Vec<u8>,
    ) -> Suspension<crate::engine::Received> {
        self.receive(
            now,
            turn,
            |conn| conn.poll_into(into),
            crate::engine::Received::Close,
        )
    }

    pub(super) fn receive<const B: bool, T>(
        &mut self,
        now: Moment,
        turn: &mut Attempts<B>,
        mut poll: impl FnMut(&mut Connection) -> Result<Polled<T>, WsError>,
        wrap_close: impl FnOnce(Option<OwnedCloseFrame>) -> T,
    ) -> Suspension<T> {
        let late = self.phase.conn.watch(now);
        let fresh = matches!(
            turn.read,
            Some(ReadFeedback::Bytes(_) | ReadFeedback::NoRoom)
        );
        if fresh {
            turn.read = None;
        }
        while matches!(self.phase.delivery, Delivery::Reading) {
            // A late search must never touch the caller's receive buffer.
            let event = if late {
                self.phase.conn.poll_close_search()
            } else {
                poll(&mut self.phase.conn)
            };
            match event {
                Ok(Polled::Close(close)) => self.hold(Ok(close)),
                Err(e) => self.hold(Err(e)),
                Ok(Polled::Closed) => self.phase.delivery = Delivery::Ended(None),
                Ok(Polled::Message(message)) => {
                    // A caller-owned buffer has already changed. Return it
                    // immediately, even if the next message is overdue.
                    if let Err(e) = self.phase.conn.check_progress(now) {
                        self.hold(Err(e));
                    }
                    return Ok(Ok(message));
                }
                Ok(Polled::Discarded) => {
                    // finish discards complete events even before expiry.
                    if !late && let Err(e) = self.phase.conn.check_progress(now) {
                        self.hold(Err(e));
                    }
                }
                Ok(Polled::NeedInput) => {
                    let quiet = turn.quiet();
                    if (late && (quiet || self.phase.search.exhausted()))
                        || self.unanswered(now, turn)
                    {
                        self.give_up(now, GiveUp::CloseTimeout, WsError::CloseTimeout.into());
                        break;
                    }
                    if fresh
                        && !late
                        && let Err(e) = self.phase.conn.check_progress(now)
                    {
                        self.hold(Err(e));
                        break;
                    }
                    let request = self.input(now, late, turn);
                    if B && matches!(request, Request::Wait(_))
                        && let Some(ReadFeedback::Timeout(e)) = turn.read.take()
                    {
                        return Ok(Err(
                            turn.interrupted(IoOperation::Read, HandBack::timeout(e))
                        ));
                    }
                    return Err(request);
                }
            }
        }
        self.deliver(now, turn).map(|result| result.map(wrap_close))
    }

    pub(super) fn deliver<const B: bool>(
        &mut self,
        now: Moment,
        turn: &mut Attempts<B>,
    ) -> Suspension<Option<OwnedCloseFrame>> {
        if let Delivery::Ended(error) = &mut self.phase.delivery {
            if let Some(e) = error.take() {
                return Ok(Err(e));
            }
            // A blocking timeout writing a protocol failure's Close may
            // leave bytes to retry after the error has been delivered.
            if self.phase.conn.pending()
                && let Err(e) = self.drain(now, turn)?
                && e.interruption().is_some()
            {
                return Ok(Err(e));
            }
            return Ok(Err(Error::Closed));
        }
        let failure = match self.drain(now, turn)? {
            Err(e)
                if B && e.interruption().is_some()
                    && matches!(self.phase.delivery, Delivery::Last(Ok(_))) =>
            {
                return Ok(Err(e));
            }
            Err(e) => Some(e),
            Ok(()) if B => None,
            Ok(()) => self.shutdown(now, turn)?.err(),
        };
        self.phase.conn.release_memory();
        let Delivery::Last(outcome) =
            std::mem::replace(&mut self.phase.delivery, Delivery::Ended(None))
        else {
            unreachable!("an outcome is held until delivery");
        };
        if outcome.is_ok() {
            self.phase.delivery = Delivery::Ended(failure);
        }
        Ok(outcome)
    }
}
