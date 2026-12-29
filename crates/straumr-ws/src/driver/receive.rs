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
        self.left = self.left.saturating_sub(n.max(SEARCH_READ));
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

impl Driver {
    pub(super) fn hold(
        &mut self,
        now: Duration,
        outcome: Result<Option<OwnedCloseFrame>, WsError>,
    ) {
        self.conn.start_ending(now);
        self.delivery =
            Delivery::Last(outcome.map_err(|e| self.write_failure().unwrap_or(Error::Protocol(e))));
        if self.write_failure().is_some() {
            self.conn.give_up(GiveUp::Transport);
        }
    }

    pub(super) fn give_up(&mut self, now: Duration, why: GiveUp, error: Error) {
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
        self.output.abandoned.get_or_insert(Abandoned::Transport);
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
                self.transport.read_done = true;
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
                self.transport.read_done = true;
                if lingering && e.kind() == io::ErrorKind::UnexpectedEof {
                    // TLS says so of a peer that closed without close_notify,
                    // as many do. That guards against a truncation, and all
                    // that this end reads has been delivered: with a Close
                    // before it the connection ended cleanly (RFC 6455
                    // section 7.1.4).
                    self.transport.gone = true;
                    self.conn.feed_eof();
                } else if lingering && self.departed(&e) {
                    self.conn.give_up(GiveUp::Transport);
                    self.give_up_shutdown();
                } else if lingering {
                    self.conn.give_up(GiveUp::Transport);
                    // The Close has already been delivered. Only finish
                    // is still reading, and it owns this failure.
                    // budget: fixed: one error
                    self.transport.cut_short = Some(IoFailure::new(IoOperation::Read, over(e)));
                } else {
                    // A blocking timeout is a `Timeout`, so this is the end.
                    self.give_up(
                        now,
                        GiveUp::Transport,
                        Error::transport(IoOperation::Read, over(e)),
                    );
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
    pub(super) fn silent(&mut self, now: Duration) {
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
    pub(super) fn input(&self, now: Duration, late: bool, turn: &mut Attempts) -> Request {
        #[cfg(any(feature = "tokio", test))]
        if matches!(turn.read, Some(ReadFeedback::Skipped)) {
            return Request::Wait(None);
        }
        let stuck = matches!(turn.latest, LatestWrite::Timeout(_)) || turn.stuck.is_some();
        if (turn.is_blocking() || !turn.wrote || turn.read.is_some())
            && self.pending()
            && self.output.abandoned.is_none()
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
                        return Ok(Err(turn.interrupted(IoOperation::Read, e)));
                    }
                    return Err(request);
                }
            }
        }
        self.deliver(now, turn).map(|result| result.map(wrap_close))
    }

    pub(super) fn deliver(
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
                && self.output.abandoned.is_none()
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
}
