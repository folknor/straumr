use super::*;

/// A buffered stream can repeat an earlier write error on flush after
/// shutdown reports NotConnected. Never restart shutdown between attempts.
#[cfg(any(feature = "dial", feature = "tokio"))]
#[derive(Clone, Copy, Default)]
pub(crate) enum OutputEnd {
    #[default]
    Shutdown,
    Flush,
}

#[cfg(any(feature = "dial", feature = "tokio"))]
impl OutputEnd {
    /// None requests the fallback flush immediately. Once both Closes
    /// are through, check for a ready error but do not wait for a peer
    /// that has already left. Driver::departed judges the result.
    pub(crate) fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
        handshake_done: bool,
        attempt: impl FnOnce(Self, &mut std::task::Context<'_>) -> Poll<io::Result<()>>,
    ) -> Option<Poll<io::Result<()>>> {
        use straumr_time::{Asked, ask};
        // A dialled stream maps Interrupted to a yield. It has yet to
        // check for a stored error, even after both Closes.
        let result = match ask(cx, |cx| attempt(*self, cx)) {
            Asked::Ready(result) => Poll::Ready(result),
            Asked::Nothing => Poll::Pending,
            Asked::PutOff => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
        };
        match (*self, result) {
            (Self::Shutdown, Poll::Ready(Err(e))) if e.kind() == io::ErrorKind::NotConnected => {
                *self = Self::Flush;
                None
            }
            (Self::Flush, Poll::Pending) if handshake_done => {
                Some(Poll::Ready(Err(io::ErrorKind::NotConnected.into())))
            }
            (_, result) => Some(result),
        }
    }
}

impl Driver {
    /// A graceful shutdown could flush abandoned bytes. Leave the transport for
    /// drop in that case. A failure before accepting any bytes still
    /// permits ending output. A panic disables even that attempt via shut.
    pub(super) fn can_shut_down(&self) -> bool {
        let drain = if self.output.abandoned.is_some() {
            Drain::Abandoned
        } else if self.pending() {
            Drain::Pending
        } else {
            Drain::Drained
        };
        self.conn.transport_end(drain) && !self.output.dirty && !self.transport.shut
    }

    pub(super) fn shutdown(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        let late = self.watch(now);
        // Read + Write has no shutdown.
        if turn.is_blocking() || !self.can_shut_down() {
            return Ok(Ok(()));
        }
        match turn.shutdown.take() {
            None => Err(Request::Shutdown),
            Some(Poll::Pending) if late => Ok(Err(self.conn.close_timeout().into())),
            Some(Poll::Pending) => Err(Request::Wait(self.conn.close_deadline())),
            Some(Poll::Ready(Err(e))) if e.kind() == io::ErrorKind::Interrupted => {
                if late {
                    Ok(Err(self.conn.close_timeout().into()))
                } else {
                    Err(Request::Shutdown)
                }
            }
            Some(Poll::Ready(said)) => Ok(self.said_goodbye(said)),
        }
    }

    /// What has come of the end of the output, for good.
    pub(super) fn said_goodbye(&mut self, said: io::Result<()>) -> Result<(), Error> {
        let Err(error) = said else {
            self.transport.shut = true;
            return Ok(());
        };
        let departed = self.departed(&error);
        self.give_up_shutdown();
        if departed {
            Ok(())
        } else {
            Err(Error::transport(IoOperation::Shutdown, over(error)))
        }
    }

    /// The end cannot be said to the peer any more. It is not tried again, and nobody
    /// waits for an answer to it.
    pub(super) fn give_up_shutdown(&mut self) {
        self.transport.shut = true;
        self.transport.read_done = true;
    }

    /// The closing handshake, up to its outcome. What it failed with is held in
    /// [`Delivery::Ended`], for [`told`](Self::told). An error returned from here has
    /// settled nothing: the Close was refused, or a blocking stream timed out.
    pub(super) fn handshake(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        turn.call = Call::Finish;
        if self.sendable(now).is_ok()
            && let Err(e) = self
                .conn
                .enqueue_at(now, |conn| conn.close(CloseCode::NORMAL, ""))
        {
            return Ok(Err(Error::from(e)));
        }
        // A blocking read could wait forever for the answer to a Close
        // still waiting to leave. This also holds when finish is retried
        // after the stream returned WouldBlock on a write or flush. Behind
        // the Close a Pong without room holds back nothing: the peer may
        // have stopped reading because its own Close is already here.
        if turn.is_blocking()
            && self.conn.state() == State::Closing
            && !self.output.close_out
            && self.output.abandoned.is_none()
            && let Err(e) = self.drain(now, turn)?
            && e.interruption().is_some()
        {
            return Ok(Err(e));
        }
        while !matches!(self.delivery, Delivery::Ended(Some(_))) {
            match self.receive(now, turn, Connection::poll_close_search, drop)? {
                Ok(()) => {}
                Err(Error::Closed) => break,
                Err(e) if e.interruption().is_some() => return Ok(Err(e)),
                Err(e) => self.delivery = Delivery::Ended(Some(e)),
            }
        }
        // A blocking timeout can have left the Close of a failure to retry.
        if self.pending()
            && self.output.abandoned.is_none()
            && let Err(e) = self.drain(now, turn)?
            && e.interruption().is_some()
        {
            return Ok(Err(e));
        }
        Ok(Ok(()))
    }

    /// The first failure of the end that nobody has heard of, told once.
    pub(super) fn told(&mut self) -> Result<(), Error> {
        let held = match &mut self.delivery {
            Delivery::Ended(error) => error.take(),
            _ => None,
        };
        let cut_short = self.transport.cut_short.take().map(Error::Io);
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
        self.transport.finished = ended.is_ok();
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
        // A failed read alone ends a blocking stream. After a failed
        // write both pumps can still end output if it is clean.
        if (!self.conn.transport_broken() || self.write_failure().is_some())
            && self.can_shut_down()
            && let Err(e) = self.goodbye(now, turn)?
        {
            if e.interruption().is_some() {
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
                return Ok(Err(turn.interrupted(IoOperation::Read, e)));
            }
            return Err(Request::Read(ReadPlan::Discard));
        }
        Ok(self.told())
    }

    /// Ends the output of a blocking stream. At the deadline there is one attempt that
    /// does not wait.
    pub(super) fn goodbye(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        use io::ErrorKind::{Interrupted, WouldBlock};
        let Some(Poll::Ready(said)) = turn.shutdown.take() else {
            return Err(Request::Shutdown);
        };
        match said {
            Err(e) if matches!(e.kind(), Interrupted | WouldBlock) => {
                if self.watch(now) {
                    Ok(Err(self.conn.close_timeout().into()))
                } else if e.kind() == Interrupted || turn.cut {
                    Err(Request::Shutdown)
                } else {
                    Ok(Err(turn.interrupted(IoOperation::Shutdown, e)))
                }
            }
            said => Ok(self.said_goodbye(said)),
        }
    }
}
