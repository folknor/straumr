use super::*;
impl Driver {
    /// A graceful shutdown could flush abandoned bytes. Leave the transport for
    /// drop in that case.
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
            && !self.output.close_out
            && self.output.abandoned.is_none()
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
            && self.output.abandoned.is_none()
            && let Err(e) = self.drain(now, turn)?
            && e.is_timeout()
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
                    Ok(Err(WsError::CloseTimeout.into()))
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
