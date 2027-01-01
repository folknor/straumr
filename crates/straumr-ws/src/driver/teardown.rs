use super::*;

impl Session {
    /// A graceful shutdown could flush abandoned bytes. Leave the transport for
    /// drop in that case. A failure before accepting any bytes still
    /// permits ending output. A panic disables even that attempt via the connection.
    pub(super) fn can_shut_down(&self) -> bool {
        self.phase.conn.transport_action() == crate::engine::TransportAction::Shutdown
    }

    pub(super) fn shutdown<const B: bool>(
        &mut self,
        now: Duration,
        turn: &mut Attempts<B>,
    ) -> Suspension<()> {
        let late = self.phase.conn.watch(now);
        if !self.can_shut_down() {
            return Ok(Ok(()));
        }
        match turn.shutdown.take() {
            None => Err(self.end_request()),
            Some(Output::Done(())) => Ok(self.said_goodbye(Ok(()))),
            Some(Output::Failed(e)) => Ok(self.said_goodbye(Err(e))),
            Some(_) if late => Ok(Err(self.phase.conn.close_timeout().into())),
            Some(Output::Blocked(e)) => Ok(Err(
                turn.interrupted(IoOperation::Shutdown, HandBack::timeout(e))
            )),
            Some(Output::Pending) => Err(Request::Wait(self.phase.conn.close_deadline())),
            Some(Output::Interrupted | Output::Due(_)) => Err(self.end_request()),
        }
    }

    /// What has come of the end of the output, for good.
    pub(super) fn said_goodbye(&mut self, said: io::Result<()>) -> Result<(), Error> {
        let Err(error) = said else {
            self.phase.conn.shutdown_complete();
            return Ok(());
        };
        let departed = self.departed(&error);
        self.phase.conn.shutdown_failed();
        if departed {
            Ok(())
        } else {
            Err(Error::transport(IoOperation::Shutdown, conclude(error)))
        }
    }

    /// The closing handshake, up to its outcome. What it failed with is held in
    /// [`Delivery::Ended`], for [`told`](Self::told). An error returned from here has
    /// settled nothing: the Close was refused, or a blocking stream timed out.
    fn closing<const B: bool>(&mut self, now: Duration, turn: &mut Attempts<B>) -> Suspension<()> {
        turn.call = Call::Finish;
        if self.sendable(now).is_ok()
            && let Err(e) = self.phase.conn.close(CloseCode::NORMAL)
        {
            return Ok(Err(Error::from(e)));
        }
        // A blocking read could wait forever for the answer to a Close
        // still waiting to leave. This also holds when finish is retried
        // after the stream returned WouldBlock on a write or flush. Behind
        // the Close a Pong without room holds back nothing: the peer may
        // have stopped reading because its own Close is already here.
        if B && self.phase.conn.close_pending()
            && let Err(e) = self.drain(now, turn)?
            && e.interruption().is_some()
        {
            return Ok(Err(e));
        }
        while !matches!(self.phase.delivery, Delivery::Ended(Some(_))) {
            match self.receive(now, turn, Connection::poll_close_search, drop)? {
                Ok(()) => {}
                Err(Error::Closed) => break,
                Err(e) if e.interruption().is_some() => return Ok(Err(e)),
                Err(e) => self.phase.delivery = Delivery::Ended(Some(e)),
            }
        }
        // A blocking timeout can have left the Close of a failure to retry.
        if self.phase.conn.pending()
            && let Err(e) = self.drain(now, turn)?
            && e.interruption().is_some()
        {
            return Ok(Err(e));
        }
        Ok(Ok(()))
    }

    /// The first failure of the end that nobody has heard of, told once.
    pub(super) fn told(&mut self) -> Result<(), Error> {
        let held = match &mut self.phase.delivery {
            Delivery::Ended(error) => error.take(),
            _ => None,
        };
        let cut_short = self.phase.cut_short.take().map(|e| Error::Io(e.into()));
        held.or(cut_short).map_or(Ok(()), Err)
    }

    /// Complete the WebSocket exchange and leave transport ownership to the caller.
    pub fn handshake(&mut self, now: Duration, turn: &mut Attempts<true>) -> Suspension<()> {
        if let Err(e) = self.closing(now, turn)? {
            return Ok(Err(e));
        }
        Ok(self.told())
    }

    /// Finish both directions in the order requested by the connection.
    /// The first failure survives waits and retryable interruptions.
    pub fn finish<const B: bool>(
        &mut self,
        now: Duration,
        turn: &mut Attempts<B>,
    ) -> Suspension<()> {
        if let Err(e) = self.closing(now, turn)? {
            return Ok(Err(e));
        }
        if !(B && matches!(self.phase.conn.output_loss(), Some(OutputLoss::Transport)))
            && let Err(e) = self.shutdown(now, turn)?
        {
            if e.interruption().is_some() {
                return Ok(Err(e));
            }
            if !B {
                return Ok(self.told().and(Err(e)));
            }
            self.phase.conn.shutdown_failed();
            if self.phase.cut_short.is_none()
                && let Delivery::Ended(held) = &mut self.phase.delivery
            {
                held.get_or_insert(e);
            }
        }
        if self.wait_for_peer(now) {
            return match turn.read.take() {
                Some(ReadFeedback::Timeout(e)) => Ok(Err(
                    turn.interrupted(IoOperation::Read, HandBack::timeout(e))
                )),
                None | Some(ReadFeedback::Bytes(_)) => Err(self.incoming(now, ReadPlan::Discard)),
                Some(_) => Err(Request::Wait(self.phase.conn.close_deadline())),
            };
        }
        Ok(self.told())
    }
}
