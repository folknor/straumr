use super::*;
impl Session {
    /// Complete a requested write or flush. The start time belongs to this
    /// attempt even if the adapter was descheduled during the call.
    pub fn output<const B: bool>(
        &mut self,
        now: Duration,
        turn: &mut Attempts<B>,
        begun: Duration,
        op: OutputOp,
        result: Output<usize>,
    ) {
        turn.wrote = true;
        match result {
            Output::Done(n) => match op {
                OutputOp::Flush => {
                    self.phase.conn.at(now).output_flushed();
                    turn.flushed = true;
                    self.phase.flushes += 1;
                }
                OutputOp::Write => match self.phase.conn.at(now).advance_output(n) {
                    Ok(()) => {}
                    Err(crate::engine::AdvanceError::Count(e)) => {
                        self.failed(now, turn, op, e.into());
                    }
                    Err(crate::engine::AdvanceError::Failed(error)) => {
                        if matches!(self.phase.delivery, Delivery::Reading) {
                            self.hold(Err(error));
                        }
                    }
                },
            },
            Output::Failed(e) => self.failed(now, turn, op, e),
            stalled => {
                if self.phase.conn.at(now).output_stalled(begun) {
                    turn.reconsider();
                    return;
                }
                match stalled {
                    Output::Pending => turn.room = Room::Pending,
                    Output::Due(e) if turn.call != Call::Reply => turn.room = Room::Exchange(e),
                    Output::Due(e) | Output::Blocked(e) => turn.room = Room::Timeout(op, e),
                    _ => {}
                }
            }
        }
    }

    fn failed<const B: bool>(
        &mut self,
        now: Duration,
        turn: &mut Attempts<B>,
        op: OutputOp,
        e: io::Error,
    ) {
        self.abandon(
            now,
            turn,
            OutputLoss::Write(TransportFailure::new(op.operation(), e)),
        );
    }

    pub(super) fn abandon<const B: bool>(
        &mut self,
        now: Duration,
        turn: &mut Attempts<B>,
        why: OutputLoss,
    ) {
        self.phase.conn.at(now).abandon(why);
        turn.reconsider();
    }
    /// What there is to send, if anything still may be sent and the driver still
    /// reads for a message.
    pub fn offer(&mut self, now: Duration) -> Option<OutputOp> {
        let offers = !self.phase.conn.watch(now)
            && self.phase.conn.pending()
            && matches!(self.phase.delivery, Delivery::Reading);
        offers.then(|| self.output_request())
    }

    pub(crate) fn output_request(&self) -> OutputOp {
        match self.phase.conn.transport_action() {
            crate::engine::TransportAction::Write => OutputOp::Write,
            _ => OutputOp::Flush, // includes an explicit flush on an empty queue
        }
    }

    /// An explicit flush reaches the transport even with no WebSocket output.
    pub fn flush<const B: bool>(
        &mut self,
        now: Duration,
        turn: &mut Attempts<B>,
    ) -> Suspension<()> {
        turn.call = Call::ExplicitFlush;
        self.drain(now, turn)
    }

    /// How often the transport has been flushed, for [`flush_since`](Self::flush_since).
    #[cfg(feature = "tokio")]
    pub(crate) fn flushes(&self) -> u64 {
        self.phase.flushes
    }

    /// As [`flush`](Self::flush), for one that goes on over several polls and began at `begun` of
    /// [`flushes`](Self::flushes). The other half of the connection can be the one that finishes
    /// it. To begin another then would never end over a stream that puts each new flush off.
    #[cfg(feature = "tokio")]
    pub(crate) fn flush_since(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
        begun: u64,
    ) -> Suspension<()> {
        turn.flushed |= self.phase.flushes != begun;
        self.flush(now, turn)
    }

    /// Sender entry. Never consumes an outcome belonging to receive.
    pub fn drain<const B: bool>(
        &mut self,
        now: Duration,
        turn: &mut Attempts<B>,
    ) -> Suspension<()> {
        let late = self.phase.conn.watch(now);
        if let Some(why) = self.phase.conn.output_loss() {
            return Ok(Err(why.into()));
        }
        if matches!(turn.room, Room::Timeout(..))
            && let Room::Timeout(op, e) = std::mem::take(&mut turn.room)
        {
            return Ok(Err(turn.interrupted(op.operation(), HandBack::timeout(e))));
        }
        if late || !(self.phase.conn.pending() || turn.call == Call::ExplicitFlush && !turn.flushed)
        {
            return Ok(Ok(()));
        }
        if matches!(turn.room, Room::Pending) {
            return Err(Request::Wait(self.phase.conn.output_deadline()));
        }
        Err(self.outgoing(now, turn.call == Call::Reply))
    }
}
