use super::*;
impl Pump {
    /// A successful write always dirties the stream, even if it emptied
    /// the engine queue. Only a subsequent successful flush clears it.
    pub fn wrote(&mut self, now: Duration, turn: &mut Attempts, result: io::Result<usize>) {
        turn.wrote = true;
        match result {
            Ok(0) => self.write_error(
                now,
                turn,
                IoOperation::Write,
                io::ErrorKind::WriteZero.into(),
            ),
            Ok(n) => match self.conn.at(now).advance_output(n) {
                Ok(()) => {}
                Err(crate::AdvanceError::Count(e)) => {
                    self.write_error(now, turn, IoOperation::Write, e.into());
                }
                Err(crate::AdvanceError::Failed(error)) => {
                    if matches!(self.delivery, Delivery::Reading) {
                        self.hold(Err(error));
                    }
                }
            },
            Err(e) => self.write_error(now, turn, IoOperation::Write, e),
        }
    }

    /// Report a completed flush attempt.
    pub fn flushed(&mut self, now: Duration, turn: &mut Attempts, result: io::Result<()>) {
        turn.wrote = true;
        match result {
            Ok(()) => {
                self.conn.at(now).output_flushed();
                turn.flushed = true;
            }
            Err(e) => self.write_error(now, turn, IoOperation::Flush, e),
        }
    }

    pub(super) fn write_error(
        &mut self,
        now: Duration,
        turn: &mut Attempts,
        operation: IoOperation,
        e: io::Error,
    ) {
        if e.kind() == io::ErrorKind::Interrupted {
            // Retry immediately, but no bytes moved and no flush completed.
            // Repeated interruptions must not keep restarting the write timer.
            self.no_room(now, turn);
            return;
        }
        // Only this says that the call can be made again. A write that timed
        // out has ended the stream, as on Windows, and a pollable one has no
        // business blocking.
        if turn.is_blocking() && e.kind() == io::ErrorKind::WouldBlock {
            if self.no_room(now, turn) {
                return;
            }
            turn.last_output = Some(operation);
            if turn.cut && turn.call != Call::Reply {
                // A call that reads looks for input before it takes this for silence.
                turn.stuck = Some(e);
            } else {
                turn.latest = LatestWrite::Timeout(e);
            }
            return;
        }
        // budget: fixed: one error
        self.abandon(
            now,
            turn,
            OutputLoss::Write(IoFailure::new(operation, over(e))),
        );
    }

    /// The last write or flush found no room. Whether that was once too often, which
    /// both halves have to hear of.
    pub fn no_room(&mut self, now: Duration, turn: &mut Attempts) -> bool {
        // A clean stream can still have transport bytes to flush. Keep a
        // blocked flush and its timer together even if its caller goes away.
        let stalled = self.conn.at(now).output_stalled(turn.begun);
        if stalled && !turn.is_blocking() && turn.quiet() {
            turn.read = None;
        }
        stalled
    }

    pub(super) fn abandon(&mut self, now: Duration, turn: &mut Attempts, why: OutputLoss) {
        self.conn.at(now).abandon(why);
        // A quiet read before the write cannot settle what came with its failure.
        if !turn.is_blocking() && turn.quiet() {
            turn.read = None;
        }
    }

    /// What there is to send, if anything still may be sent and the driver still
    /// reads for a message.
    pub fn offer(&mut self, now: Duration) -> Option<OutputOp> {
        let offers = !self.conn.watch(now)
            && self.conn.pending()
            && matches!(self.delivery, Delivery::Reading);
        offers.then(|| self.output_request())
    }

    pub(super) fn output_request(&self) -> OutputOp {
        match self.conn.transport_action() {
            crate::TransportAction::Write => OutputOp::Write,
            _ => OutputOp::Flush, // includes an explicit flush on an empty queue
        }
    }

    /// An explicit flush reaches the transport even with no WebSocket output.
    pub fn flush(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        turn.call = Call::ExplicitFlush;
        self.drain(now, turn)
    }

    /// Sender entry. Never consumes an outcome belonging to receive.
    pub fn drain(&mut self, now: Duration, turn: &mut Attempts) -> Suspension<()> {
        let late = self.conn.watch(now);
        if let Some(why) = self.conn.output_loss() {
            return Ok(Err(why.error()));
        }
        if let Some(e) = turn.latest.take_timeout() {
            return Ok(Err(
                turn.interrupted(turn.last_output.unwrap_or(IoOperation::Write), e)
            ));
        }
        if late || !(self.conn.pending() || turn.call == Call::ExplicitFlush && !turn.flushed) {
            return Ok(Ok(()));
        }
        if matches!(turn.latest, LatestWrite::Pending) {
            return Err(Request::Wait(self.conn.output_deadline()));
        }
        turn.receiving = turn.call == Call::Reply;
        Err(Request::Output(self.output_request()))
    }
}
