//! One turn on the wire. The driver performs each requested operation once,
//! including when it would block, then returns the observation here.
use super::*;

#[derive(Default)]
pub(super) struct Cycle {
    flush: bool,
    unjudged: usize,
    pub(super) fault: bool,
}
pub(super) struct Round {
    begun: Reading,
    next: Deadline,
    turn: ReadTurn,
    again: bool,
}
#[derive(Clone, Copy)]
pub(super) enum Source {
    Prepare,
    Upload,
    BeforeWrite,
}
pub(super) enum Action {
    Read(Round, usize),
    Source(Round, Source),
    Write(Round),
    Flush(Round),
    Judge(Round),
    Wait(Deadline),
    Again,
    Done,
}
impl<E: Engine> Session<E> {
    pub(super) fn start(&mut self, begun: Reading) -> Result<Action> {
        self.cycle.unjudged += 1;
        let Some(next) = self.tick(begun)? else {
            return self.recovery.finish(Ok(())).map(|()| Action::Done);
        };
        self.tidy();
        let round = Round {
            begun,
            next,
            turn: ReadTurn::Held,
            again: false,
        };
        Ok(Action::Read(round, self.room(begun)))
    }
    pub(super) fn read_result(
        &mut self,
        mut round: Round,
        input: (Option<Asked<io::Result<usize>>>, Option<io::Error>),
        buf: &[u8],
        now: Reading,
    ) -> Result<Action> {
        let (read, lost) = input;
        let mut again = false;
        // Before anything is done with what was read. That can end exchanges, which are told of
        // this, and give the connection back.
        if self.recovery.loss().is_none()
            && let Some(loss) = lost
        {
            self.die(loss, now);
            // Perhaps nobody waits for anything any more.
            again = true;
        }
        let turn = match read {
            Some(Asked::Ready(Ok(0))) => {
                self.input_ended(false);
                return self.ended(now).map(|()| Action::Done);
            }
            Some(Asked::Ready(Ok(n))) => {
                self.silence_ruled_out = true;
                if let Err(error) = self.received(&buf[..n], now) {
                    // What failed first is what the exchanges are told, and
                    // the other can be from a hook of a forward proxy.
                    self.bin.keep(error.clone());
                    self.cycle.fault = true;
                    return Err(self.recovery.reason(error));
                }
                again = true;
                ReadTurn::Bytes
            }
            // The transport of a connector may say so.
            Some(Asked::Ready(Err(e))) if was_interrupted(&e) => {
                discard(e);
                again = true;
                ReadTurn::Interrupted
            }
            Some(Asked::PutOff) => ReadTurn::PutOff,
            Some(Asked::Ready(Err(e))) => {
                if is_reset(&e) {
                    self.input_ended(true);
                }
                let error = Error::broken(self.security.tls_peer(), true, e);
                self.bin.keep(error.clone());
                // A failed write came of the end that the alert explains.
                let reason = self.recovery.reason(error);
                self.recovery = Recovery::Broken;
                return Err(reason);
            }
            // After a failed write too. The transport wakes the pump if an answer comes, and
            // the alarm if none does.
            Some(Asked::Nothing) => ReadTurn::Clear,
            // The caller has to read first, which wakes the pump.
            None => ReadTurn::Held,
        };
        // A caller can send again as soon as it has its answer, and more
        // than that answer may have arrived: a read takes no more than
        // there is room for. On a wire that is used in turns those bytes
        // would pass for the answer to the next request. So that begins
        // only when a read has found nothing. Once a write has failed nothing begins, and
        // who waits is told so.
        let clear = self.wire.serial().is_none()
            || turn == ReadTurn::Clear
            || self.recovery.loss().is_some();
        round.turn = turn;
        round.again = again;
        if clear {
            return Ok(Action::Source(round, Source::Prepare));
        }
        Ok(self.after_admission(round))
    }

    pub(super) fn prepared(
        &mut self,
        mut round: Round,
        (ready, waits): (Ready, Deadline),
        now: Reading,
    ) -> Action {
        round.again |= self.begin_next(now, ready);
        round.next = round.next.earlier(waits).expect("one session clock");
        self.after_admission(round)
    }

    fn after_admission(&self, round: Round) -> Action {
        // An answer already waiting may make an upload needless. A transport
        // that never gives a definite answer cannot defer uploads forever.
        if self.recovery.loss().is_none()
            && (!round.turn.uncertain() || self.cycle.unjudged >= PUMP_STEPS_PER_POLL)
        {
            return Action::Source(round, Source::Upload);
        }
        self.uploaded(round, false)
    }

    pub(super) fn uploaded(&self, mut round: Round, changed: bool) -> Action {
        round.again |= changed;
        if self.recovery.loss().is_none() && !self.wire.output().is_empty() {
            return Action::Source(round, Source::BeforeWrite);
        }
        self.after_write(round)
    }

    pub(super) fn approved(&mut self, round: Round, now: Reading) -> Action {
        // The caller's reader and the hook can take their time.
        if self.withdrawn(now) {
            return Action::Again;
        }
        self.offered = true;
        Action::Write(round)
    }

    fn after_write(&self, round: Round) -> Action {
        if self.cycle.flush && self.recovery.loss().is_none() && self.wire.output().is_empty() {
            Action::Flush(round)
        } else {
            Action::Judge(round)
        }
    }
    pub(super) fn write_result(
        &mut self,
        mut round: Round,
        result: Poll<io::Result<usize>>,
        now: Reading,
    ) -> Action {
        match self.wrote(result, now) {
            Poll::Ready(Offer::Failed) => return Action::Again,
            Poll::Ready(Offer::Taken) => {
                self.cycle.flush = true;
                round.again = true;
            }
            Poll::Ready(Offer::Interrupted) => round.again = true,
            Poll::Pending => {}
        }
        self.after_write(round)
    }
    pub(super) fn flush_result(
        &mut self,
        mut round: Round,
        result: Poll<io::Result<()>>,
        now: Reading,
    ) -> Action {
        match self.flushed(result, now) {
            Poll::Ready(Offer::Failed) => return Action::Again,
            Poll::Ready(Offer::Taken) => {
                self.cycle.flush = false;
                round.again = true;
            }
            Poll::Ready(Offer::Interrupted) => round.again = true,
            Poll::Pending => {}
        }
        Action::Judge(round)
    }
    pub(super) fn verdict(&mut self, round: &Round, _now: Reading) -> Result<Action> {
        let Round {
            begun,
            turn,
            next,
            again,
        } = *round;
        // Count across polls so a transport yielding every read cannot defer limits forever.
        if self.cycle.unjudged < PUMP_STEPS_PER_POLL {
            if again {
                return Ok(Action::Again);
            }
            if turn == ReadTurn::PutOff {
                return Ok(Action::Wait(Deadline::Never));
            }
        }
        self.cycle.unjudged = 0;
        let verdict = self
            .judge(PollInterval {
                asked: begun,
                #[cfg(feature = "h2")]
                now: _now,
            })
            .inspect_err(|_| self.cycle.fault = true)?;
        if again || verdict.acted {
            return Ok(Action::Again);
        }
        Ok(Action::Wait(
            next.earlier(verdict.next).expect("one session clock"),
        ))
    }
}

impl<E: Engine> Session<E> {
    pub(super) fn finish(
        &mut self,
        line: &mut Line,
        bin: &Bin,
        result: &Result<()>,
    ) -> shutdown::Shutdown {
        // It can be from a hook of a forward proxy.
        bin.keep(result.clone());
        // The last frames can have ended in a failure.
        self.update_capacity();
        let ending = result.as_ref().err().map(|error| Ending {
            failure: error.diagnostic(),
            refusal: self.refusal(error),
            explained: error.is_peer_alert(),
        });
        self.forget();
        line.close(ending);
        // `farewell` still writes, but nothing of a request that had not begun.
        self.settle();
        for x in std::mem::take(&mut self.active).into_values() {
            // One reader that panics as it goes must not cost the next its answer.
            x.job.delivery.finish(None, result.clone());
            bin.keep((x.upload, x.job.req));
        }
        // Everybody has an answer, so what follows holds up nobody but who waits for the
        // slot. A transport that has failed is just dropped.
        if !matches!(self.recovery, Recovery::Open) {
            shutdown::Shutdown::Skip
        } else if self.cycle.fault
            && let Err(error) = result
            && self.wire.farewell(error)
        {
            shutdown::Shutdown::Farewell {
                bytes: FAREWELL_BYTES,
            }
        } else {
            shutdown::Shutdown::Close {
                hurry: self.wire.serial().is_some_and(|(_, wire)| wire.let_go()),
            }
        }
    }
}
