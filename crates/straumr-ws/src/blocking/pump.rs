use super::*;
use crate::driver::port::{Input, Port};
use crate::driver::{HandBack, Output};
use port::Blocking;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

impl<S: BoundedIo> WebSocket<S> {
    pub(super) fn pump<T>(
        &mut self,
        turn: &mut Attempts<true>,
        step: impl FnMut(&mut Session, Moment, &mut Attempts<true>) -> Suspension<T>,
    ) -> Result<T, Error> {
        self.pump_to_the_end(turn, step, |_, _| Err(io::ErrorKind::Unsupported.into()))
    }

    /// If the stream or the clock panics, nobody knows how much of the output is out, so the
    /// connection is over before the panic goes on.
    pub(super) fn pump_to_the_end<T>(
        &mut self,
        turn: &mut Attempts<true>,
        step: impl FnMut(&mut Session, Moment, &mut Attempts<true>) -> Suspension<T>,
        end: impl FnMut(&mut S, Goodbye) -> io::Result<()>,
    ) -> Result<T, Error> {
        let call = AssertUnwindSafe(|| self.drive(turn, step, end));
        // panic: goes on once the connection has ended.
        catch_unwind(call).unwrap_or_else(|panic| {
            self.driver.abort(crate::driver::DriverAborted::Call);
            // panic: the caller owns the stream and the clock.
            resume_unwind(panic)
        })
    }

    fn drive<T>(
        &mut self,
        turn: &mut Attempts<true>,
        mut step: impl FnMut(&mut Session, Moment, &mut Attempts<true>) -> Suspension<T>,
        mut end: impl FnMut(&mut S, Goodbye) -> io::Result<()>,
    ) -> Result<T, Error> {
        let mut calls = Operations::default();
        loop {
            let now = self.elapsed();
            turn.set_bounded(self.stream.bounded());
            match Step::from(step(&mut self.driver, now, turn)) {
                Step::Done(result) => return result,
                Step::Need(Request::Output(op, limit)) => {
                    let limit = self.bound(limit);
                    let result = Blocking {
                        stream: &mut self.stream,
                        calls: &mut calls,
                        end: &mut end,
                        discard: S::read,
                    }
                    .output(limit, op, self.driver.phase.conn.output())
                    .map_err(|e| turn.interrupted(op.operation(), e))?;
                    self.driver.output(self.elapsed(), turn, now, op, result);
                }
                Step::Need(Request::Read(plan, limit)) => {
                    let result = self.take_in(turn, &mut calls, self.bound(limit), plan)?;
                    self.driver.read(self.elapsed(), turn, plan, result);
                }
                Step::Need(Request::Shutdown(goodbye, limit)) => {
                    let limit = self.bound(limit);
                    let outcome = Blocking {
                        stream: &mut self.stream,
                        calls: &mut calls,
                        end: &mut end,
                        discard: S::read,
                    }
                    .end(limit, goodbye)
                    .map_err(|e| turn.interrupted(crate::transport::IoOperation::Shutdown, e))?;
                    turn.ended(outcome);
                }
                Step::Need(Request::Exchange(no_room, limit)) => {
                    self.exchange(&mut calls, turn, no_room, self.bound(limit))?;
                }
                Step::Need(Request::Wait(_)) => {
                    return Err(
                        turn.interrupted(crate::transport::IoOperation::Read, HandBack::deferred())
                    );
                }
            }
        }
    }

    fn take_in(
        &mut self,
        turn: &mut Attempts<true>,
        calls: &mut Operations,
        limit: Option<Bound>,
        plan: ReadPlan,
    ) -> Result<ReadFeedback, Error> {
        let discard = matches!(plan, ReadPlan::Discard);
        let input = if discard {
            Input::Discard
        } else if !self.stream.bounded() {
            Input::Plain
        } else if self.driver.phase.conn.write_failure().is_some() {
            Input::Past
        } else {
            Input::Watch
        };
        let mut scratch = [0; crate::tuning::STACK_READ];
        let buf = if discard {
            &mut scratch[..]
        } else {
            self.driver.phase.conn.read_buf()
        };
        if buf.is_empty() {
            return Ok(ReadFeedback::NoRoom);
        }
        let size = plan.max().unwrap_or(buf.len()).min(buf.len());
        let heard = Blocking {
            stream: &mut self.stream,
            calls,
            end: no_end::<S>,
            discard: S::read,
        }
        .read(limit, input, &mut buf[..size]);
        if !discard {
            match heard.read {
                Ok(ReadFeedback::Bytes(n)) => {
                    let now = self.elapsed();
                    if let Err(e) = self.driver.phase.conn.at(now).commit(n) {
                        return Ok(ReadFeedback::Failed(io::Error::other(e).into()));
                    }
                }
                Ok(ReadFeedback::Timeout(_) | ReadFeedback::Due(_)) | Err(_) => {
                    self.driver.phase.conn.release_buffers();
                }
                _ => {}
            }
        }
        if let Some(loss) = heard.loss {
            self.driver.lost(self.elapsed(), turn, loss.into_io());
        }
        heard
            .read
            .map_err(|e| turn.interrupted(crate::transport::IoOperation::Read, e))
    }

    fn exchange(
        &mut self,
        calls: &mut Operations,
        turn: &mut Attempts<true>,
        no_room: straumr_base::IoCause,
        limit: Option<Bound>,
    ) -> Result<(), Error> {
        let ended = calls
            .read
            .within(limit.clone(), || {
                exchange(&no_room, |look| self.both_ways(turn, look))
            })
            .unwrap_or_else(|error| Exchanged::Failed(io::Error::from(error).into()));
        let result = match ended {
            Exchanged::Done(Ok(None)) => {
                turn.unblocked();
                return Ok(());
            }
            Exchanged::Done(Ok(Some(read))) => read,
            Exchanged::Done(Err(e)) => return Err(e),
            Exchanged::Deferred => {
                return Err(
                    turn.interrupted(crate::transport::IoOperation::Read, HandBack::deferred())
                );
            }
            Exchanged::NotNow(e) => ReadFeedback::blocked(Err(e), &mut calls.read)
                .map_err(|e| turn.interrupted(crate::transport::IoOperation::Read, e))?,
            // The wait has failed, so its error is no answer of a read, whatever it says.
            Exchanged::Failed(e) => ReadFeedback::Failed(e),
            Exchanged::Unable => {
                let op = self.driver.output_request();
                let read = self.take_in(turn, calls, limit, ReadPlan::Frame)?;
                if !matches!(read, ReadFeedback::Due(_)) {
                    turn.blocked(op, no_room);
                }
                self.driver
                    .read(self.elapsed(), turn, ReadPlan::Frame, read);
                return Ok(());
            }
        };
        turn.exchanged(no_room);
        self.driver
            .read(self.elapsed(), turn, ReadPlan::Frame, result);
        Ok(())
    }

    // These probes inherit the exchange's nonblocking scope and retry budget.
    pub(super) fn both_ways(
        &mut self,
        turn: &mut Attempts<true>,
        look: straumr_host::stream::Look,
    ) -> Next<Result<Option<ReadFeedback>, Error>> {
        let now = self.elapsed();
        let Some(op) = self.driver.offer(now) else {
            return Next::Done(Ok(None));
        };
        let mut moved = false;
        let mut interrupted = false;
        let mut calls = Operations::default();
        if look == straumr_host::stream::Look::BothWays {
            let result = Blocking {
                stream: &mut self.stream,
                calls: &mut calls,
                end: no_end::<S>,
                discard: S::read,
            }
            .output(None, op, self.driver.phase.conn.output());
            let result = match result {
                Ok(value) => value,
                Err(e) => return Next::Done(Err(turn.interrupted(op.operation(), e))),
            };
            interrupted = matches!(result, Output::Interrupted);
            moved = matches!(result, Output::Done(_) | Output::Failed(_));
            let done = self.elapsed();
            self.driver.output(done, turn, now, op, result);
            if self.driver.offer(done).is_none() {
                return Next::Done(Ok(None));
            }
        }
        let read = match self.take_in(turn, &mut calls, None, ReadPlan::Frame) {
            Ok(read) => read,
            Err(e) => return Next::Done(Err(e)),
        };
        match read {
            ReadFeedback::Timeout(_) | ReadFeedback::News(_)
                if self.driver.phase.conn.write_failure().is_some() =>
            {
                Next::Done(Ok(None))
            }
            ReadFeedback::Timeout(_) if interrupted => Next::Interrupted,
            ReadFeedback::Timeout(_) if moved => Next::Again,
            ReadFeedback::Timeout(_) => Next::Blocked,
            ReadFeedback::Interrupted => {
                let now = self.elapsed();
                self.driver.read(now, turn, ReadPlan::Frame, read);
                if self.driver.offer(now).is_some() {
                    Next::Interrupted
                } else {
                    Next::Done(Ok(None))
                }
            }
            _ => Next::Done(Ok(Some(read))),
        }
    }
}
pub(super) fn no_end<S>(_: &mut S, _: Goodbye) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
