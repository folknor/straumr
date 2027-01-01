use super::*;

impl<S> Core<S> {
    pub(super) fn abort(&mut self, cause: crate::driver::DriverAborted) -> Option<Timer> {
        if self.panicked.is_some() {
            return None;
        }
        self.driver.abort(cause);
        self.panicked = Some(cause);
        self.wanted = [None; 2];
        self.timer.take()
    }

    pub(super) fn apply_change(&mut self, wakers: &Wakers) {
        if let Some((rules, now)) = wakers.take_change() {
            self.driver.phase.conn.set_keepalive(rules, now);
        }
    }

    // The clock or the transport may itself have changed the rules. Apply
    // them before a quiet read or a failed write can start or end a timer.
    pub(super) fn observe(&mut self, turn: &Turn<'_, '_>) -> Moment {
        if turn.active().is_pending() {
            return Moment::ZERO;
        }
        let now = self.session_time();
        if turn.split {
            self.apply_change(turn.wakers);
        }
        now
    }

    pub(super) fn enqueue(&mut self, item: &Message, turn: &Turn<'_, '_>) -> Result<(), Error> {
        let now = self.observe(turn);
        self.driver.sendable(now)?;
        self.driver.phase.conn.send(item).map_err(Error::from)
    }

    pub(super) fn session_time(&self) -> Moment {
        if self.panicked.is_some() {
            // Nothing depends on the time any more.
            return Moment::ZERO;
        }
        self.start
            .elapsed(straumr_base::time::now(self.clock.as_ref()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Core<S> {
    fn pump<T>(
        &mut self,
        turn: &mut Turn<'_, '_>,
        mut step: impl FnMut(&mut Session, Moment, &mut Attempts) -> Suspension<T>,
    ) -> Poll<Result<T, Error>> {
        let mut attempts = Attempts::polled();
        loop {
            let now = self.observe(turn);
            ready!(turn.active());
            match Step::from(step(&mut self.driver, now, &mut attempts)) {
                Step::Done(result) => return Poll::Ready(result),
                Step::Need(Request::Output(op, _)) => {
                    ready!(turn.spend());
                    let result = PolledPort {
                        stream: &mut TokioStream(&mut self.stream),
                        cx: turn.cx,
                    }
                    .output((), op, self.driver.phase.conn.output())
                    .unwrap_or_else(|HandBack(e, _)| Output::Failed(e));
                    let done = if matches!(result, Output::Pending) {
                        if turn.split {
                            self.apply_change(turn.wakers);
                        }
                        now
                    } else {
                        turn.wrote(&self.driver);
                        self.observe(turn)
                    };
                    self.driver.output(done, &mut attempts, now, op, result);
                }
                Step::Need(Request::Read(plan, _)) => {
                    let result = self.poll_fill(turn, &mut attempts, plan);
                    let now = self.observe(turn);
                    self.driver.read(now, &mut attempts, plan, result);
                }
                Step::Need(Request::Shutdown(goodbye, _)) => loop {
                    ready!(turn.spend());
                    let stream = &mut TokioStream(&mut self.stream);
                    let confirmation = goodbye.confirmation();
                    let step = self
                        .output_end
                        .poll_step(turn.cx, confirmation, |call, cx| match call {
                            EndCall::Shutdown => stream.end(cx),
                            EndCall::Flush => {
                                // One that only wakes its task has yet to say what is left.
                                let before = turn.wakers.take_fired();
                                let flushed = stream.flush(cx);
                                if turn.wakers.restore_fired(before) && flushed.is_pending() {
                                    straumr_host::stream::put_off();
                                }
                                flushed
                            }
                        });
                    // A flush that is due is another call, with a turn of its own.
                    if let ControlFlow::Break(done) = step {
                        ready!(turn.active());
                        attempts.ended(match done {
                            Poll::Ready(r) => Output::polled(r),
                            Poll::Pending => Output::Pending,
                        });
                        break;
                    }
                },
                Step::Need(Request::Exchange(e, _)) => {
                    return Poll::Ready(Err(Error::transport(
                        crate::transport::IoOperation::Write,
                        e.into_io(),
                    )));
                }
                Step::Need(Request::Wait(at)) => {
                    ready!(self.poll_sleep(at, turn));
                    attempts = Attempts::polled();
                }
            }
        }
    }

    fn poll_fill(
        &mut self,
        turn: &mut Turn<'_, '_>,
        attempts: &mut Attempts,
        plan: ReadPlan,
    ) -> ReadFeedback {
        if turn.spend().is_pending() {
            return ReadFeedback::Skipped;
        }
        let discard = matches!(plan, ReadPlan::Discard);
        let limit = plan.max().unwrap_or(usize::MAX);
        let conn = &mut self.driver.phase.conn;
        let (read, loss) = if !discard && conn.holds_input() {
            let buf = conn.read_buf();
            if buf.is_empty() {
                return ReadFeedback::NoRoom;
            }
            let size = limit.min(buf.len());
            let heard = turn.watch_read(&mut self.stream, Input::Watch, &mut buf[..size]);
            if let ReadFeedback::Bytes(n) = heard.0 {
                let now = self.observe(turn);
                self.driver
                    .phase
                    .conn
                    .at(now)
                    .commit(n)
                    .expect("checked read window");
            }
            heard
        } else {
            // No heap buffer for an idle poll.
            let size = STACK_READ.min(conn.limits().input_buffer()).min(limit);
            let mut stack = [0; STACK_READ];
            let input = if discard {
                Input::Discard
            } else {
                Input::Watch
            };
            let heard = turn.watch_read(&mut self.stream, input, &mut stack[..size]);
            if !discard && let ReadFeedback::Bytes(n) = heard.0 {
                let now = self.observe(turn);
                self.driver.phase.conn.at(now).feed_all(&stack[..n]);
            }
            heard
        };
        if let Some(loss) = loss {
            let now = self.observe(turn);
            self.driver.lost(now, attempts, loss.into_io());
        }
        read
    }

    pub(super) fn poll_recv(
        &mut self,
        turn: &mut Turn<'_, '_>,
    ) -> Poll<Option<Result<Message, Error>>> {
        self.poll_receive(turn, Session::message)
    }

    pub(super) fn poll_recv_into(
        &mut self,
        turn: &mut Turn<'_, '_>,
        into: &mut Vec<u8>,
    ) -> Poll<Option<Result<Received, Error>>> {
        self.poll_receive(turn, |pump, now, attempts| {
            pump.receive_into(now, attempts, into)
        })
    }

    fn poll_receive<T>(
        &mut self,
        turn: &mut Turn<'_, '_>,
        receive: impl FnMut(&mut Session, Moment, &mut Attempts) -> Suspension<T>,
    ) -> Poll<Option<Result<T, Error>>> {
        let result = self.pump(turn, receive);
        match result {
            Poll::Pending => {
                self.driver.phase.conn.release_buffers();
                Poll::Pending
            }
            Poll::Ready(Err(Error::Closed)) => Poll::Ready(None),
            Poll::Ready(result) => {
                // Try to send an automatic reply now. Neither backpressure
                // nor a failed write can take back a delivered message.
                if result.is_ok() {
                    drop(self.pump(turn, Session::drain));
                }
                Poll::Ready(Some(result))
            }
        }
    }

    /// Retry admission after each write. Sink readiness needs an empty
    /// queue, while feed can use room made by a partial write.
    pub(super) fn poll_admit(
        &mut self,
        item: Option<&Outgoing<'_>>,
        turn: &mut Turn<'_, '_>,
    ) -> Poll<Result<(), Error>> {
        self.pump(turn, |driver, now, attempts| {
            if let Err(e) = driver.sendable(now) {
                return Ok(Err(e));
            }
            let conn = &mut driver.phase.conn;
            if let Some(item) = item {
                match conn.send_ahead(item) {
                    Err(crate::engine::SendRefusal::Busy) => {}
                    result => return Ok(result.map_err(Error::from)),
                }
            } else if conn.buffered_output() == 0 {
                return Ok(Ok(()));
            }
            driver.drain(now, attempts)
        })
    }

    pub(super) fn poll_flush(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        let begun = *self.flushing.get_or_insert_with(|| self.driver.flushes());
        let flushed = self.pump(turn, |driver, now, attempts| {
            driver.flush_since(now, attempts, begun)
        });
        if flushed.is_ready() {
            self.flushing = None;
        }
        flushed
    }

    pub(super) fn poll_close(
        &mut self,
        turn: &mut Turn<'_, '_>,
        frame: crate::engine::CloseFrame<'_>,
    ) -> Poll<Result<(), Error>> {
        self.pump(turn, |driver, now, attempts| {
            driver.close(now, attempts, frame)
        })
    }

    pub(super) fn poll_finish(&mut self, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        self.pump(turn, Session::finish)
    }
}
