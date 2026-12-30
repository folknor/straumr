//! Handshake polling and verifier jobs.
use super::*;
use straumr_diagnostics::TlsWorkerFailure;

/// The share of a turn that one poll of a handshake may take: how many steps it has begun or gone
/// on with. Every poll has all of it, whatever the one before was waiting for.
///
/// It is atomic only for the future to be [`Send`], which has it and a reference to it.
#[derive(Default)]
pub(in crate::stream) struct Turn {
    steps: AtomicUsize,
    writes: AtomicUsize,
}

impl Turn {
    /// Polls all of `handshake`, which takes its steps from this.
    async fn poll_by_poll<T>(&self, handshake: impl Future<Output = T>) -> T {
        let mut handshake = core::pin::pin!(handshake);
        poll_fn(|cx| {
            self.steps.store(0, Ordering::Relaxed);
            self.writes.store(0, Ordering::Relaxed);
            handshake.as_mut().poll(cx)
        })
        .await
    }

    /// Asked in the poll that does the step, also if an earlier one had begun it. A peer or a
    /// signer that is always ready must not keep timers from running.
    fn step(&self, cx: &Context<'_>) -> Poll<()> {
        let taken = self.steps.load(Ordering::Relaxed);
        if taken == crate::tls::limits::scheduling::STEPS {
            straumr_time::repoll(cx.waker());
            return Poll::Pending;
        }
        self.steps.store(taken + 1, Ordering::Relaxed);
        Poll::Ready(())
    }
}

/// Waits as a signer has it: a pause if it gives nothing to wait on, or for its
/// descriptor, which takes a thread for as long.
async fn wait_for_signer(schedule: Schedule, clock: &dyn Clock) -> Result<(), Error> {
    match schedule {
        Schedule::RetryAt(next) => {
            let end = straumr_time::Deadline::At(next);
            let mut arm = straumr_time::Arm::new(clock, end, straumr_time::now(clock))
                .ok_or(Error::Worker(TlsWorkerFailure::MissingDeadline))?;
            poll_fn(|cx| arm.poll(cx)).await;
            arm.retire();
            Ok(())
        }
        Schedule::Descriptor(readiness) => wait_ready(readiness, straumr_time::SAMPLE).await,
    }
}

/// Does `work` within the poll that runs, once. That input which is there at once gets to the
/// engine without a clone of the task's waker is only thrift. Nobody relies on it, so no test holds
/// it: a clone is what every waker is made for, and whoever waits makes one.
async fn at_once<W, T>(work: impl FnOnce(&mut Polled<'_, '_, W>) -> T) -> T {
    let mut work = Some(work);
    poll_fn(|cx| match work.take() {
        Some(work) => Poll::Ready(work(&mut Polled::new(cx))),
        // Nobody polls a future again that is done.
        None => Poll::Pending,
    })
    .await
}

impl<S> TlsStream<S> {
    /// The handshake, whether or not the verifier may run on the executor.
    ///
    /// Dropping the future drops the stream, and with it an operation of the signer. A
    /// session that is on a thread for a verifier that blocks goes once the check ends.
    pub(in crate::stream) async fn handshake<W: Wire<S>>(
        io: S,
        conn: Connection,
    ) -> io::Result<Self> {
        Self::handshake_on::<W>(io, conn, &SystemClock).await
    }
    pub(super) async fn handshake_on<W: Wire<S>>(
        io: S,
        conn: Connection,
        clock: &dyn Clock,
    ) -> io::Result<Self> {
        let turn = Turn::default();
        let handshake = Self::start(io, conn).shake_hands_async::<W>(&turn, clock);
        turn.poll_by_poll(handshake).await
    }

    async fn shake_hands_async<W: Wire<S>>(
        self,
        turn: &Turn,
        clock: &dyn Clock,
    ) -> io::Result<Self> {
        let mut stream = self;

        let mut shaking = Shaking::default();
        loop {
            let next = poll_fn(|cx| {
                ready!(turn.step(cx));
                let mut port = Polled::<W>::new(cx);
                port.writes = turn.writes.load(Ordering::Relaxed);
                let result = stream.shake(&mut port, &mut shaking);
                turn.writes.store(port.writes, Ordering::Relaxed);
                settle(result)
            });
            match next.await {
                Ok(Next::Done) => return Ok(stream),
                Ok(Next::Again) => {}
                Ok(Next::Input(input)) => {
                    stream = stream
                        .take_in_async::<W>(input, &mut shaking.storage)
                        .await?;
                }
                Ok(Next::Signer(readiness)) => {
                    let wait = wait_for_signer(
                        Schedule::new(readiness, &mut shaking.backoff, clock),
                        clock,
                    );
                    let signed;
                    (stream, signed) = stream
                        .await_signer_async::<W>(wait, turn, &mut shaking.storage)
                        .await?;
                    if let Err(error) = signed {
                        stream.conn.abort_with_alert(error.alert());
                        return Err(at_once::<W, _>(|port| {
                            stream.unsigned(port, StreamStop::send(error))
                        })
                        .await);
                    }
                }
                Err(error) => return Err(stream.never_opened(error)),
            }
        }
    }

    /// Waits until the signer can go on, or for the error of not being able to. Fails
    /// if the handshake is over first, since the peer is listened to meanwhile.
    ///
    /// Both get a turn: whatever was read is taken in before the signer goes on, and one that
    /// can go on waits for no second read, nor for one that was interrupted. That is why this
    /// reads without a [`Port`]. The wait stays the same across any input. The one
    /// before would keep its thread for the rest of a slice beside a new one.
    pub(in crate::stream) async fn await_signer_async<W: Wire<S>>(
        mut self,
        wait: impl Future<Output = Result<(), Error>>,
        turn: &Turn,
        storage: &mut Vec<u8>,
    ) -> io::Result<(Self, Result<(), Error>)> {
        let mut wait = core::pin::pin!(wait);
        let mut signed = None;
        loop {
            let room = self.signer_room();
            let read = poll_fn(|cx| {
                ready!(turn.step(cx));
                if signed.is_none()
                    && let Poll::Ready(result) = wait.as_mut().poll(cx)
                {
                    signed = Some(result);
                }
                if room > 0 {
                    storage.resize(room, 0);
                    match W::read(&mut self.io, cx, storage) {
                        Poll::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                            straumr_base::panics::discard(e);
                            straumr_time::repoll(cx.waker());
                        }
                        Poll::Ready(result) => return Poll::Ready(Some(result)),
                        Poll::Pending => {}
                    }
                }
                if signed.is_some() {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                }
            })
            .await;
            for news in Shaking::news(read, signed.take()) {
                let result = match news {
                    drive::News::Peer(result) => result,
                    drive::News::Signer(result) => return Ok((self, result)),
                };
                match result {
                    Ok(n) => storage.truncate(straumr_base::Transfer::SignerInput.check(room, n)?),
                    Err(error) => {
                        let error = self.not_heard(error);
                        return Err(self.never_opened(error));
                    }
                }
                self = self
                    .take_in_async::<W>(Accepted::new(core::mem::take(storage)), storage)
                    .await?;
            }
        }
    }

    /// Gives the engine what was read, on a thread of its own if its verifier blocks. The
    /// session goes there and comes back. Once it is complete nobody is verified any more.
    ///
    /// Without a thread, or a place among the checks, the peer cannot be verified, whoever
    /// it is. The session is still here then, and tells it so.
    async fn take_in_async<W: Wire<S>>(
        mut self,
        input: Accepted<Vec<u8>>,
        storage: &mut Vec<u8>,
    ) -> io::Result<Self> {
        struct Completed {
            conn: Connection,
            storage: Vec<u8>,
            result: FeedResult,
        }
        let result;
        if matches!(input, Accepted::Data(_))
            && self.conn.verifier_blocks()
            && !self.conn.is_handshake_complete()
        {
            match Reserved::for_a_check() {
                Ok(thread) => {
                    let mut conn = self.conn;
                    let done = thread
                        .run(move || {
                            let (storage, result) = input.complete(&mut conn);
                            Completed {
                                conn,
                                storage,
                                result,
                            }
                        })
                        .await
                        .map_err(Error::into_io)?;
                    self.conn = done.conn;
                    *storage = done.storage;
                    result = done.result;
                }
                Err(error) => {
                    self.conn.abort_with_alert(error.alert());
                    result = Err(StreamStop::send(error));
                }
            }
        } else {
            (*storage, result) = input.complete(&mut self.conn);
        }
        at_once::<W, _>(|port| self.told(port, result)).await?;
        Ok(self)
    }
}
