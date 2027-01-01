//! Handshake polling and verifier jobs.
use super::*;
use crate::model::TlsWorkerFailure;
use alloc::boxed::Box;
use straumr_base::{
    ambient::foreign,
    panics::{Contained, discard},
};

/// The share of a turn that one poll of a handshake may take: how many steps it has begun or gone
/// on with. Every poll has all of it, whatever the one before was waiting for.
///
/// It is atomic only for the future to be [`Send`], which has it and a reference to it.
#[derive(Default)]
pub(in crate::stream) struct Turn {
    steps: Shared<Steps>,
    writes: Shared<Writes>,
}

impl Turn {
    /// Polls all of `handshake`, which takes its steps from this.
    async fn poll_by_poll<T>(&self, handshake: impl Future<Output = T>) -> T {
        let mut handshake = core::pin::pin!(handshake);
        poll_fn(|cx| {
            self.steps.save(&Budget::default());
            self.writes.save(&Budget::default());
            handshake.as_mut().poll(cx)
        })
        .await
    }

    /// Asked in the poll that does the step, also if an earlier one had begun it. A peer or a
    /// signer that is always ready must not keep timers from running.
    fn step(&self, cx: &Context<'_>) -> Poll<()> {
        let mut steps = self.steps.load();
        if !steps.take() {
            straumr_base::time::repoll(cx.waker());
            return Poll::Pending;
        }
        self.steps.save(&steps);
        Poll::Ready(())
    }
}

/// Waits as a signer has it: a pause if it gives nothing to wait on, or for its
/// descriptor through the supplied wait. The default wait uses a worker.
async fn wait_for_signer<W: FnMut(Readiness) -> F, F: Future<Output = Result<(), Error>>>(
    schedule: Schedule<'_>,
    descriptors: &mut Descriptors<W, F>,
) -> Result<(), Error> {
    match schedule {
        Schedule::RetryAt(next, clock) => {
            let now = straumr_base::time::now(clock);
            let end = straumr_base::time::Deadline::At(next);
            let mut arm = straumr_base::time::Arm::new(clock, end, now)
                .ok_or(Error::Worker(TlsWorkerFailure::MissingDeadline))?;
            poll_fn(|cx| arm.poll(cx)).await;
            arm.retire();
            Ok(())
        }
        Schedule::Descriptor(readiness) => descriptors.wait(readiness).await,
    }
}

/// How to wait for the descriptor of a signer, and the wait that is under way. Both can be the
/// application's, and the transport is read in the same poll. So they run apart from that
/// poll, and a wait goes apart from it too: one that is put off says nothing of the input. What the
/// application owns in `wait` is contained by [`TlsStream::handshake_awaiting`].
struct Descriptors<W, F> {
    under_way: Option<Pin<Box<F>>>,
    wait: W,
}

impl<W: FnMut(Readiness) -> F, F: Future<Output = Result<(), Error>>> Descriptors<W, F> {
    fn new(wait: W) -> Self {
        Self {
            under_way: None,
            wait,
        }
    }

    async fn wait(&mut self, readiness: Readiness) -> Result<(), Error> {
        let future = foreign(|| Box::pin((self.wait)(readiness)));
        let under_way = self.under_way.insert(future);
        let done = poll_fn(|cx| foreign(|| under_way.as_mut().poll(cx))).await;
        discard(self.under_way.take());
        done
    }
}
impl<W, F> Drop for Descriptors<W, F> {
    fn drop(&mut self) {
        // Given up, since the peer has ended the handshake or nobody polls it any more.
        discard(self.under_way.take());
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
        // Even a current Tokio runtime can lack I/O support. Registering
        // a descriptor there panics. Callers with a reactor can supply its
        // wait explicitly, while the bounded crew works on every executor.
        Self::handshake_with::<W, _>(io, conn, clock, |r| wait_ready(r, straumr_host::SAMPLE)).await
    }
    /// With a wait of the application for the descriptor of the signer. What that owns goes apart from
    /// whatever is around, also if nobody ever polls this.
    pub(in crate::stream) fn handshake_awaiting<W: Wire<S>, F: Future<Output = io::Result<()>>>(
        io: S,
        conn: Connection,
        clock: &dyn Clock,
        wait: impl FnMut(Readiness) -> F,
    ) -> impl Future<Output = Result<Self, StreamError>> {
        let mut wait = Contained::new(wait);
        async move {
            let descriptor = move |ready| {
                let waiting = (*wait)(ready);
                async move {
                    waiting
                        .await
                        .map_err(|e| crate::tls::SignerFailure::new(e).into())
                }
            };
            Self::handshake_with::<W, _>(io, conn, clock, descriptor)
                .await
                .map_err(StreamError)
        }
    }
    pub(in crate::stream) async fn handshake_with<
        W: Wire<S>,
        F: Future<Output = Result<(), Error>>,
    >(
        io: S,
        conn: Connection,
        clock: &dyn Clock,
        wait: impl FnMut(Readiness) -> F,
    ) -> io::Result<Self> {
        let turn = Turn::default();
        let handshake = Self::start(io, conn).shake_hands_async::<W, F>(&turn, clock, wait);
        turn.poll_by_poll(handshake).await
    }

    async fn shake_hands_async<W: Wire<S>, F: Future<Output = Result<(), Error>>>(
        self,
        turn: &Turn,
        clock: &dyn Clock,
        descriptor: impl FnMut(Readiness) -> F,
    ) -> io::Result<Self> {
        let mut stream = self;
        let mut descriptors = Descriptors::new(descriptor);
        let mut shaking = Shaking::default();
        loop {
            let next = poll_fn(|cx| {
                ready!(turn.step(cx));
                let mut port = Polled::<W>::new(cx);
                port.writes = turn.writes.load();
                let result = stream.shake(&mut port, &mut shaking);
                turn.writes.save(&port.writes);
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
                        &mut descriptors,
                    );
                    let signed;
                    (stream, signed) = stream
                        .await_signer_async::<W>(wait, turn, &mut shaking.storage)
                        .await?;
                    if let Err(error) = signed {
                        let failure = stream.conn.fail_locally(error);
                        return Err(at_once::<W, _>(|port| stream.unsigned(port, failure)).await);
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
        loop {
            let room = self.signer_room();
            // It has what the signer said from the first, also if the transport panics after that.
            let mut all = Shaking::news(None, None);
            poll_fn(|cx| {
                ready!(turn.step(cx));
                if all.signed.is_none()
                    && let Poll::Ready(result) = wait.as_mut().poll(cx)
                {
                    all.signed = Some(result);
                }
                if room > 0 {
                    storage.resize(room, 0);
                    match W::read(&mut self.io, cx, storage) {
                        Poll::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                            straumr_base::panics::discard(e);
                            straumr_base::time::repoll(cx.waker());
                        }
                        Poll::Ready(result) => {
                            all.peer = Some(result);
                            return Poll::Ready(());
                        }
                        Poll::Pending => {}
                    }
                }
                if all.signed.is_some() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            for news in all {
                let result = match news {
                    drive::News::Peer(result) => result.and_then(|n| {
                        straumr_base::Transfer::Read
                            .check(room, n)
                            .map_err(io::Error::from)
                    }),
                    drive::News::Signer(result) => return Ok((self, result)),
                };
                match result {
                    Ok(n) => storage.truncate(n),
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
                    result = Err(self.conn.fail_locally(error));
                }
            }
        } else {
            (*storage, result) = input.complete(&mut self.conn);
        }
        at_once::<W, _>(|port| self.told(port, result)).await?;
        Ok(self)
    }
}
