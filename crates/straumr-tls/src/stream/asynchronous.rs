//! One asynchronous TLS driver for both trait families, over the rules in
//! [`drive`](super::drive). It is written once against [`Wire`], and tokio's and futures-io's
//! traits are thin shells over it, so a stream built over a tokio transport implements
//! tokio's traits and one over a futures-io transport implements those.
use super::crew::{Reserved, wait_ready};
use super::drive::{AsyncReadMode, Next, Port, Search, Shaking, Stop};
use super::signing::Schedule;
use super::*;
use core::{
    future::poll_fn,
    marker::PhantomData,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker, ready},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    task::Wake,
};
use straumr_base::{
    nothing_locked,
    panics::{contain, discard, run_both},
};
use straumr_time::{Asked, Clock, SystemClock, apart, ask, put_off};

/// How the driver reaches a transport of type `S`.
pub(super) trait Wire<S> {
    fn read(io: &mut S, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    fn write(io: &mut S, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    fn flush(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn close(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

#[cfg(feature = "tokio")]
pub(super) enum Tokio {}
#[cfg(feature = "tokio")]
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Wire<S> for Tokio {
    fn read(io: &mut S, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = tokio::io::ReadBuf::new(buf);
        ready!(Pin::new(io).poll_read(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
    fn write(io: &mut S, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(io).poll_write(cx, buf)
    }
    fn flush(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(io).poll_flush(cx)
    }
    fn close(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(io).poll_shutdown(cx)
    }
}

#[cfg(feature = "futures-io")]
pub(super) enum Futures {}
#[cfg(feature = "futures-io")]
impl<S: futures_io::AsyncRead + futures_io::AsyncWrite + Unpin> Wire<S> for Futures {
    fn read(io: &mut S, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(io).poll_read(cx, buf)
    }
    fn write(io: &mut S, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(io).poll_write(cx, buf)
    }
    fn flush(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(io).poll_flush(cx)
    }
    fn close(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(io).poll_close(cx)
    }
}

/// How often calls of the transport in one direction are made again at once within a poll,
/// because they were interrupted. That says nothing: neither that something moved nor that
/// there is nothing to read or no room. So it is asked again, but a transport that is
/// interrupted every time must not keep timers from running.
struct Again(usize);

impl Default for Again {
    fn default() -> Self {
        Self(crate::tls::limits::scheduling::RETRIES)
    }
}

impl Again {
    /// Whether to make the call again now.
    fn now(&mut self) -> bool {
        let left = self.0 > 0;
        self.0 = self.0.saturating_sub(1);
        left
    }
}

/// Why a poll ends without an answer.
pub(super) enum Halt {
    /// The transport has nothing now, and wakes the task. A reader is told this of its output
    /// whatever became of that.
    Nothing,
    /// It has not said, and the task was woken to look again in its next poll. Whoever returns
    /// `Pending` for this says so, for a caller that [asks](ask).
    PutOff,
}

/// A transport for one poll.
struct Polled<'a, 'cx, W> {
    cx: &'a mut Context<'cx>,
    /// Whether this is a reader of an open stream. All that its caller can ask about is the
    /// input, so nothing is passed on of what the output says.
    reader: bool,
    /// Of the other side, if that waits. A transport remembers one waker for its output, so it
    /// is given one for both.
    other: Option<&'a Waker>,
    both: Option<Waker>,
    writing: Again,
    /// Apart from the one for output, so that a transport which is interrupted there all the
    /// time does not keep a read from looking for input.
    reading: Again,
    reads: usize,
    writes: usize,
    /// Something that the stream owed was sent or flushed.
    moved: bool,
    /// What is sent now is one side's business.
    alone: bool,
    last_words: bool,
    wire: PhantomData<W>,
}

impl<'a, 'cx, W> Polled<'a, 'cx, W> {
    fn new(cx: &'a mut Context<'cx>) -> Self {
        Self {
            cx,
            reader: false,
            other: None,
            both: None,
            writing: Again::default(),
            reading: Again::default(),
            reads: 0,
            writes: 0,
            moved: false,
            alone: false,
            last_words: false,
            wire: PhantomData,
        }
    }

    /// From here on the other side has no part in the output, and hears nothing of it.
    fn alone(&mut self) {
        self.alone = true;
        (self.other, self.both) = (None, None);
    }

    /// Calls the transport for its output.
    fn output<T>(
        &mut self,
        mut call: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Result<T, Stop<Halt>> {
        if self.both.is_none()
            && let Some(other) = self.other
            && !other.will_wake(self.cx.waker())
        {
            self.both = Some(Both::of(other, self.cx.waker()));
        }
        loop {
            let both = self.both.as_ref();
            let mut call = |cx: &mut Context<'_>| match both {
                Some(both) => call(&mut Context::from_waker(both)),
                None => call(cx),
            };
            // It is this task that asks. The other one is only to hear from the transport.
            let result = if !self.reader {
                call(self.cx)
            } else if let Asked::Ready(result) = ask(self.cx, call) {
                Poll::Ready(result)
            } else {
                Poll::Pending
            };
            match result {
                Poll::Ready(Ok(done)) => {
                    self.moved |= !self.alone;
                    return Ok(done);
                }
                Poll::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                    straumr_time::discard_foreign(e);
                    let again = &mut self.writing;
                    if again.now() {
                        continue;
                    }
                    if !self.last_words {
                        straumr_time::repoll(both.unwrap_or(self.cx.waker()));
                    }
                    return Err(Stop::Later(if self.reader {
                        Halt::Nothing
                    } else {
                        Halt::PutOff
                    }));
                }
                Poll::Ready(Err(e)) => return Err(e.into()),
                // Unless this is a reader, a mark of the transport's own passes on by itself.
                Poll::Pending => return Err(Stop::Later(Halt::Nothing)),
            }
        }
    }

    fn come_again(&self) -> Halt {
        straumr_time::repoll(self.cx.waker());
        Halt::PutOff
    }
}

impl<S, W: Wire<S>> Port<S> for Polled<'_, '_, W> {
    type Halt = Halt;
    const BLOCKS: bool = false;
    type ReadMode = AsyncReadMode;

    fn read(&mut self, io: &mut S, buf: &mut [u8]) -> Result<usize, Stop<Halt>> {
        loop {
            match ask(self.cx, |cx| W::read(io, cx, buf)) {
                Asked::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                    straumr_time::discard_foreign(e);
                    let again = &mut self.reading;
                    if !again.now() {
                        return Err(Stop::Later(self.come_again()));
                    }
                }
                Asked::Ready(result) => return result.map_err(Stop::Failed),
                Asked::Nothing => return Err(Stop::Later(Halt::Nothing)),
                Asked::PutOff => return Err(Stop::Later(Halt::PutOff)),
            }
        }
    }
    fn write(&mut self, io: &mut S, buf: &[u8]) -> Result<usize, Stop<Halt>> {
        if self.writes >= crate::tls::limits::scheduling::WRITES {
            if !self.last_words {
                straumr_time::repoll(self.both.as_ref().unwrap_or(self.cx.waker()));
            }
            return Err(Stop::Later(if self.reader {
                Halt::Nothing
            } else {
                Halt::PutOff
            }));
        }
        let n = self.output(|cx| W::write(io, cx, buf))?;
        self.writes += 1;
        Ok(n)
    }
    fn flush(&mut self, io: &mut S) -> Result<(), Stop<Halt>> {
        self.output(|cx| W::flush(io, cx))
    }

    // No poll waits.
    fn no_room(&mut self, _: Halt) {}
    fn may_wait(&mut self) {}

    fn turn(&mut self) -> Result<(), Halt> {
        if self.reads == crate::tls::limits::scheduling::READS {
            return Err(self.come_again());
        }
        self.reads += 1;
        Ok(())
    }

    fn news_of_loss(&self) -> Option<Halt> {
        None
    }

    fn look_again(&mut self, halt: &Halt, search: &mut Search) -> Option<Halt> {
        match halt {
            // There may be input, so this is no reason to report lost output. But the
            // search for the peer's last words has to end.
            Halt::PutOff => {
                search.unheard += 1;
                (search.unheard <= crate::tls::limits::scheduling::LOSS_POLLS)
                    .then_some(Halt::PutOff)
            }
            // A failed write can beat the reactor's notice of the peer's last input. Look
            // once more without waiting for a socket wake, once until input comes, so that
            // this ends. Even futures-io can have a Tokio socket underneath it.
            Halt::Nothing if !search.retried => {
                search.retried = true;
                #[cfg(feature = "tokio")]
                if core::pin::pin!(tokio::task::yield_now())
                    .poll(self.cx)
                    .is_pending()
                {
                    return Some(Halt::PutOff);
                }
                Some(self.come_again())
            }
            Halt::Nothing => None,
        }
    }

    fn last_words(&mut self) {
        self.alone();
        self.reader = false;
        self.writing = Again::default();
        self.last_words = true;
    }
}

/// The poll that has come to `result`.
fn settle<T>(result: Result<T, Stop<Halt>>) -> Poll<io::Result<T>> {
    match result {
        Ok(done) => Poll::Ready(Ok(done)),
        Err(Stop::Failed(error)) => Poll::Ready(Err(error)),
        Err(Stop::Later(halt)) => {
            if matches!(halt, Halt::PutOff) {
                put_off();
            }
            Poll::Pending
        }
    }
}

/// Who drives the stream. After a split the two are different tasks, and both
/// send: a read has answers to deliver.
#[derive(Clone, Copy)]
enum Side {
    Reader,
    Writer,
}

/// How far closing the transport has come.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ending {
    Open,
    /// It said that it was closed already. If it means lost output of its own
    /// by that, as TLS does, its flush says so too, and is asked from now on.
    Unsure,
    Closed,
}

/// Whoever got `Pending` last on each side. A transport remembers one waker
/// for its output, so the side that polled it before would sleep on.
///
/// The waker of a future that was dropped stays until the next poll of its
/// side ends. It costs a wake for nothing and hides nobody else's.
pub(super) type Waiters = [Option<Waiter>; 2];

pub(super) struct Waiter {
    task: Task,
    /// Output was in its way, or could not leave.
    output: bool,
}

/// The waker of a task, to keep. All that is done with one can run any code, which has no part in
/// the read that runs. A panic as it is woken or dropped is not for whoever happens to do that: a
/// transport can wake it in the middle of a call, and the connection would end for the panic of a
/// task that is long gone.
struct Task(Waker);
impl Task {
    /// A panic of the clone goes on.
    fn of(waker: &Waker) -> Self {
        apart(|| {
            nothing_locked();
            Self(waker.clone())
        })
    }
    fn waker(&self) -> &Waker {
        &self.0
    }
    /// It keeps the waker, as whoever wakes [`Both`] may do so again.
    fn notify(&self) {
        contain(|| straumr_time::repoll(self.waker()));
    }
}
impl Drop for Task {
    fn drop(&mut self) {
        let waker = core::mem::replace(&mut self.0, Waker::noop().clone());
        apart(|| discard(waker));
    }
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::Reader => Self::Writer,
            Self::Writer => Self::Reader,
        }
    }
}

/// The wakers of both sides in one. The transport can be the last that has this, and drop it as it
/// wakes it.
pub(super) struct Both([Task; 2]);
impl Both {
    pub(super) fn of(first: &Waker, second: &Waker) -> Waker {
        alloc::sync::Arc::new(Self([Task::of(first), Task::of(second)])).into()
    }
}
impl Wake for Both {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        self.0.iter().for_each(Task::notify);
    }
}

/// The share of a turn that one poll of a handshake may take: how many steps it has begun or gone
/// on with. Every poll has all of it, whatever the one before was waiting for.
///
/// It is atomic only for the future to be [`Send`], which has it and a reference to it.
#[derive(Default)]
pub(super) struct Turn {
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
async fn wait_for_signer(schedule: Schedule, clock: &dyn Clock) -> io::Result<()> {
    match schedule {
        Schedule::RetryAt(next) => {
            clock.sleep_until(next).await;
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
    pub(super) async fn handshake<W: Wire<S>>(io: S, conn: Connection) -> io::Result<Self> {
        Self::handshake_on::<W>(io, conn, &SystemClock).await
    }
    async fn handshake_on<W: Wire<S>>(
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
                        let error = stream.signer_lost(error);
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
    pub(super) async fn await_signer_async<W: Wire<S>>(
        mut self,
        wait: impl Future<Output = io::Result<()>>,
        turn: &Turn,
        storage: &mut Vec<u8>,
    ) -> io::Result<(Self, io::Result<()>)> {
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
                            straumr_time::discard_foreign(e);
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
                        .await?;
                    self.conn = done.conn;
                    *storage = done.storage;
                    result = done.result;
                }
                Err(unavailable) => {
                    self.conn
                        .abort_with_alert(crate::tls::AlertDescription::InternalError);
                    result = Err(StreamStop::send(Error::VerifierUnavailable(unavailable)));
                }
            }
        } else {
            (*storage, result) = input.complete(&mut self.conn);
        }
        at_once::<W, _>(|port| self.told(port, result)).await?;
        Ok(self)
    }

    /// Runs one poll of `side`, notes whether it waits, and wakes the other
    /// side if that would get another answer now than when it went to sleep.
    ///
    /// That wake comes in the middle of a poll, and so can those of the transport
    /// through [`Both`]. Whatever lock a splitter has around this poll is still held
    /// then, and nothing here can know when it goes. The documentation of the stream
    /// says what follows for splitters that block. A split of our own could wake after
    /// its lock, but only for those who use it instead of their runtime's.
    fn attend<W, T>(
        &mut self,
        cx: &mut Context<'_>,
        side: Side,
        poll: impl FnOnce(&mut Self, &mut Polled<'_, '_, W>) -> Result<T, Stop<Halt>>,
    ) -> Poll<io::Result<T>> {
        let standing = |s: &Self| (s.input.is_set(), s.output.is_set(), s.writes_open());
        let before = standing(self);
        let waiters = core::mem::take(&mut self.waiters);
        // panic: goes on, once the stream has ended and both sides know.
        let polled = catch_unwind(AssertUnwindSafe(|| {
            let mut port = Polled::new(cx);
            port.reader = matches!(side, Side::Reader);
            port.other = waiters[side.other() as usize]
                .as_ref()
                .map(|w| w.task.waker());
            let result = poll(self, &mut port);
            (result, port.moved)
        }));
        let (result, moved) = match polled {
            Ok(polled) => polled,
            Err(panic) => {
                self.end_after_panic();
                let [reader, writer] = waiters;
                let (own, other) = match side {
                    Side::Reader => (reader, writer),
                    Side::Writer => (writer, reader),
                };
                if let Some(other) = other {
                    other.task.notify();
                }
                drop(own);
                // panic: goes on.
                resume_unwind(panic);
            }
        };
        self.waiters = waiters;
        let result = settle(result);
        let changed = before != standing(self);
        // A writer never waits for anything else.
        let output = matches!(side, Side::Writer) || self.output_owed();
        let other =
            self.waiters[side.other() as usize].take_if(|waiter| changed || moved && waiter.output);
        let own = &mut self.waiters[side as usize];
        let register = || match own {
            _ if result.is_ready() => *own = None,
            Some(waiter) if waiter.task.waker().will_wake(cx.waker()) => waiter.output = output,
            _ => {
                *own = Some(Waiter {
                    task: Task::of(cx.waker()),
                    output,
                });
            }
        };
        // The clone of a waker can panic, and the other side hears all the same.
        run_both(register, || {
            if let Some(other) = other {
                other.task.notify();
            }
        });
        result
    }

    /// Has the asynchronous reads give the end as soon as the peer's close_notify has
    /// come and its data is read. Before TLS 1.3 they give it only once our answer to
    /// that is out, for which the peer has to go on reading.
    ///
    /// The answer is still offered to the transport once. What that does not take goes out
    /// with the next flush or shutdown, so from here on the caller has to shut the stream
    /// down if the peer is to have it. A peer that waits for it otherwise sees its
    /// connection cut off, though all its data was taken.
    ///
    /// It makes no difference to the blocking reads, which try once in any case.
    pub fn end_before_answer(&mut self) {
        self.answer = AsyncReadMode::Once;
    }

    /// Hand decrypted bytes to `put`, which says how many it took. Ready
    /// without calling `put` at the end of the stream.
    pub(super) fn poll_plain<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        put: impl FnOnce(&[u8]) -> usize,
    ) -> Poll<io::Result<()>> {
        self.attend::<W, _>(cx, Side::Reader, |s, port| {
            s.read_plain(port, s.answer, put).map(drop)
        })
    }

    pub(super) fn poll_send<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.attend::<W, _>(cx, Side::Writer, |s, port| s.send(port, buf))
    }

    /// What was written is sent and flushed by either side. The transport may
    /// have output of its own besides, as TLS below answers a key update, which
    /// nobody else sees. So this asks it as well, and it is the writer alone
    /// who does: a reader could finish that flush each time before the writer
    /// hears of it, who would then begin another. One that has an answer to
    /// flush after every single record can still do that. A peer that wants to
    /// hold up a flush so has the simpler way of taking nothing.
    pub(super) fn poll_flush_all<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.attend::<W, _>(cx, Side::Writer, |s, port| {
            s.drain(port)?;
            s.flush_transport(port)
        })
    }

    fn flush_transport<W: Wire<S>>(
        &mut self,
        port: &mut Polled<'_, '_, W>,
    ) -> Result<(), Stop<Halt>> {
        port.alone();
        port.flush(&mut self.io).map_err(|stop| self.not_sent(stop))
    }

    pub(super) fn poll_end<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.attend::<W, _>(cx, Side::Writer, |s, port| {
            // The transport is not closed after a failure: closing sends what
            // it still holds, such as the rest of a record that was given up.
            // Dropping it ends the connection.
            s.finish(port)?;
            if s.ending == Ending::Open {
                port.alone();
                s.ending = match port.output(|cx| W::close(&mut s.io, cx)) {
                    Ok(()) => Ending::Closed,
                    // The peer was first, and nothing is left to shut down.
                    Err(Stop::Failed(e)) if e.kind() == ErrorKind::NotConnected => Ending::Unsure,
                    Err(stop) => return Err(s.not_sent(stop)),
                };
            }
            if s.ending == Ending::Unsure {
                s.flush_transport(port)?;
                s.ending = Ending::Closed;
            }
            Ok(())
        })
    }
}

#[cfg(feature = "tokio")]
mod tokio_io {
    use super::*;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
        /// Complete a client or server handshake over a tokio stream. The
        /// result implements tokio's `AsyncRead` and `AsyncWrite`. For
        /// STARTTLS, finish the cleartext exchange and flush it first.
        /// Apply the caller's deadline to the entire future.
        ///
        /// When the connection's verifier
        /// [blocks](crate::tls::Connection::verifier_blocks), as
        /// `SystemTrust` does on Windows and macOS, received handshake bytes are fed on
        /// another thread so the executor keeps running. Cancelling
        /// the future then ends the wait, not the check, which keeps the thread and the
        /// session until it returns. If the verifier panics
        /// there, the panic goes on in this future, as if it had run in place.
        ///
        /// The process has limits on that. While 64 of these threads work for handshakes that
        /// were given up, or 1024 of them work at all, any handshake with such a verifier can fail
        /// with [`Error::VerifierUnavailable`](crate::tls::Error::VerifierUnavailable), whose
        /// source is a [`VerifierLimit`](crate::VerifierLimit). The threads are used again, so a
        /// verifier has to put back whatever it changes for its thread.
        ///
        /// A single read may also contain application data and a fatal error after
        /// the last handshake message. In that case construction fails and drops
        /// the data. Only a successfully constructed stream can deliver buffered data.
        pub async fn new_async(io: S, conn: Connection) -> io::Result<Self> {
            Self::handshake::<Tokio>(io, conn).await
        }
        /// Like [`Self::new_async`] with a supplied clock for signer retries.
        pub async fn new_async_on(
            io: S,
            conn: Connection,
            clock: &dyn straumr_time::Clock,
        ) -> io::Result<Self> {
            Self::handshake_on::<Tokio>(io, conn, clock).await
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            self.get_mut().poll_plain::<Tokio>(cx, |plain| {
                let n = out.remaining().min(plain.len());
                out.put_slice(&plain[..n]);
                n
            })
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().poll_send::<Tokio>(cx, buf)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().poll_flush_all::<Tokio>(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().poll_end::<Tokio>(cx)
        }
    }
}

#[cfg(feature = "futures-io")]
mod futures_impl {
    use super::*;
    use futures_io::{AsyncRead, AsyncWrite};

    impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
        /// `new_async` for a futures-io stream, such as
        /// one from async-io or smol. The result implements the futures-io
        /// traits, and the handshake behaves the same, a blocking verifier
        /// included.
        ///
        /// A single read may also contain application data and a fatal error after
        /// the last handshake message. In that case construction fails and drops
        /// the data. Only a successfully constructed stream can deliver buffered data.
        pub async fn new_futures(io: S, conn: Connection) -> io::Result<Self> {
            Self::handshake::<Futures>(io, conn).await
        }
        /// Like [`Self::new_futures`] with a supplied clock for signer retries.
        pub async fn new_futures_on(
            io: S,
            conn: Connection,
            clock: &dyn straumr_time::Clock,
        ) -> io::Result<Self> {
            Self::handshake_on::<Futures>(io, conn, clock).await
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if out.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut taken = 0;
            ready!(self.get_mut().poll_plain::<Futures>(cx, |plain| {
                taken = out.len().min(plain.len());
                out[..taken].copy_from_slice(&plain[..taken]);
                taken
            }))?;
            Poll::Ready(Ok(taken))
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().poll_send::<Futures>(cx, buf)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().poll_flush_all::<Futures>(cx)
        }
        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().poll_end::<Futures>(cx)
        }
    }
}
