//! One asynchronous TLS driver for both trait families. The engine work is
//! written once against [`Wire`], and tokio's and futures-io's traits are
//! thin shells over it, so a stream built over a tokio transport implements
//! tokio's traits and one over a futures-io transport implements those.
use super::crew::{Reserved, wait_ready};
use super::*;
use crate::tls::Readiness;
use crate::tls::limits::SIGNER_WAIT_SLICE;
use core::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll, Waker, ready},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    task::Wake,
};
use straumr_base::panics::{contain, discard, run_both};
use straumr_time::{Asked, Clock, SystemClock, ask, come_again, put_off};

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
        Self(crate::tls::limits::ASYNC_POLL_BUDGET)
    }
}

impl Again {
    /// Whether to make the call again now.
    fn now(&mut self) -> bool {
        let left = self.0 > 0;
        self.0 = self.0.saturating_sub(1);
        left
    }

    /// Ready to make it again now. Otherwise the task is woken to do it in its next poll.
    fn poll(&mut self, cx: &Context<'_>) -> Poll<()> {
        if self.now() {
            return Poll::Ready(());
        }
        come_again(cx)
    }
}

/// What one look for input came to.
enum Look {
    Got(io::Result<usize>),
    /// The transport has nothing now, and wakes the task.
    Nothing,
    /// It has not said, and the task looks again in its next poll. Whoever returns `Pending`
    /// for this has said so, for a caller that [asks](ask).
    Later,
}

fn look<S, W: Wire<S>>(
    io: &mut S,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    again: &mut Again,
) -> Look {
    loop {
        match ask(cx, |cx| W::read(io, cx, buf)) {
            Asked::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                if again.poll(cx).is_pending() {
                    return Look::Later;
                }
            }
            Asked::Ready(result) => return Look::Got(result),
            Asked::Nothing => return Look::Nothing,
            Asked::PutOff => {
                put_off();
                return Look::Later;
            }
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
#[derive(Default)]
pub(super) struct Waiting {
    waiters: [Option<Waiter>; 2],
    /// Output left during the poll that is running.
    moved: bool,
    /// A pending read after lost output has given the reactor a turn, and no
    /// input has come since.
    retried: bool,
    /// Reads after lost output that were put off, since input came.
    unheard: usize,
}

struct Waiter {
    waker: Waker,
    /// Output was in its way, or could not leave.
    output: bool,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::Reader => Self::Writer,
            Self::Writer => Self::Reader,
        }
    }
}

struct Both([Waker; 2]);
impl Wake for Both {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        let [first, second] = &self.0;
        // The second is somebody else's only wake, while the first can be that of a task
        // that is long gone.
        run_both(|| first.wake_by_ref(), || second.wake_by_ref());
    }
}

/// What a handshake goes on with.
enum Next {
    Done,
    /// The output is out, and the engine may have more to say.
    Again,
    /// Something was read.
    Input,
}

/// The share of a turn that one poll of a handshake may take.
#[derive(Default)]
struct Turn(usize);

impl Turn {
    /// Before each step. A peer or a signer that is always ready must not keep
    /// timers from running.
    async fn step(&mut self) {
        if self.0 == crate::tls::limits::ASYNC_POLL_BUDGET {
            self.0 = 0;
            let mut yielded = false;
            poll_fn(|cx| {
                if core::mem::replace(&mut yielded, true) {
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await;
        }
        self.0 += 1;
    }
}

/// Waits as a signer has it: a pause if it gives nothing to wait on, or for its
/// descriptor, which takes a thread for as long.
async fn wait_for_signer(
    readiness: Option<Readiness>,
    backoff: &mut SignerPause,
) -> io::Result<()> {
    match readiness {
        None => {
            // real-time: the signer is a device, and this is how often to ask it.
            let next = SystemClock.now() + backoff.pause();
            SystemClock.sleep_until(next).await;
            Ok(())
        }
        Some(readiness) => wait_ready(readiness, SIGNER_WAIT_SLICE).await,
    }
}

impl<S> TlsStream<S> {
    /// The one handshake loop, whether or not the verifier may run on the executor.
    ///
    /// Dropping the future drops the stream, and with it an operation of the signer. A
    /// session that is on a thread for a verifier that blocks goes once the check ends.
    pub(super) async fn handshake<W: Wire<S>>(io: S, conn: Connection) -> io::Result<Self> {
        let mut stream = Self::start(io, conn);
        let mut backoff = SignerPause::default();
        let mut turn = Turn::default();
        let mut storage = Vec::new();
        loop {
            turn.step().await;
            let step = match stream.conn.drive() {
                Ok(Step::WantSigner(readiness)) => {
                    let wait = wait_for_signer(readiness, &mut backoff);
                    let signed;
                    (stream, signed) = stream
                        .await_signer_async::<W>(wait, &mut turn, &mut storage)
                        .await?;
                    match signed {
                        Ok(()) => continue,
                        Err(error) => Err(stream.signer_lost(error)),
                    }
                }
                step => step,
            };
            let step = match step {
                Ok(step) => step,
                Err(error) => return Err(stream.unsigned_async::<W>(error).await),
            };
            match poll_fn(|cx| stream.poll_input::<W>(cx, &step, &mut storage)).await {
                Ok(Next::Done) => return Ok(stream),
                Ok(Next::Again) => {}
                Ok(Next::Input) => {
                    stream.hear(storage.len())?;
                    stream = stream.take_in_async::<W>(&mut storage).await?;
                }
                Err(error) => return Err(stream.never_opened(error)),
            }
        }
    }

    /// Waits until the signer can go on, or for the error of not being able to. Fails
    /// if the handshake is over first, since the peer is listened to meanwhile.
    ///
    /// Both get a turn: whatever was read is taken in before the signer goes on, and one that
    /// can go on waits for no second read. The wait stays the same across any input. The one
    /// before would keep its thread for the rest of a slice beside a new one.
    ///
    /// Our output is left alone. A server's flight would otherwise go out in two parts,
    /// and Nagle's algorithm could hold back the second for the first one's delayed ACK.
    async fn await_signer_async<W: Wire<S>>(
        mut self,
        wait: impl Future<Output = io::Result<()>>,
        turn: &mut Turn,
        storage: &mut Vec<u8>,
    ) -> io::Result<(Self, io::Result<()>)> {
        let mut wait = core::pin::pin!(wait);
        let mut signed = None;
        loop {
            turn.step().await;
            let listens = self.listens();
            let read = poll_fn(|cx| {
                if signed.is_none()
                    && let Poll::Ready(result) = wait.as_mut().poll(cx)
                {
                    signed = Some(result);
                }
                if listens {
                    storage.resize(DRIVER_READ_CHUNK, 0);
                    match W::read(&mut self.io, cx, storage) {
                        Poll::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                            cx.waker().wake_by_ref();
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
            if let Some(result) = read {
                match self.heard(result) {
                    Ok(n) => storage.truncate(n),
                    Err(error) => return Err(self.never_opened(error)),
                }
                self = self.take_in_async::<W>(storage).await?;
            }
            if let Some(signed) = signed.take() {
                return Ok((self, signed));
            }
        }
    }

    /// Gives the engine what was read, on a thread of its own if its verifier blocks. The
    /// session goes there and comes back. Once it is complete nobody is verified any more.
    ///
    /// Without a thread, or a place among the checks, the peer cannot be verified, whoever
    /// it is. The session is still here then, and tells it so.
    async fn take_in_async<W: Wire<S>>(mut self, storage: &mut Vec<u8>) -> io::Result<Self> {
        let may_block = self.conn.verifier_blocks() && !self.conn.is_handshake_complete();
        let taken = if storage.is_empty() || !may_block {
            self.take_in(storage)
        } else {
            match Reserved::for_a_check() {
                Ok(thread) => {
                    let (mut conn, input) = (self.conn, core::mem::take(storage));
                    let result;
                    (self.conn, *storage, result) = thread
                        .run(move || {
                            let result = conn.feed(&input);
                            (conn, input, result)
                        })
                        .await;
                    self.fed(|_| result)
                }
                Err(unavailable) => self.fed(|conn| {
                    conn.abort_with_alert(crate::tls::AlertDescription::InternalError);
                    Err::<(), _>(Error::VerifierUnavailable(unavailable))
                }),
            }
        };
        if let Err(error) = taken {
            if Self::tells_peer(&error) {
                poll_fn(|cx| {
                    self.send_last_alert::<W>(cx);
                    Poll::Ready(())
                })
                .await;
            }
            return Err(error);
        }
        Ok(self)
    }

    /// The handshake ends with `error` instead of a signature of ours.
    async fn unsigned_async<W: Wire<S>>(&mut self, error: Error) -> io::Error {
        poll_fn(|cx| {
            if Self::tells_unsigned(&error) {
                self.send_last_alert::<W>(cx);
            }
            Poll::Ready(())
        })
        .await;
        error.into_io()
    }

    /// Sends what is there, and reads once that is out or cannot leave yet: on a small
    /// duplex transport both writes can be pending. CCS and post-handshake tickets can
    /// cross other flights, and the peer can be waiting for just that, all the more if its
    /// verifier blocks as well.
    fn poll_input<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        step: &Step,
        storage: &mut Vec<u8>,
    ) -> Poll<io::Result<Next>> {
        match self.drain_wire::<W>(cx, &mut Again::default()) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) if matches!(step, Step::Complete) => {
                return Poll::Ready(Ok(Next::Done));
            }
            Poll::Ready(Ok(())) if !matches!(step, Step::WantRead) => {
                return Poll::Ready(Ok(Next::Again));
            }
            // The peer has closed, so reading cannot help; only the
            // pending write can still make progress. Returning Pending
            // is sound because `drain_wire` returned Pending from the
            // transport's write or flush, which registered the waker, or
            // has woken it after too many interruptions.
            Poll::Pending if self.conn.received_close_notify() => return Poll::Pending,
            _ => (),
        }
        storage.resize(self.read_size(), 0);
        let result = match look::<S, W>(&mut self.io, cx, storage, &mut Again::default()) {
            Look::Got(result) => result,
            Look::Nothing | Look::Later => return Poll::Pending,
        };
        storage.truncate(self.heard(result)?);
        Poll::Ready(Ok(Next::Input))
    }

    // Keep the ciphertext and cursor across Pending, including when the
    // calling future is cancelled and another one takes over. A failure is
    // permanent since part of a record may be gone.
    fn drain_wire<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        again: &mut Again,
    ) -> Poll<io::Result<()>> {
        loop {
            self.output.check()?;
            self.restock();
            if !self.wire.drained() {
                match ready!(W::write(&mut self.io, cx, self.wire.pending())) {
                    Ok(0) => {
                        let error = self.fail_output(ErrorKind::WriteZero.into());
                        return Poll::Ready(Err(error));
                    }
                    Ok(n) => {
                        self.wire.advance(n);
                        self.flush_owed = true;
                        self.waiting.moved = true;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => ready!(again.poll(cx)),
                    Err(e) => return Poll::Ready(Err(self.fail_output(e))),
                }
            } else if self.flush_owed {
                match ready!(W::flush(&mut self.io, cx)) {
                    Ok(()) => {
                        self.flush_owed = false;
                        self.waiting.moved = true;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => ready!(again.poll(cx)),
                    Err(e) => return Poll::Ready(Err(self.fail_output(e))),
                }
            } else if !self.say_goodbye()? {
                return Poll::Ready(Ok(()));
            }
        }
    }

    /// [`drain_wire`](Self::drain_wire) for one side of an open stream. If the
    /// other one waits too, the transport is given a waker for both.
    fn drain<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        side: Side,
        again: &mut Again,
    ) -> Poll<io::Result<()>> {
        let other = &self.waiting.waiters[side.other() as usize];
        match other {
            Some(other) if !other.waker.will_wake(cx.waker()) => {
                let both = Both([other.waker.clone(), cx.waker().clone()]);
                let both = Waker::from(alloc::sync::Arc::new(both));
                self.drain_wire::<W>(&mut Context::from_waker(&both), again)
            }
            _ => self.drain_wire::<W>(cx, again),
        }
    }

    /// Runs one poll of `side`, notes whether it waits, and wakes the other
    /// side if that would get another answer now than when it went to sleep.
    ///
    /// That wake comes in the middle of a poll, and so can those of the transport
    /// through [`Both`]. Whatever lock a splitter has around this poll is still held
    /// then, and nothing here can know when it goes. The documentation of the stream
    /// says what follows for splitters that block. A split of our own could wake after
    /// its lock, but only for those who use it instead of their runtime's.
    fn attend<T>(
        &mut self,
        cx: &mut Context<'_>,
        side: Side,
        poll: impl FnOnce(&mut Self, &mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        let standing = |s: &Self| (s.input.is_set(), s.output.is_set(), s.writes_open());
        let before = standing(self);
        self.waiting.moved = false;
        // panic: goes on, once the stream has ended and both sides know.
        let result = match catch_unwind(AssertUnwindSafe(|| poll(self, cx))) {
            Ok(result) => result,
            Err(panic) => {
                self.end_after_panic();
                let [reader, writer] = core::mem::take(&mut self.waiting.waiters);
                let (own, other) = match side {
                    Side::Reader => (reader, writer),
                    Side::Writer => (writer, reader),
                };
                contain(|| {
                    if let Some(other) = other {
                        other.waker.wake();
                    }
                });
                discard(own);
                // panic: goes on.
                resume_unwind(panic);
            }
        };
        let changed = before != standing(self);
        let moved = self.waiting.moved;
        // A writer never waits for anything else.
        let output = matches!(side, Side::Writer) || self.output_owed();
        let other = self.waiting.waiters[side.other() as usize]
            .take_if(|waiter| changed || moved && waiter.output);
        let own = &mut self.waiting.waiters[side as usize];
        let register = || match own {
            _ if result.is_ready() => *own = None,
            Some(waiter) if waiter.waker.will_wake(cx.waker()) => waiter.output = output,
            _ => {
                *own = Some(Waiter {
                    waker: cx.waker().clone(),
                    output,
                });
            }
        };
        // That clones a waker, and drops the one before.
        run_both(register, || {
            if let Some(other) = other {
                other.waker.wake();
            }
        });
        result
    }

    // The caller sees the protocol error, so there is no later poll to
    // finish this write. Offer the queued alert to the transport once,
    // behind whatever part of an earlier record is still unsent. For the
    // same reason nobody is woken after too many interruptions.
    fn send_last_alert<W: Wire<S>>(&mut self, cx: &mut Context<'_>) {
        let mut again = Again::default();
        let mut interrupted = |e: &io::Error| e.kind() == ErrorKind::Interrupted && again.now();
        self.wire.refill(&mut self.conn);
        if self.wire.drained() && !self.flush_owed {
            return;
        }
        while !self.wire.drained() {
            match W::write(&mut self.io, cx, self.wire.pending()) {
                Poll::Ready(Ok(n)) if n > 0 => self.wire.advance(n),
                Poll::Ready(Err(e)) if interrupted(&e) => {}
                _ => return,
            }
        }
        while matches!(W::flush(&mut self.io, cx), Poll::Ready(Err(e)) if interrupted(&e)) {}
    }

    fn receive_async<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        again: &mut Again,
    ) -> Poll<io::Result<()>> {
        let mut storage = [0; DRIVER_READ_CHUNK];
        let size = self.read_size();
        let result = match look::<S, W>(&mut self.io, cx, &mut storage[..size], again) {
            // There may be input, so this is no reason to report lost output. But the
            // search for the peer's last words has to end.
            Look::Later => {
                if self.lost_output().is_some() {
                    self.waiting.unheard += 1;
                    if self.waiting.unheard > crate::tls::limits::ASYNC_POLL_BUDGET {
                        self.no_input_ready()?;
                    }
                }
                return Poll::Pending;
            }
            Look::Nothing => {
                // A failed write can beat the reactor's notice of the peer's
                // last input. Retry without waiting for a socket wake, once
                // until input comes, so that this ends.
                // Even futures-io can have a Tokio socket underneath it.
                if self.lost_output().is_some() && !self.waiting.retried {
                    self.waiting.retried = true;
                    put_off();
                    #[cfg(feature = "tokio")]
                    if core::pin::pin!(tokio::task::yield_now())
                        .poll(cx)
                        .is_pending()
                    {
                        return Poll::Pending;
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.no_input_ready()?;
                return Poll::Pending;
            }
            // Pending is how this transport says to come again. A timeout is
            // the end of its connection, and is kept like that of a write.
            Look::Got(Err(error)) => {
                self.no_input_ready()?;
                self.end_input(Failure::output(error));
                return Poll::Ready(self.input.check());
            }
            Look::Got(result) => result,
        };
        let n = self.heard(result)?;
        // The next pending read can be put off for the same reasons as the
        // first: Tokio holds back a task that has read much in one poll, and
        // forgets that a socket is readable once a read did not fill its buffer.
        (self.waiting.retried, self.waiting.unheard) = (false, 0);
        let usable = !self.output.is_set();
        let result = self.feed(&storage[..n]);
        if usable && matches!(&result, Err(error) if Self::tells_peer(error)) {
            self.send_last_alert::<W>(cx);
        }
        Poll::Ready(result)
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
        self.end_first = true;
    }

    /// Hand decrypted bytes to `put`, which says how many it took. Ready
    /// without calling `put` at the end of the stream.
    pub(super) fn poll_plain<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        put: impl FnOnce(&[u8]) -> usize,
    ) -> Poll<io::Result<()>> {
        self.attend(cx, Side::Reader, |s, cx| s.read_plain_async::<W>(cx, put))
    }

    fn read_plain_async<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        put: impl FnOnce(&[u8]) -> usize,
    ) -> Poll<io::Result<()>> {
        let mut reads = 0;
        // Output that is interrupted all the time does not keep this from looking for input.
        let (mut writing, mut reading) = (Again::default(), Again::default());
        loop {
            // Make progress in both directions even when both peers have
            // filled the underlying transport's write buffers. A failure is
            // kept, and comes after what is already decrypted.
            // After the end only the answer to it is a reader's business.
            // Output that is put off says nothing of the input, which is all that the
            // caller of a read can ask about.
            let blocked = (!self.eof || self.answering)
                && self.output_owed()
                && !matches!(
                    ask(cx, |cx| self.drain::<W>(cx, Side::Reader, &mut writing)),
                    Asked::Ready(_)
                );
            if self.eof {
                // Our answering close_notify, if one is owed, is waited for: nobody
                // may poll the stream again after its end, and the peer waits
                // for the answer. If it cannot be sent, that is the peer's
                // loss, and the stream ended either way.
                if blocked && !self.end_first {
                    return Poll::Pending;
                }
                self.answering = false;
                return Poll::Ready(Ok(()));
            }
            if self.fill()? {
                self.offset += put(&self.plain[self.offset..]);
                return Poll::Ready(Ok(()));
            }
            if self.reached_end() {
                continue;
            }
            // A peer that is always ready must not keep timers from running. Only
            // here, where there is no answer yet.
            if reads == crate::tls::limits::ASYNC_POLL_BUDGET {
                return come_again(cx);
            }
            reads += 1;
            let received = ready!(self.receive_async::<W>(cx, &mut reading));
            self.received(received)?;
        }
    }

    /// Once the engine has accepted the bytes, the count is returned:
    /// never `Pending` (the caller would offer them again) and never the
    /// error of pushing their records out (the peer may hold them already).
    /// That error is latched and reported by the next operation.
    pub(super) fn poll_send<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.attend(cx, Side::Writer, |s, cx| {
            s.writable()?;
            let mut again = Again::default();
            // At most one record is queued, so a slow peer holds the writer
            // back.
            ready!(s.drain::<W>(cx, Side::Writer, &mut again))?;
            let n = buf.len().min(DRIVER_WRITE_CHUNK);
            if n != 0 {
                s.conn.send(&buf[..n]).map_err(Error::into_io)?;
                drop(s.drain::<W>(cx, Side::Writer, &mut again));
            }
            Poll::Ready(Ok(n))
        })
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
        self.attend(cx, Side::Writer, |s, cx| {
            let mut again = Again::default();
            ready!(s.drain::<W>(cx, Side::Writer, &mut again))?;
            s.flush_transport::<W>(cx, &mut again)
        })
    }

    fn flush_transport<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        again: &mut Again,
    ) -> Poll<io::Result<()>> {
        loop {
            match ready!(W::flush(&mut self.io, cx)) {
                Err(e) if e.kind() == ErrorKind::Interrupted => ready!(again.poll(cx)),
                result => return Poll::Ready(result.map_err(|e| self.fail_output(e))),
            }
        }
    }

    pub(super) fn poll_end<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.attend(cx, Side::Writer, |s, cx| {
            // The transport is not closed after a failure: closing sends what
            // it still holds, such as the rest of a record that was given up.
            // Dropping it ends the connection.
            s.output.check()?;
            s.ask_goodbye();
            let mut again = Again::default();
            ready!(s.drain::<W>(cx, Side::Writer, &mut again))?;
            while s.ending == Ending::Open {
                match ready!(W::close(&mut s.io, cx)) {
                    Ok(()) => s.ending = Ending::Closed,
                    // The peer was first, and nothing is left to shut down.
                    Err(e) if e.kind() == ErrorKind::NotConnected => s.ending = Ending::Unsure,
                    Err(e) if e.kind() == ErrorKind::Interrupted => ready!(again.poll(cx)),
                    Err(e) => return Poll::Ready(Err(s.fail_output(e))),
                }
            }
            if s.ending == Ending::Unsure {
                ready!(s.flush_transport::<W>(cx, &mut again))?;
                s.ending = Ending::Closed;
            }
            Poll::Ready(Ok(()))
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
        pub async fn new_async(io: S, conn: Connection) -> io::Result<Self> {
            Self::handshake::<Tokio>(io, conn).await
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
        pub async fn new_futures(io: S, conn: Connection) -> io::Result<Self> {
            Self::handshake::<Futures>(io, conn).await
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
