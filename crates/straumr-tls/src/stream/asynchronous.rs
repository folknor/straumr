//! One asynchronous TLS driver for both trait families. The engine work is
//! written once against [`Wire`], and tokio's and futures-io's traits are
//! thin shells over it, so a stream built over a tokio transport implements
//! tokio's traits and one over a futures-io transport implements those.
use super::reactorless::{Worker, contain, pause};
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

/// Read once, retrying an interrupted read.
fn read_some<S, W: Wire<S>>(
    io: &mut S,
    cx: &mut Context<'_>,
    buf: &mut [u8],
) -> Poll<io::Result<usize>> {
    loop {
        match ready!(W::read(io, cx, buf)) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            result => return Poll::Ready(result),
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
        run_both(|| first.wake_by_ref(), || second.wake_by_ref());
    }
}

/// Runs both, whatever the first does: the second is somebody else's only wake,
/// while the first can be that of a task that is long gone. The first panic goes on.
fn run_both(first: impl FnOnce(), second: impl FnOnce()) {
    match catch_unwind(AssertUnwindSafe(first)) {
        Ok(()) => second(),
        Err(panic) => {
            contain(second);
            resume_unwind(panic);
        }
    }
}

/// Why the fast handshake loop stopped short of completion: the signer is
/// still working, with or without a descriptor to wait on.
enum Held {
    Done,
    Signer(Option<Readiness>),
}

/// What the handshake on another thread goes on with.
enum Next {
    Done,
    /// The output is out, and the engine may have more to say.
    Again,
    Input(Vec<u8>),
}

/// The waits a signer imposes on an asynchronous handshake: a pause when it
/// gives nothing to wait on, its descriptor waited on a worker thread
/// (started on first need) when it does.
#[derive(Default)]
struct SignerWaits {
    backoff: SignerWait,
    worker: Option<Worker>,
}

impl SignerWaits {
    async fn wait(&mut self, readiness: Option<Readiness>) -> io::Result<()> {
        match readiness {
            None => pause(self.backoff.pause()).await,
            Some(readiness) => {
                let worker = match &mut self.worker {
                    Some(worker) => worker,
                    slot @ None => slot.insert(Worker::new()?),
                };
                worker.wait_ready(readiness, SIGNER_WAIT_SLICE).await
            }
        }
    }
}

impl<S> TlsStream<S> {
    pub(super) async fn handshake<W: Wire<S>>(io: S, conn: Connection) -> io::Result<Self> {
        let mut stream = Self::start(io, conn);
        if stream.conn.verifier_blocks() {
            return stream.handshake_off_thread::<W>().await;
        }
        let mut signer = SignerWaits::default();
        loop {
            match poll_fn(|cx| stream.poll_handshake::<W>(cx)).await {
                Ok(Held::Done) => return Ok(stream),
                Ok(Held::Signer(readiness)) => {
                    if let Err(error) = signer.wait(readiness).await {
                        let error = stream.signer_lost(error);
                        return Err(stream.unsigned_async::<W>(error).await);
                    }
                }
                Err(error) => return Err(stream.never_opened(error)),
            }
        }
    }

    /// The handshake ends with `error` instead of a signature of ours.
    async fn unsigned_async<W: Wire<S>>(&mut self, error: Error) -> io::Error {
        poll_fn(|cx| {
            self.tell_unsigned::<W>(cx, &error);
            Poll::Ready(())
        })
        .await;
        invalid(error)
    }
    fn tell_unsigned<W: Wire<S>>(&mut self, cx: &mut Context<'_>, error: &Error) {
        if Self::tells_unsigned(error) {
            self.send_last_alert::<W>(cx);
        }
    }

    fn poll_handshake<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Held>> {
        for _ in 0..crate::tls::limits::ASYNC_POLL_BUDGET {
            let step = match self.conn.drive() {
                Ok(Step::WantSigner(readiness)) => {
                    return Poll::Ready(Ok(Held::Signer(readiness)));
                }
                Ok(step) => step,
                Err(error) => {
                    self.tell_unsigned::<W>(cx, &error);
                    return Poll::Ready(Err(invalid(error)));
                }
            };
            // On a small duplex transport both writes can be pending.
            // CCS and post-handshake tickets can cross other flights.
            match self.drain_wire::<W>(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) if matches!(step, Step::Complete) => {
                    return Poll::Ready(Ok(Held::Done));
                }
                Poll::Ready(Ok(())) if matches!(step, Step::WantWrite) => continue,
                // The peer has closed, so reading cannot help; only the
                // pending write can still make progress. Returning Pending
                // is sound because `drain_wire` returned Pending from the
                // transport's write or flush, which registered the waker.
                Poll::Pending if self.conn.received_close_notify() => {
                    return Poll::Pending;
                }
                _ => (),
            }
            ready!(self.receive_async::<W>(cx))?;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// The transport's part of [`poll_handshake`](Self::poll_handshake), with the same
    /// rule: what cannot leave yet does not keep us from reading. The peer can be waiting
    /// for just that, all the more if its verifier blocks as well.
    fn poll_input<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        step: &Step,
    ) -> Poll<io::Result<Next>> {
        match self.drain_wire::<W>(cx) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) if matches!(step, Step::Complete) => {
                return Poll::Ready(Ok(Next::Done));
            }
            Poll::Ready(Ok(())) if !matches!(step, Step::WantRead) => {
                return Poll::Ready(Ok(Next::Again));
            }
            Poll::Pending if self.conn.received_close_notify() => return Poll::Pending,
            _ => (),
        }
        let mut storage = alloc::vec![0; self.read_size()];
        let result = ready!(read_some::<S, W>(&mut self.io, cx, &mut storage));
        let input = self.heard(result)?;
        storage.truncate(input);
        Poll::Ready(Ok(Next::Input(storage)))
    }

    async fn handshake_off_thread<W: Wire<S>>(mut self) -> io::Result<Self> {
        let mut signer = SignerWaits::default();
        let worker = Worker::new()?;
        loop {
            let step = match self.conn.drive() {
                Ok(Step::WantSigner(readiness)) => match signer.wait(readiness).await {
                    Ok(()) => continue,
                    Err(error) => Err(self.signer_lost(error)),
                },
                step => step,
            };
            let step = match step {
                Ok(step) => step,
                Err(error) => return Err(self.unsigned_async::<W>(error).await),
            };
            let input = match poll_fn(|cx| self.poll_input::<W>(cx, &step)).await {
                Ok(Next::Done) => return Ok(self),
                Ok(Next::Again) => continue,
                Ok(Next::Input(input)) => input,
                Err(error) => return Err(self.never_opened(error)),
            };
            if input.is_empty() {
                self.feed(&input)?;
                continue;
            }
            self.hear(input.len())?;
            // The session goes to the thread and comes back. Cancelling the
            // future drops the stream and, once the check ends, the session.
            let conn = self.conn;
            let (conn, result) = worker
                .run(move || {
                    let mut conn = conn;
                    let result = conn.feed(&input).map(|_| ());
                    (conn, result)
                })
                .await?;
            self.conn = conn;
            if let Err(e) = self.fed(|_| result) {
                poll_fn(|cx| {
                    self.send_last_alert::<W>(cx);
                    Poll::Ready(())
                })
                .await;
                return Err(e);
            }
        }
    }

    // Keep the ciphertext and cursor across Pending, including when the
    // calling future is cancelled and another one takes over. A failure is
    // permanent since part of a record may be gone.
    fn drain_wire<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            self.output.check()?;
            self.restock()?;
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
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(self.fail_output(e))),
                }
            } else if self.flush_owed {
                match ready!(W::flush(&mut self.io, cx)) {
                    Ok(()) => {
                        self.flush_owed = false;
                        self.waiting.moved = true;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(self.fail_output(e))),
                }
            } else if !self.say_goodbye()? {
                return Poll::Ready(Ok(()));
            }
        }
    }

    /// [`drain_wire`](Self::drain_wire) for one side of an open stream. If the
    /// other one waits too, the transport is given a waker for both.
    fn drain<W: Wire<S>>(&mut self, cx: &mut Context<'_>, side: Side) -> Poll<io::Result<()>> {
        let other = &self.waiting.waiters[side.other() as usize];
        match other {
            Some(other) if !other.waker.will_wake(cx.waker()) => {
                let both = Both([other.waker.clone(), cx.waker().clone()]);
                let both = Waker::from(alloc::sync::Arc::new(both));
                self.drain_wire::<W>(&mut Context::from_waker(&both))
            }
            _ => self.drain_wire::<W>(cx),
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
        let result = match catch_unwind(AssertUnwindSafe(|| poll(self, cx))) {
            Ok(result) => result,
            Err(panic) => {
                self.lose_transport();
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
                contain(|| drop(own));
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

    /// It panicked, so it is not used again in either direction. An end that the peer
    /// had already said needs no more input, and is still reached behind the data
    /// before it.
    fn lose_transport(&mut self) {
        let failure = Failure::output(io::Error::other("the transport panicked"));
        self.output.set(failure.clone());
        if !self.conn.received_close_notify() {
            self.input.set(failure);
        }
    }

    // The caller sees the protocol error, so there is no later poll to
    // finish this write. Offer the queued alert to the transport once,
    // behind whatever part of an earlier record is still unsent.
    fn send_last_alert<W: Wire<S>>(&mut self, cx: &mut Context<'_>) {
        let interrupted = |e: &io::Error| e.kind() == ErrorKind::Interrupted;
        drop(self.wire.refill(&mut self.conn));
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

    fn receive_async<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut storage = [0; DRIVER_READ_CHUNK];
        let size = self.read_size();
        let result = match read_some::<S, W>(&mut self.io, cx, &mut storage[..size]) {
            Poll::Pending => {
                // A failed write can beat the reactor's notice of the peer's
                // last input. Retry without waiting for a socket wake, once
                // until input comes, so that this ends.
                // Even futures-io can have a Tokio socket underneath it.
                if self.lost_output().is_some() && !self.waiting.retried {
                    self.waiting.retried = true;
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
            Poll::Ready(Err(error)) => {
                self.no_input_ready()?;
                self.input.set(Failure::output(error));
                return Poll::Ready(self.input.check());
            }
            Poll::Ready(result) => result,
        };
        let n = self.heard(result)?;
        // The next pending read can be put off for the same reasons as the
        // first: Tokio holds back a task that has read much in one poll, and
        // forgets that a socket is readable once a read did not fill its buffer.
        self.waiting.retried = false;
        let usable = !self.output.is_set();
        let result = self.feed(&storage[..n]);
        if result.is_err() && usable {
            self.send_last_alert::<W>(cx);
        }
        Poll::Ready(result)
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
        loop {
            // Make progress in both directions even when both peers have
            // filled the underlying transport's write buffers. A failure is
            // kept, and comes after what is already decrypted.
            // After the end only the answer to it is a reader's business.
            let blocked = (!self.eof || self.answering)
                && self.output_owed()
                && self.drain::<W>(cx, Side::Reader).is_pending();
            if self.eof {
                // Our answering close_notify, if one is owed, is waited for: nobody
                // may poll the stream again after its end, and the peer waits
                // for the answer. If it cannot be sent, that is the peer's
                // loss, and the stream ended either way.
                if blocked {
                    return Poll::Pending;
                }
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
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            reads += 1;
            let received = ready!(self.receive_async::<W>(cx));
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
            // At most one record is queued, so a slow peer holds the writer
            // back.
            ready!(s.drain::<W>(cx, Side::Writer))?;
            let n = buf.len().min(DRIVER_WRITE_CHUNK);
            if n != 0 {
                s.conn.send(&buf[..n]).map_err(invalid)?;
                drop(s.drain::<W>(cx, Side::Writer));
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
            ready!(s.drain::<W>(cx, Side::Writer))?;
            s.flush_transport::<W>(cx)
        })
    }

    fn flush_transport<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match ready!(W::flush(&mut self.io, cx)) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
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
            ready!(s.drain::<W>(cx, Side::Writer))?;
            while s.ending == Ending::Open {
                match ready!(W::close(&mut s.io, cx)) {
                    Ok(()) => s.ending = Ending::Closed,
                    // The peer was first, and nothing is left to shut down.
                    Err(e) if e.kind() == ErrorKind::NotConnected => s.ending = Ending::Unsure,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(s.fail_output(e))),
                }
            }
            if s.ending == Ending::Unsure {
                ready!(s.flush_transport::<W>(cx))?;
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
        /// `SystemTrust` does on Windows, received handshake bytes are fed on
        /// a thread of their own so the executor keeps running. Cancelling
        /// the future then ends the wait, not the check. If the verifier panics
        /// there, the panic goes on in this future, as if it had run in place.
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
        /// [`new_async`](Self::new_async) for a futures-io stream, such as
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
