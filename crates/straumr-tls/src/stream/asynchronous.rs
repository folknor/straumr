//! One asynchronous TLS driver for both trait families. The engine work is
//! written once against [`Wire`], and tokio's and futures-io's traits are
//! thin shells over it, so a stream built over a tokio transport implements
//! tokio's traits and one over a futures-io transport implements those.
use super::*;
use alloc::boxed::Box;
use core::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll, ready},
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

/// Deadlines of tasks waiting out a signer pause, served by one thread for
/// the whole process: a pause costs an entry here, not a thread of its own.
struct Timers {
    due: std::sync::Mutex<Vec<(std::time::Instant, core::task::Waker)>>,
    changed: std::sync::Condvar,
}

static TIMERS: Timers = Timers {
    due: std::sync::Mutex::new(Vec::new()),
    changed: std::sync::Condvar::new(),
};

/// The timer thread: wakes every task whose deadline has passed, then sleeps
/// until the next deadline or a new entry.
fn run_timers() {
    use std::sync::PoisonError;
    let mut due = TIMERS.due.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        let now = std::time::Instant::now();
        let (expired, waiting): (Vec<_>, Vec<_>) = due.drain(..).partition(|(at, _)| *at <= now);
        *due = waiting;
        if !expired.is_empty() {
            // Wake outside the lock: a waker may poll the task right away.
            drop(due);
            expired.into_iter().for_each(|(_, waker)| waker.wake());
            due = TIMERS.due.lock().unwrap_or_else(PoisonError::into_inner);
            continue;
        }
        due = match due.iter().map(|(at, _)| *at).min() {
            Some(next) => {
                TIMERS
                    .changed
                    .wait_timeout(due, next - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
            None => TIMERS
                .changed
                .wait(due)
                .unwrap_or_else(PoisonError::into_inner),
        };
    }
}

/// Wait out a signer pause without a runtime timer, so the executor runs
/// other work meanwhile.
async fn pause(signer: &mut SignerWait) -> io::Result<()> {
    static STARTED: std::sync::OnceLock<Result<(), ErrorKind>> = std::sync::OnceLock::new();
    STARTED
        .get_or_init(|| {
            std::thread::Builder::new()
                .name("straumr-tls-timer".into())
                .spawn(run_timers)
                .map(drop)
                .map_err(|e| e.kind())
        })
        .map_err(io::Error::from)?;
    let at = std::time::Instant::now() + signer.pause();
    poll_fn(|cx| {
        if std::time::Instant::now() >= at {
            return Poll::Ready(Ok(()));
        }
        TIMERS
            .due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((at, cx.waker().clone()));
        TIMERS.changed.notify_one();
        Poll::Pending
    })
    .await
}

/// A thread for the blocking work of one handshake, fed one job at a time.
/// It ends when the handshake does and its sender is dropped. Needs no
/// runtime, so it serves every executor alike.
struct Worker(std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>);

impl Worker {
    fn new() -> io::Result<Self> {
        let (jobs, queue) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
        std::thread::Builder::new()
            .name("straumr-tls-verify".into())
            .spawn(move || queue.into_iter().for_each(|job| job()))?;
        Ok(Worker(jobs))
    }

    /// Run `f` on the worker and wait for it without blocking the executor.
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<T> {
        use std::sync::{Arc, Mutex};
        type Slot<T> = Mutex<(Option<T>, Option<core::task::Waker>)>;
        let slot: Arc<Slot<T>> = Arc::new(Mutex::new((None, None)));
        let done = std::sync::Arc::<_>::clone(&slot);
        self.0
            .send(Box::new(move || {
                let value = f();
                let mut slot = done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                slot.0 = Some(value);
                if let Some(waker) = slot.1.take() {
                    waker.wake();
                }
            }))
            .map_err(|_| io::Error::other("TLS verifier thread ended"))?;
        Ok(poll_fn(|cx| {
            let mut slot = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match slot.0.take() {
                Some(value) => Poll::Ready(value),
                None => {
                    slot.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await)
    }
}

fn external_signer() -> io::Error {
    io::Error::new(
        ErrorKind::Unsupported,
        "TLS signer needs an external readiness driver",
    )
}

impl<S> TlsStream<S> {
    async fn handshake<W: Wire<S>>(io: S, conn: Connection) -> io::Result<Self> {
        let mut stream = Self::start(io, conn);
        if stream.conn.verifier_blocks() {
            return stream.handshake_off_thread::<W>().await;
        }
        let mut signer = SignerWait::default();
        // Ready(true) once the handshake is complete, Ready(false) while a
        // signer without a readiness handle is still working.
        while !poll_fn(|cx| stream.poll_handshake::<W>(cx)).await? {
            pause(&mut signer).await?;
        }
        Ok(stream)
    }

    fn poll_handshake<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        for _ in 0..crate::tls::limits::ASYNC_POLL_BUDGET {
            let step = self.conn.drive().map_err(invalid)?;
            match step {
                Step::WantSigner(Some(_)) => return Poll::Ready(Err(external_signer())),
                Step::WantSigner(None) => return Poll::Ready(Ok(false)),
                _ => (),
            }
            // On a small duplex transport both writes can be pending.
            // CCS and post-handshake tickets can cross other flights.
            match self.drain_wire::<W>(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) if matches!(step, Step::Complete) => {
                    return Poll::Ready(Ok(true));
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

    async fn handshake_off_thread<W: Wire<S>>(mut self) -> io::Result<Self> {
        let mut signer = SignerWait::default();
        let worker = Worker::new()?;
        loop {
            let step = self.conn.drive().map_err(invalid)?;
            match step {
                Step::WantSigner(Some(_)) => return Err(external_signer()),
                Step::WantSigner(None) => {
                    pause(&mut signer).await?;
                    continue;
                }
                _ => (),
            }
            poll_fn(|cx| self.drain_wire::<W>(cx)).await?;
            match step {
                Step::Complete => return Ok(self),
                Step::WantRead => {}
                _ => continue,
            }
            let mut storage = alloc::vec![0; MAX_PLAINTEXT_FRAGMENT];
            let input = poll_fn(|cx| {
                let n = ready!(read_some::<S, W>(&mut self.io, cx, &mut storage))?;
                Poll::Ready(io::Result::Ok(n))
            })
            .await?;
            storage.truncate(input);
            let input = storage;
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
            if let Err(e) = self.poisoning(|_| result.map_err(invalid)) {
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
        self.check()?;
        loop {
            if self.written == self.wire.len() {
                // The written buffer goes back to the engine for the next
                // records, and its output buffer comes out to be written.
                self.wire.clear();
                self.conn.pop_into(&mut self.wire).map_err(invalid)?;
                self.written = 0;
                if self.wire.is_empty() {
                    break;
                }
            }
            match ready!(W::write(&mut self.io, cx, &self.wire[self.written..])) {
                Ok(0) => {
                    return Poll::Ready(self.poisoning(|_| Err(ErrorKind::WriteZero.into())));
                }
                Ok(n) => self.written += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(self.poisoning(|_| Err(e))),
            }
        }
        let result = ready!(W::flush(&mut self.io, cx));
        Poll::Ready(self.poisoning(|_| result))
    }

    // The caller sees the protocol error, so there is no later poll to
    // finish this write. Offer the queued alert to the transport once.
    fn send_last_alert<W: Wire<S>>(&mut self, cx: &mut Context<'_>) {
        drop(self.conn.pop_into(&mut self.wire));
        while self.written < self.wire.len() {
            match W::write(&mut self.io, cx, &self.wire[self.written..]) {
                Poll::Ready(Ok(n)) if n > 0 => self.written += n,
                _ => return,
            }
        }
        drop(W::flush(&mut self.io, cx));
    }

    fn receive_async<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut storage = [0; MAX_PLAINTEXT_FRAGMENT];
        let n = ready!(read_some::<S, W>(&mut self.io, cx, &mut storage))?;
        let result = self.feed(&storage[..n]);
        if result.is_err() {
            self.send_last_alert::<W>(cx);
        }
        Poll::Ready(result)
    }

    /// Hand decrypted bytes to `put`, which says how many it took. Ready
    /// without calling `put` at the end of the stream.
    fn poll_plain<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        put: impl FnOnce(&[u8]) -> usize,
    ) -> Poll<io::Result<()>> {
        for _ in 0..crate::tls::limits::ASYNC_POLL_BUDGET {
            if self.eof {
                // Our answering close_notify, if any, is a courtesy to a peer
                // that may have gone already; the stream ended either way.
                drop(ready!(self.drain_wire::<W>(cx)));
                return Poll::Ready(Ok(()));
            }
            // Make progress in both directions even when both peers have
            // filled the underlying transport's write buffers.
            if !self.closed
                && let Poll::Ready(r) = self.drain_wire::<W>(cx)
            {
                r?;
            }
            if self.fill()? {
                self.offset += put(&self.plain[self.offset..]);
                return Poll::Ready(Ok(()));
            }
            if self.reached_end()? {
                continue;
            }
            ready!(self.receive_async::<W>(cx))?;
        }
        // A peer that is always ready must not keep timers from running.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_send<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writable()?;
        // At most one record is queued, so a slow peer holds the writer back.
        ready!(self.drain_wire::<W>(cx))?;
        let n = buf.len().min(MAX_PLAINTEXT_FRAGMENT);
        if n != 0 {
            self.conn.send(&buf[..n]).map_err(invalid)?;
            // Once accepted, never return Pending for these bytes.
            if let Poll::Ready(r) = self.drain_wire::<W>(cx) {
                r?;
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_end<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A failed session has nothing sound left to send, but its transport
        // is still closed, so shutting down after an error releases it.
        if !self.closed && !self.failed {
            self.conn.close().map_err(invalid)?;
            ready!(self.drain_wire::<W>(cx))?;
            self.closed = true;
        }
        W::close(&mut self.io, cx)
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
        /// the future then ends the wait, not the check.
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
            self.get_mut().drain_wire::<Tokio>(cx)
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
            self.get_mut().drain_wire::<Futures>(cx)
        }
        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().poll_end::<Futures>(cx)
        }
    }
}
