use crate::tls::{Connection, Error, Step};
use alloc::vec::Vec;
use std::io::{self, ErrorKind, Read, Write};

pub(crate) fn invalid(e: Error) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, e)
}

/// TLS over blocking I/O or, with the `tokio` feature, asynchronous I/O.
/// Use `close` on blocking streams or await `shutdown` on Tokio streams
/// to deliver close_notify before dropping the transport.
pub struct TlsStream<S> {
    io: S,
    conn: Connection,
    plain: Vec<u8>,
    offset: usize,
    closed: bool,
    failed: bool,
    #[cfg(feature = "tokio")]
    wire: Vec<u8>,
    #[cfg(feature = "tokio")]
    written: usize,
}

impl<S> TlsStream<S> {
    fn start(io: S, conn: Connection) -> Self {
        Self {
            io,
            conn,
            plain: Vec::new(),
            offset: 0,
            closed: false,
            failed: false,
            #[cfg(feature = "tokio")]
            wire: Vec::new(),
            #[cfg(feature = "tokio")]
            written: 0,
        }
    }
    fn fill(&mut self) -> io::Result<bool> {
        self.check()?;
        if self.offset == self.plain.len() {
            self.plain = self.conn.recv().map_err(invalid)?;
            self.offset = 0;
        }
        Ok(self.offset < self.plain.len())
    }
    fn feed(&mut self, input: &[u8]) -> io::Result<()> {
        self.failed = true;
        if input.is_empty() {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "TLS EOF without close_notify",
            ));
        }
        self.conn.feed(input).map_err(invalid)?;
        self.failed = false;
        Ok(())
    }
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }
    pub fn into_inner(self) -> S {
        self.io
    }
    pub fn take_session(&mut self) -> Option<crate::tls::ResumptionSession> {
        self.conn.take_session()
    }
    fn check(&self) -> io::Result<()> {
        if self.failed {
            Err(ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
    fn writable(&self) -> io::Result<()> {
        self.check()?;
        if self.closed
            || (self.conn.received_close_notify()
                && self.conn.negotiated_version() != Some(crate::tls::ProtocolVersion::TLSv1_3))
        {
            return Err(ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}
impl<S: Read + Write> TlsStream<S> {
    /// Complete the handshake, flushing all flights before returning.
    pub fn new(io: S, conn: Connection) -> io::Result<Self> {
        let mut s = Self::start(io, conn);
        loop {
            match s.conn.drive().map_err(invalid)? {
                Step::WantRead => s.receive()?,
                Step::WantWrite => s.flush()?,
                Step::WantSigner(Some(r)) => r.wait()?,
                Step::WantSigner(None) => std::thread::yield_now(),
                Step::Complete => {
                    s.flush()?;
                    return Ok(s);
                }
            }
        }
    }
    pub fn request_key_update(&mut self) -> io::Result<()> {
        self.writable()?;
        self.conn.request_key_update().map_err(invalid)?;
        self.flush()
    }
    fn receive(&mut self) -> io::Result<()> {
        let mut buf = [0; 16384];
        let n = loop {
            match self.io.read(&mut buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if let Err(error) = self.feed(&buf[..n]) {
            // The engine may have queued a fatal alert. Preserve the
            // original protocol error even if the peer has gone away.
            if let Ok(alert) = self.conn.pop()
                && !alert.is_empty()
            {
                let _ = self.io.write_all(&alert).and_then(|()| self.io.flush());
            }
            return Err(error);
        }
        self.failed = false;
        Ok(())
    }
    /// Shut down the write side. Reading remaining peer records is still possible.
    pub fn close(&mut self) -> io::Result<()> {
        self.check()?;
        if !self.closed {
            self.conn.close().map_err(invalid)?;
            self.closed = true;
            self.flush()?;
        }
        Ok(())
    }
}
impl<S: Read + Write> Write for TlsStream<S> {
    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        // Never resume a connection after losing part of an encrypted record.
        self.failed = true;
        let wire = self.conn.pop().map_err(invalid)?;
        self.io.write_all(&wire)?;
        self.io.flush()?;
        self.failed = false;
        Ok(())
    }
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writable()?;
        let n = buf.len().min(16384);
        if n > 0 {
            self.conn.send(&buf[..n]).map_err(invalid)?;
            self.flush()?;
        }
        Ok(n)
    }
}
impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while !self.fill()? {
            if self.conn.received_close_notify() {
                self.close()?;
                return Ok(0);
            }
            self.receive()?;
            self.flush()?;
        }
        let n = out.len().min(self.plain.len() - self.offset);
        out[..n].copy_from_slice(&self.plain[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use super::*;
    use core::{
        future::poll_fn,
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Give the executor one turn.
    async fn yield_now() {
        let mut yielded = false;
        poll_fn(|cx| {
            if yielded {
                return Poll::Ready(());
            }
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }

    /// Run `f` on a new thread and wait for it without blocking the
    /// executor. Needs no runtime, so tokio's `rt` stays out.
    async fn off_thread<T: Send + 'static>(
        f: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<T> {
        use std::sync::{Arc, Mutex};
        type Slot<T> = Mutex<(Option<T>, Option<core::task::Waker>)>;
        let slot: Arc<Slot<T>> = Arc::new(Mutex::new((None, None)));
        let done = slot.clone();
        std::thread::Builder::new()
            .name("straumr-tls-verify".into())
            .spawn(move || {
                let value = f();
                let mut slot = done.lock().unwrap_or_else(|e| e.into_inner());
                slot.0 = Some(value);
                if let Some(waker) = slot.1.take() {
                    waker.wake();
                }
            })?;
        Ok(poll_fn(|cx| {
            let mut slot = slot.lock().unwrap_or_else(|e| e.into_inner());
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

    impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
        /// Complete a client or server handshake over a Tokio stream.
        /// For STARTTLS, finish the cleartext exchange and flush it first.
        /// Apply the caller's deadline to the entire future.
        ///
        /// When the connection's verifier
        /// [blocks](crate::tls::Connection::verifier_blocks), as
        /// `SystemTrust` does on Windows, received handshake bytes are fed on
        /// a thread of their own so the executor keeps running. Cancelling
        /// the future then ends the wait, not the check.
        pub async fn new_async(io: S, conn: Connection) -> io::Result<Self> {
            let mut stream = Self::start(io, conn);
            if stream.conn.verifier_blocks() {
                return stream.handshake_off_thread().await;
            }
            poll_fn(|cx| {
                for _ in 0..32 {
                    let step = stream.conn.drive().map_err(invalid)?;
                    match step {
                        Step::WantSigner(Some(_)) => {
                            return Poll::Ready(Err(io::Error::new(
                                ErrorKind::Unsupported,
                                "TLS signer needs an external readiness driver",
                            )));
                        }
                        Step::WantSigner(None) => break,
                        _ => (),
                    }
                    // On a small duplex transport both writes can be pending.
                    // CCS and post-handshake tickets can cross other flights.
                    match stream.drain_wire(cx) {
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) if matches!(step, Step::Complete) => {
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(())) if matches!(step, Step::WantWrite) => continue,
                        Poll::Pending if stream.conn.received_close_notify() => {
                            return Poll::Pending;
                        }
                        _ => (),
                    }
                    ready!(stream.receive_async(cx))?;
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await?;
            Ok(stream)
        }

        async fn handshake_off_thread(mut self) -> io::Result<Self> {
            loop {
                let step = self.conn.drive().map_err(invalid)?;
                match step {
                    Step::WantSigner(Some(_)) => {
                        return Err(io::Error::new(
                            ErrorKind::Unsupported,
                            "TLS signer needs an external readiness driver",
                        ));
                    }
                    Step::WantSigner(None) => {
                        yield_now().await;
                        continue;
                    }
                    _ => (),
                }
                poll_fn(|cx| self.drain_wire(cx)).await?;
                match step {
                    Step::Complete => return Ok(self),
                    Step::WantRead => {}
                    _ => continue,
                }
                let input = poll_fn(|cx| {
                    let mut storage = alloc::vec![0; 16384];
                    let mut buf = ReadBuf::new(&mut storage);
                    ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
                    let n = buf.filled().len();
                    storage.truncate(n);
                    Poll::Ready(io::Result::Ok(storage))
                })
                .await?;
                if input.is_empty() {
                    self.feed(&input)?;
                    continue;
                }
                let Self {
                    io,
                    conn,
                    plain,
                    offset,
                    closed,
                    failed,
                    wire,
                    written,
                } = self;
                let (conn, result) = off_thread(move || {
                    let mut conn = conn;
                    let result = conn.feed(&input).map(|_| ());
                    (conn, result)
                })
                .await?;
                self = Self {
                    io,
                    conn,
                    plain,
                    offset,
                    closed,
                    failed,
                    wire,
                    written,
                };
                if let Err(e) = result {
                    self.failed = true;
                    poll_fn(|cx| {
                        self.send_last_alert(cx);
                        Poll::Ready(())
                    })
                    .await;
                    return Err(invalid(e));
                }
            }
        }

        // Keep the ciphertext and cursor across Pending, including when
        // the calling future is cancelled and another one takes over.
        fn drain_wire(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.check()?;
            loop {
                if self.written == self.wire.len() {
                    self.wire = self.conn.pop().map_err(invalid)?;
                    self.written = 0;
                    if self.wire.is_empty() {
                        break;
                    }
                }
                match ready!(Pin::new(&mut self.io).poll_write(cx, &self.wire[self.written..])) {
                    Ok(0) => {
                        self.failed = true;
                        return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                    }
                    Ok(n) => self.written += n,
                    Err(e) => {
                        self.failed = true;
                        return Poll::Ready(Err(e));
                    }
                }
            }
            let result = ready!(Pin::new(&mut self.io).poll_flush(cx));
            self.failed = result.is_err();
            Poll::Ready(result)
        }

        // The caller sees the protocol error, so there is no later poll to
        // finish this write. Offer the queued alert to the transport once.
        fn send_last_alert(&mut self, cx: &mut Context<'_>) {
            if let Ok(alert) = self.conn.pop() {
                self.wire.extend_from_slice(&alert);
            }
            while self.written < self.wire.len() {
                match Pin::new(&mut self.io).poll_write(cx, &self.wire[self.written..]) {
                    Poll::Ready(Ok(n)) if n > 0 => self.written += n,
                    _ => return,
                }
            }
            let _ = Pin::new(&mut self.io).poll_flush(cx);
        }

        fn receive_async(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut storage = [0; 16384];
            let mut buf = ReadBuf::new(&mut storage);
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
            let result = self.feed(buf.filled());
            if result.is_err() {
                self.send_last_alert(cx);
            }
            Poll::Ready(result)
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            for _ in 0..32 {
                // Make progress in both directions even when both peers
                // have filled the underlying transport's write buffers.
                if !this.closed
                    && let Poll::Ready(r) = this.drain_wire(cx)
                {
                    r?;
                }
                if this.fill()? {
                    let n = out.remaining().min(this.plain.len() - this.offset);
                    out.put_slice(&this.plain[this.offset..this.offset + n]);
                    this.offset += n;
                    return Poll::Ready(Ok(()));
                }
                if this.conn.received_close_notify() {
                    if this.conn.negotiated_version() == Some(crate::tls::ProtocolVersion::TLSv1_2)
                        && !this.closed
                    {
                        this.conn.close().map_err(invalid)?;
                        ready!(this.drain_wire(cx))?;
                        this.closed = true;
                    }
                    return Poll::Ready(Ok(()));
                }
                ready!(this.receive_async(cx))?;
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            this.writable()?;
            ready!(this.drain_wire(cx))?;
            let n = buf.len().min(16384);
            if n != 0 {
                this.conn.send(&buf[..n]).map_err(invalid)?;
                // Once accepted, never return Pending for these bytes.
                if let Poll::Ready(r) = this.drain_wire(cx) {
                    r?;
                }
            }
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().drain_wire(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.check()?;
            if !this.closed {
                this.conn.close().map_err(invalid)?;
                ready!(this.drain_wire(cx))?;
                this.closed = true;
            }
            Pin::new(&mut this.io).poll_shutdown(cx)
        }
    }
}
