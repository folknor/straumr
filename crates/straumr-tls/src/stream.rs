use crate::tls::codec::MAX_PLAINTEXT_FRAGMENT;
use crate::tls::{Connection, Error, Step};
use alloc::vec::Vec;
use core::fmt;
use std::io::{self, ErrorKind, Read, Write};

pub(crate) fn invalid(e: Error) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, e)
}

/// The driver's share of the quiet-peer bounds; see `tls::limits` for why
/// it counts bytes and how it relates to the engine's own counts.
use crate::tls::limits::MAX_QUIET_BYTES as MAX_QUIET;

/// TLS over blocking I/O or asynchronous I/O: tokio's `AsyncRead` and
/// `AsyncWrite` with the `tokio` feature (`new_async`), the futures-io ones
/// with the `futures-io` feature (`new_futures`). The stream implements the
/// traits of the transport it was built over, so a tokio stream goes straight
/// to tokio code. Use `close` on blocking streams, or `shutdown` (tokio) or
/// `close` (futures-io) on async ones, to deliver close_notify before
/// dropping the transport.
pub struct TlsStream<S> {
    io: S,
    conn: Connection,
    plain: Vec<u8>,
    offset: usize,
    closed: bool,
    /// The peer's close_notify was reached after the last of its data: every
    /// later read is the end of the stream.
    eof: bool,
    /// The stream's own failure latch. It cannot be read off the
    /// connection's lifecycle instead: transport I/O errors, an EOF without
    /// close_notify and the quiet-traffic limit all fail the stream before,
    /// or without, the `Connection` seeing any error.
    failed: bool,
    /// Bytes taken in since the last application data came out.
    quiet: usize,
    /// Ciphertext on its way to the transport. It trades places with the
    /// engine's output buffer on every flush (`Connection::pop_into`), so
    /// neither is freed and allocated again per record.
    wire: Vec<u8>,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    written: usize,
}

impl<S> fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsStream(..)")
    }
}

impl<S> TlsStream<S> {
    fn start(io: S, conn: Connection) -> Self {
        Self {
            io,
            conn,
            plain: Vec::new(),
            offset: 0,
            closed: false,
            eof: false,
            failed: false,
            quiet: 0,
            wire: Vec::new(),
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            written: 0,
        }
    }
    fn fill(&mut self) -> io::Result<bool> {
        self.check()?;
        if self.offset == self.plain.len() {
            // The spent buffer goes back to the engine for the next records.
            self.plain.clear();
            self.conn.recv_into(&mut self.plain).map_err(invalid)?;
            self.offset = 0;
            if !self.plain.is_empty() {
                self.quiet = 0;
            }
        }
        Ok(self.offset < self.plain.len())
    }
    /// Runs `step`, failing the stream for good if it errs: a step that
    /// stopped half way (a record fed, part of a record written) leaves
    /// nothing sound to resume. Nothing ever clears `failed`, so whatever
    /// order the steps run in, an error is never forgotten.
    fn poisoning<T>(&mut self, step: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        let result = step(self);
        if result.is_err() {
            self.failed = true; // stream-poison-site
        }
        result
    }
    /// Count received bytes against the quiet limit.
    fn hear(&mut self, n: usize) -> io::Result<()> {
        self.poisoning(|s| {
            s.quiet += n;
            if s.quiet > MAX_QUIET {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "too much TLS traffic without data",
                ));
            }
            Ok(())
        })
    }
    fn feed(&mut self, input: &[u8]) -> io::Result<()> {
        self.poisoning(|s| {
            if input.is_empty() {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "TLS EOF without close_notify",
                ));
            }
            s.hear(input.len())?;
            s.conn.feed(input).map(drop).map_err(invalid)
        })
    }
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
    /// The ALPN protocol the peer chose, or the server selected.
    pub fn protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_selected()
    }
    pub fn get_ref(&self) -> &S {
        &self.io
    }
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }
    pub fn into_inner(self) -> S {
        self.io
    }
    /// The transport, the session and the decrypted bytes nobody has read,
    /// to carry the session on over another driver, such as a blocking one.
    /// Fails while ciphertext is still queued for the transport.
    pub fn into_parts(mut self) -> io::Result<(S, Connection, Vec<u8>)> {
        self.check()?;
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        let queued = self.written < self.wire.len();
        #[cfg(not(any(feature = "tokio", feature = "futures-io")))]
        let queued = false;
        if queued || !self.conn.pop().map_err(invalid)?.is_empty() {
            return Err(io::Error::other("TLS output is still queued"));
        }
        self.plain.drain(..self.offset);
        Ok((self.io, self.conn, self.plain))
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
    /// Whether the peer's close_notify ends our write side too. TLS 1.3
    /// lets each side close on its own (RFC 8446 §6.1); every earlier
    /// version, and a session closed before it chose one, must answer with a
    /// close_notify of its own and write nothing more.
    fn peer_close_ends_writes(&self) -> bool {
        self.conn.negotiated_version() != Some(crate::tls::ProtocolVersion::TLSv1_3)
    }
    fn writable(&self) -> io::Result<()> {
        self.check()?;
        if self.closed || (self.conn.received_close_notify() && self.peer_close_ends_writes()) {
            return Err(ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
    /// Called once no decrypted data is left. Whether the stream has ended:
    /// the peer's close_notify has arrived, and both drivers then report the
    /// end of the stream, never an error. Where the version requires it, our
    /// own close_notify is queued here; the driver sends it, and a peer that
    /// already went away does not turn the end into a failure.
    fn reached_end(&mut self) -> io::Result<bool> {
        if !self.eof && self.conn.received_close_notify() {
            self.eof = true;
            if !self.closed && self.peer_close_ends_writes() {
                self.closed = true;
                self.conn.close().map_err(invalid)?;
            }
        }
        Ok(self.eof)
    }
}

/// Waits for a signer that reports no readiness handle, so the handshake can
/// only ask again. Backs off from a short first pause so that a fast device
/// is not slowed down and a slow one (a remote HSM) does not cost a core.
#[derive(Default)]
pub(crate) struct SignerWait {
    next: core::time::Duration,
}

impl SignerWait {
    const FIRST: core::time::Duration = core::time::Duration::from_micros(50);
    const LONGEST: core::time::Duration = core::time::Duration::from_millis(10);

    pub(crate) fn pause(&mut self) -> core::time::Duration {
        self.next = (self.next * 2).clamp(Self::FIRST, Self::LONGEST);
        self.next
    }
}
impl<S: Read + Write> TlsStream<S> {
    /// Complete the handshake, flushing all flights before returning.
    ///
    /// The handshake has no deadline of its own: it blocks in the
    /// transport's `read` and `write`, which a generic `Read + Write` gives
    /// this driver no way to interrupt. Bound it on the transport before the
    /// call (`TcpStream::set_read_timeout` / `set_write_timeout`, or a
    /// wrapper that fails after a deadline); a timeout surfaces as that
    /// I/O error and fails the stream. Callers with an overall budget, such
    /// as the HTTP connectors, use the asynchronous stream instead.
    pub fn new(io: S, conn: Connection) -> io::Result<Self> {
        let mut s = Self::start(io, conn);
        let mut signer = SignerWait::default();
        loop {
            match s.conn.drive().map_err(invalid)? {
                Step::WantRead => s.receive()?,
                Step::WantWrite => s.flush()?,
                Step::WantSigner(Some(r)) => r.wait()?,
                Step::WantSigner(None) => std::thread::sleep(signer.pause()),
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
    /// Writes whatever the engine has queued, without flushing the
    /// transport. Returns whether there was anything.
    fn send_queued(&mut self) -> io::Result<bool> {
        self.check()?;
        // Never resume a connection after losing part of an encrypted record.
        self.poisoning(|s| {
            s.wire.clear();
            s.conn.pop_into(&mut s.wire).map_err(invalid)?;
            let any = !s.wire.is_empty();
            s.io.write_all(&s.wire)?;
            s.wire.clear();
            Ok(any)
        })
    }
    fn receive(&mut self) -> io::Result<()> {
        let mut buf = [0; MAX_PLAINTEXT_FRAGMENT];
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
                drop(self.io.write_all(&alert).and_then(|()| self.io.flush()));
            }
            return Err(error);
        }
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
        self.send_queued()?;
        self.poisoning(|s| s.io.flush())
    }
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writable()?;
        let n = buf.len().min(MAX_PLAINTEXT_FRAGMENT);
        if n > 0 {
            self.conn.send(&buf[..n]).map_err(invalid)?;
            self.flush()?;
        }
        Ok(n)
    }
}
impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.eof {
            return Ok(0);
        }
        while !self.fill()? {
            if self.reached_end()? {
                // Our answering close_notify is a courtesy to a peer that
                // may have gone already; the stream ended either way.
                drop(self.flush());
                return Ok(0);
            }
            self.receive()?;
            // Answers the engine owes (a key update, an alert) go out now.
            if self.send_queued()? {
                self.flush()?;
            }
        }
        let n = out.len().min(self.plain.len() - self.offset);
        out[..n].copy_from_slice(&self.plain[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod asynchronous;
