use crate::tls::{Connection, Error, Step};
use alloc::vec::Vec;
use core::fmt;
use std::io::{self, ErrorKind, Read, Write};

pub(crate) fn invalid(e: Error) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, e)
}

/// Received bytes allowed without any application data coming out of them.
/// Tickets and key updates cost the peer little and give the reader nothing,
/// so there is an end to them. Well above what any handshake takes.
const MAX_QUIET: usize = 1 << 20;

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
    /// Count received bytes against the quiet limit.
    fn hear(&mut self, n: usize) -> io::Result<()> {
        self.quiet += n;
        if self.quiet > MAX_QUIET {
            self.failed = true;
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "too much TLS traffic without data",
            ));
        }
        Ok(())
    }
    fn feed(&mut self, input: &[u8]) -> io::Result<()> {
        if input.is_empty() {
            self.failed = true;
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "TLS EOF without close_notify",
            ));
        }
        self.hear(input.len())?;
        self.failed = true;
        self.conn.feed(input).map_err(invalid)?;
        self.failed = false;
        Ok(())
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
        self.wire.clear();
        self.conn.pop_into(&mut self.wire).map_err(invalid)?;
        self.io.write_all(&self.wire)?;
        self.wire.clear();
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

#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod asynchronous;
