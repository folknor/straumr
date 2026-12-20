use crate::tls::{Connection, Error, Step};
use alloc::vec::Vec;
use std::io::{self, ErrorKind, Read, Write};

pub(crate) fn invalid(e: Error) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, e)
}

/// Blocking TLS. Call close explicitly to deliver close_notify before dropping the transport.
pub struct TlsStream<S> {
    io: S,
    conn: Connection,
    plain: Vec<u8>,
    offset: usize,
    closed: bool,
    failed: bool,
}

impl<S: Read + Write> TlsStream<S> {
    /// Complete the handshake, flushing all flights before returning.
    pub fn new(io: S, conn: Connection) -> io::Result<Self> {
        let mut s = Self {
            io,
            conn,
            plain: Vec::new(),
            offset: 0,
            closed: false,
            failed: false,
        };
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
    pub fn request_key_update(&mut self) -> io::Result<()> {
        self.writable()?;
        self.conn.request_key_update().map_err(invalid)?;
        self.flush()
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
        if self.closed || self.conn.received_close_notify() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
    fn receive(&mut self) -> io::Result<()> {
        let mut buf = [0; 16384];
        let n = loop {
            match self.io.read(&mut buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        self.failed = true;
        if n == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "TLS EOF without close_notify",
            ));
        }
        if let Err(error) = self.conn.feed(&buf[..n]) {
            // The engine may have queued a fatal alert. Preserve the
            // original protocol error even if the peer has gone away.
            if let Ok(alert) = self.conn.pop()
                && !alert.is_empty()
            {
                let _ = self.io.write_all(&alert).and_then(|()| self.io.flush());
            }
            return Err(invalid(error));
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
        self.check()?;
        while self.offset == self.plain.len() {
            self.plain = self.conn.recv().map_err(invalid)?;
            self.offset = 0;
            if !self.plain.is_empty() {
                break;
            }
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
