use crate::tls::limits::{DRIVER_READ_CHUNK, DRIVER_WRITE_CHUNK};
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

/// TLS failures, including the first cause replayed on subsequent operations,
/// can be inspected with
/// `error.get_ref().and_then(|e| e.downcast_ref::<straumr_tls::tls::Error>())`.
///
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
    /// The stream's own failure latch, holding the first cause. It cannot
    /// be read off the connection's lifecycle instead: transport I/O
    /// errors, an EOF without close_notify and the quiet-traffic limit all
    /// fail the stream before, or without, the `Connection` seeing any
    /// error.
    failed: Option<Failure>,
    /// Bytes taken in since the last application data came out.
    quiet: usize,
    /// Ciphertext on its way to the transport.
    wire: WireQueue,
}

/// The first error that failed a stream. `io::Error` is not `Clone`, so
/// every later operation reports a new error of the same kind and message.
enum Failure {
    Tls(ErrorKind, Error),
    Transport(ErrorKind, alloc::string::String),
}

impl Failure {
    fn capture(e: &io::Error) -> Self {
        match e.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
            Some(tls) => Self::Tls(e.kind(), tls.clone()),
            None => Self::Transport(e.kind(), alloc::string::ToString::to_string(e)),
        }
    }

    fn error(&self) -> io::Error {
        match self {
            Self::Tls(kind, e) => io::Error::new(*kind, e.clone()),
            Self::Transport(kind, message) => io::Error::new(
                *kind,
                alloc::format!("TLS stream failed earlier: {message}"),
            ),
        }
    }
}

#[test]
fn latched_tls_causes_are_downcastable() {
    for (kind, cause) in [
        (ErrorKind::UnexpectedEof, Error::Truncated),
        (ErrorKind::InvalidData, Error::QuietLimit),
        (ErrorKind::InvalidData, Error::BadCertificate),
    ] {
        let cfg = crate::tls::Config::builder()
            .server_name("tls.example")
            .build()
            .unwrap();
        let mut stream = TlsStream::start((), Connection::client(&cfg).unwrap());
        let first = match cause {
            Error::Truncated => stream.feed(&[]),
            Error::QuietLimit => stream.hear(MAX_QUIET + 1),
            _ => stream.poisoning(|_| Err(invalid(cause.clone()))),
        };
        for e in [
            first.unwrap_err(),
            stream.check().unwrap_err(),
            stream.fill().unwrap_err(),
        ] {
            assert_eq!(e.kind(), kind);
            assert_eq!(e.get_ref().unwrap().downcast_ref::<Error>(), Some(&cause));
        }
    }
}

/// Ciphertext the engine queued, and how much of it the transport has
/// taken. One rule for both drivers: the unsent suffix `buf[written..]`
/// stays here until the transport accepts it, across a blocking error and
/// an async `Pending` alike.
#[derive(Default)]
struct WireQueue {
    buf: Vec<u8>,
    written: usize,
}

impl WireQueue {
    /// Whether every queued byte reached the transport.
    fn drained(&self) -> bool {
        self.written == self.buf.len()
    }
    /// The bytes the transport has not taken yet.
    fn pending(&self) -> &[u8] {
        &self.buf[self.written..]
    }
    fn advance(&mut self, n: usize) {
        self.written += n;
    }
    /// Takes what the engine queued. A spent buffer goes back to the engine
    /// for the next records and its output buffer comes out (the two trade
    /// places, so neither is freed and allocated again per record); an
    /// unspent suffix stays first, with the new records appended behind it.
    fn refill(&mut self, conn: &mut Connection) -> Result<(), Error> {
        if self.drained() {
            self.buf.clear();
            self.written = 0;
        }
        conn.pop_into(&mut self.buf).map(drop)
    }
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
            failed: None,
            quiet: 0,
            wire: WireQueue::default(),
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
    /// order the steps run in, an error is never forgotten, and the first
    /// cause is the one every later operation reports.
    fn poisoning<T>(&mut self, step: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        let result = step(self);
        if let Err(e) = &result
            && self.failed.is_none()
        {
            let failure = Failure::capture(e);
            self.failed = Some(failure); // stream-poison-site
        }
        result
    }
    /// Count received bytes against the quiet limit.
    fn hear(&mut self, n: usize) -> io::Result<()> {
        self.poisoning(|s| {
            s.quiet += n;
            if s.quiet > MAX_QUIET {
                return Err(io::Error::new(ErrorKind::InvalidData, Error::QuietLimit));
            }
            Ok(())
        })
    }
    fn feed(&mut self, input: &[u8]) -> io::Result<()> {
        self.poisoning(|s| {
            if input.is_empty() {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, Error::Truncated));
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
    /// Fails while ciphertext is still queued for the transport. Success
    /// means the transport accepted every byte of ciphertext, not that it
    /// flushed them: flush first if that matters.
    pub fn into_parts(mut self) -> io::Result<(S, Connection, Vec<u8>)> {
        self.check()?;
        if !self.wire.drained() || self.conn.pending_output() != 0 {
            return Err(io::Error::other(Error::OutputQueued));
        }
        self.plain.drain(..self.offset);
        Ok((self.io, self.conn, self.plain))
    }
    pub fn take_session(&mut self) -> Option<crate::tls::ResumptionSession> {
        self.conn.take_session()
    }
    fn check(&self) -> io::Result<()> {
        match &self.failed {
            Some(failure) => Err(failure.error()),
            None => Ok(()),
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
            s.wire.refill(&mut s.conn).map_err(invalid)?;
            let any = !s.wire.drained();
            while !s.wire.drained() {
                match s.io.write(s.wire.pending()) {
                    Ok(0) => return Err(ErrorKind::WriteZero.into()),
                    Ok(n) => s.wire.advance(n),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(any)
        })
    }
    /// Flushes the transport, retrying an interrupted flush.
    fn flush_transport(&mut self) -> io::Result<()> {
        self.poisoning(|s| {
            loop {
                match s.io.flush() {
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    result => return result,
                }
            }
        })
    }
    fn receive(&mut self) -> io::Result<()> {
        let mut buf = [0; DRIVER_READ_CHUNK];
        let n = loop {
            match self.io.read(&mut buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if let Err(error) = self.feed(&buf[..n]) {
            // The engine may have queued a fatal alert. Preserve the
            // original protocol error even if the peer has gone away.
            // It goes behind any unsent suffix, so the peer never sees a
            // record cut short.
            if self.wire.refill(&mut self.conn).is_ok() {
                drop(
                    self.io
                        .write_all(self.wire.pending())
                        .and_then(|()| self.io.flush()),
                );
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
        self.flush_transport()
    }
    /// Once the engine has accepted the bytes they are written: the count
    /// is returned even when pushing their records to the transport then
    /// fails, since the peer may already hold them. That failure is
    /// latched and reported by the next write, flush, close or read.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writable()?;
        // Earlier output that cannot be delivered fails this call before
        // any of `buf` is taken.
        self.send_queued()?;
        let n = buf.len().min(DRIVER_WRITE_CHUNK);
        if n > 0 {
            self.conn.send(&buf[..n]).map_err(invalid)?;
            drop(self.flush());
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
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod reactorless;
