//! Deadline-bounded transport shared by callback, stub and web interpreters.
use super::{endpoint::Endpoint, *};
use crate::TransportConfig;
use std::sync::Arc;

pub(crate) struct Conn {
    config: TransportConfig,
    drain: Duration,
    total: Deadline,
    slot: Option<std::sync::Arc<Slot>>,
    /// Connection and listener numbers to report without a slot.
    standalone: (u64, usize),
    discarded: Cell<bool>,
}

impl Conn {
    pub(crate) fn new(
        config: TransportConfig,
        drain: Duration,
        start: Instant,
        slot: Option<&std::sync::Arc<Slot>>,
        standalone: (u64, usize),
    ) -> Self {
        let total = Deadline::optional(start, config.connection_timeout);
        Self {
            config,
            drain,
            total,
            slot: slot.cloned(),
            standalone,
            discarded: Cell::new(false),
        }
    }

    pub(crate) fn now(&self) -> Instant {
        (self.config.clocks.monotonic)()
    }

    pub(super) fn slot(&self) -> Option<&Slot> {
        self.slot.as_deref()
    }

    pub(super) fn id(&self) -> u64 {
        self.slot().map_or(self.standalone.0, |s| s.id)
    }
    pub(super) fn phase(&self, phase: Phase) {
        if let Some(slot) = self.slot() {
            slot.phase(phase);
        }
    }
    /// Report a failure the driver answers itself. One that ends the
    /// connection is returned instead, and reported once by whoever owns it.
    pub(crate) fn failure(&self, phase: Phase, error: io::Error) {
        if let Some(slot) = self.slot() {
            slot.failure(phase, error);
        } else {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerFailed {
                id: self.standalone.0,
                listener: self.standalone.1,
                phase,
                kind: error.kind(),
            });
        }
    }
    pub(super) fn upload_failure(&self, error: &BodyError) {
        match self.slot() {
            Some(slot) => slot.upload_failure(error),
            None => self.failure(Phase::Body, error.error()),
        }
    }

    pub(crate) fn remaining(&self) -> Result<Duration, Cancelled> {
        let drain = match self.slot() {
            Some(slot) => slot.remaining(self.drain)?,
            None => Duration::MAX,
        };
        self.total
            .left(self.now())
            .inspect_err(|_| self.phase(Phase::Connection))
            .map_err(|_| Cancelled::ConnectionDeadline)
            .map(|d| d.min(drain))
    }

    pub(crate) fn left(&self, deadline: Deadline) -> io::Result<Duration> {
        let outer = self.remaining()?;
        Ok(outer.min(deadline.left(self.now())?))
    }

    // Budget every attempt including flush and retries, and recheck after
    // successful I/O. Socket timer rounding may wake us before expiry.
    pub(crate) fn attempt<S: Stream, T>(
        &self,
        stream: &mut S,
        deadline: Deadline,
        reading: bool,
        op: impl FnMut(&mut S) -> io::Result<T>,
    ) -> io::Result<T> {
        match self.slot().filter(|slot| reading && slot.reading_head()) {
            Some(slot) => {
                let woken = || {
                    slot.woken()
                        .then(|| io::ErrorKind::ConnectionAborted.into())
                };
                self.watched(stream, deadline, reading, Some(&woken), op)
            }
            None => self.watched(stream, deadline, reading, None, op),
        }
    }

    /// An attempt that also ends when `stop` has an error for it, looked at
    /// once per read slice. The slice bounds the wait alone: bytes a read has
    /// taken from the socket are delivered however long it took.
    fn watched<S: Stream, T>(
        &self,
        stream: &mut S,
        deadline: Deadline,
        reading: bool,
        stop: Option<&dyn Fn() -> Option<io::Error>>,
        mut op: impl FnMut(&mut S) -> io::Result<T>,
    ) -> io::Result<T> {
        crate::time::socket_attempt(
            || match stop.and_then(|stop| stop()) {
                Some(error) => Err(error),
                None => self.left(deadline),
            },
            |budget| {
                if reading {
                    let slice = self.config.read_slice.get();
                    let budget = if stop.is_some() {
                        budget.min(slice)
                    } else {
                        budget
                    };
                    stream.read_timeout(budget)?;
                } else {
                    stream.write_timeout(budget)?;
                }
                let result = op(stream);
                self.left(deadline)?;
                Ok(result)
            },
        )
    }

    pub(crate) fn output(
        &self,
        stream: &mut impl Stream,
        deadline: Deadline,
        parts: &[&[u8]],
    ) -> io::Result<()> {
        for mut data in parts.iter().copied() {
            while !data.is_empty() {
                let n = self.attempt(stream, deadline, false, |s| s.write(data))?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                data = &data[n..];
            }
        }
        self.attempt(stream, deadline, false, Write::flush)
    }

    /// The longest a read may go without looking at anything else.
    #[cfg(feature = "web")]
    pub(crate) fn read_slice(&self) -> Duration {
        self.config
            .read_slice
            .get()
            .min(crate::time::MAX_OS_TIMEOUT)
    }

    pub(crate) fn write_deadline(&self) -> Deadline {
        Deadline::new(self.now(), self.config.write_timeout)
    }

    pub(crate) fn date(&self) -> crate::HttpDate {
        self.config.clocks.date()
    }

    // Half-close even with no discard budget. A peer uploading past either
    // cap may still see a reset. Successful flush never proves delivery.
    pub(crate) fn close(&self, stream: &mut impl Stream, unread: bool) -> io::Result<()> {
        self.phase(Phase::Linger);
        let policy = Closing::new(
            self.config,
            self.now(),
            self.remaining()?,
            unread || self.discarded.get(),
        );
        let setup = stream.write_timeout(policy.write);
        let finish = stream.finish_writing();
        setup?;
        finish?;
        let Some((deadline, mut left)) = policy.discard else {
            return Ok(());
        };
        let mut buf = [0; crate::DISCARD_BLOCK];
        while left > 0 {
            let n = left.min(buf.len());
            match self.attempt(stream, deadline, true, |s| s.read(&mut buf[..n])) {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                // A TLS peer often leaves without close_notify once it has the
                // response. Nothing it sent here is used, so nothing is lost.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => {
                    self.remaining()?;
                    self.failure(Phase::Linger, e);
                    return Ok(());
                }
            }
        }
        if let Some(slot) = self.slot() {
            slot.emit(ListenerEvent::LingerLimit { id: self.id() });
        } else {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerLingerLimit {
                id: self.id()
            });
        }
        Ok(())
    }
}

/// A half-close and any discard share a start time. With zero linger
/// we still owe the peer a FIN or a TLS close_notify.
pub(crate) struct Closing {
    pub write: Duration,
    pub discard: Option<(Deadline, usize)>,
}

impl Closing {
    pub(crate) fn new(
        cfg: TransportConfig,
        now: Instant,
        remaining: Duration,
        unread: bool,
    ) -> Self {
        let linger = cfg.linger_timeout;
        let write = cfg
            .write_timeout
            .min(remaining)
            .min(crate::time::MAX_OS_TIMEOUT);
        Self {
            write: if linger.is_zero() {
                write
            } else {
                write.min(linger)
            }
            .max(Duration::from_nanos(1)),
            discard: (unread && !linger.is_zero())
                .then(|| (Deadline::new(now, linger.min(remaining)), cfg.linger_bytes)),
        }
    }
}
#[cfg(unix)]
impl Stream for std::os::unix::net::UnixStream {
    fn read_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(d))
    }
    fn write_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(d))
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

/// What carries an admitted connection.
pub(crate) enum Transport {
    Plain(Endpoint),
    #[cfg(feature = "tls")]
    Tls(
        Box<std::cell::RefCell<crate::tls::Stream>>,
        Arc<crate::tls::Info>,
    ),
}
impl Transport {
    fn stream(
        &self,
        op: &mut dyn FnMut(&mut dyn Stream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => op(&mut &*socket),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => op(&mut *stream.borrow_mut()),
        }
    }
}
impl Read for &Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream(&mut |s| s.read(buf))
    }
}
impl Write for &Transport {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream(&mut |s| s.write(data))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream(&mut |s| s.flush().map(|()| 0)).map(drop)
    }
}
impl Stream for &Transport {
    fn read_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.stream(&mut |s| s.read_timeout(d).map(|()| 0))
            .map(drop)
    }
    fn write_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.stream(&mut |s| s.write_timeout(d).map(|()| 0))
            .map(drop)
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.stream(&mut |s| s.finish_writing().map(|()| 0))
            .map(drop)
    }
}

impl Transport {
    pub(super) fn open(conn: &Conn, slot: &Arc<Slot>, _handshake: Duration) -> io::Result<Self> {
        #[cfg(feature = "tls")]
        if let endpoint::Security::Tls(acceptor) = slot.socket().security() {
            conn.phase(Phase::Handshake);
            let end = Deadline::new(conn.now(), _handshake);
            // Taken before the clock is read again, so that a pause between the
            // two cannot make the deadline earlier than either budget.
            let left = conn.left(end)?;
            let stream = crate::tls::Stream::accept(
                acceptor.connection()?,
                slot.tcp().ok_or(io::ErrorKind::Unsupported)?,
                Some(Arc::clone(slot)),
                Deadline::new(conn.now(), left),
                conn.config.clocks.monotonic,
            );
            // Name the connection's own budget if that is what ran out.
            conn.remaining()?;
            let stream = stream?;
            // The last flight can be done just too late.
            conn.left(end)?;
            let info = Arc::clone(stream.info());
            return Ok(Self::Tls(Box::new(std::cell::RefCell::new(stream)), info));
        }
        #[cfg(not(feature = "tls"))]
        let _ = conn;
        Ok(Self::Plain(slot.socket().clone()))
    }

    #[cfg(feature = "tls")]
    pub(crate) fn info(&self) -> Option<&Arc<crate::tls::Info>> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(_, info) => Some(info),
        }
    }

    fn try_read(
        &self,
        buf: &mut [u8],
        _write: Duration,
        _reads: &mut usize,
    ) -> io::Result<Option<usize>> {
        match self {
            Self::Plain(socket) => socket.try_read(buf),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().try_read(buf, _write, _reads),
        }
    }
}

impl Conn {
    // Peeking would hide FIN behind unconsumed data indefinitely.
    pub(super) fn probe(&self, stream: &Transport) -> io::Result<()> {
        let mut buf = [0; crate::DISCARD_BLOCK];
        let end = self.write_deadline();
        let mut reads = crate::PROBE_READS;
        for _ in 0..crate::PROBE_READS {
            match stream.try_read(&mut buf, self.left(end)?, &mut reads) {
                Ok(Some(0)) => return Err(io::ErrorKind::ConnectionAborted.into()),
                Ok(Some(_)) => self.discarded.set(true),
                Ok(None) => break,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(feature = "web")]
pub(crate) struct Socket<S> {
    pub stream: S,
    pub(crate) io: Conn,
    /// Budget for each read of an asynchronous response source.
    pub(crate) silence: Duration,
}
#[cfg(feature = "web")]
impl Socket<Transport> {
    pub(crate) fn open(
        slot: &Arc<Slot>,
        cfg: TransportConfig,
        admission: crate::Admission,
        start: Instant,
        silence: Duration,
    ) -> io::Result<Self> {
        let io = Conn::new(cfg, admission.drain_timeout, start, Some(slot), (0, 0));
        let stream = Transport::open(&io, slot, admission.handshake_timeout)?;
        Ok(Self {
            stream,
            io,
            silence,
        })
    }
    pub fn slot(&self) -> &Slot {
        self.io.slot().expect("admitted connection")
    }
    pub fn now(&self) -> Instant {
        self.io.now()
    }
    pub fn remaining(&self) -> Result<Duration, Cancelled> {
        self.io.remaining()
    }
    /// When `connection_timeout` ends the connection.
    pub fn total(&self) -> Deadline {
        self.io.total
    }
    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut reads = crate::PROBE_READS;
        let result = self.stream.try_read(
            buf,
            self.remaining()?.min(self.io.config.write_timeout),
            &mut reads,
        );
        self.remaining()?;
        result
    }
    pub fn read(&self, buf: &mut [u8], d: Deadline) -> io::Result<usize> {
        self.io.attempt(&mut &self.stream, d, true, |s| s.read(buf))
    }
    /// A read that gives up once `stop` has an error for it.
    pub fn read_unless(
        &self,
        buf: &mut [u8],
        d: Deadline,
        stop: &dyn Fn() -> Option<io::Error>,
    ) -> io::Result<usize> {
        self.io
            .watched(&mut &self.stream, d, true, Some(stop), |s| s.read(buf))
    }
    pub fn write(&self, data: &[u8], d: Deadline) -> io::Result<()> {
        self.io.output(&mut &self.stream, d, &[data])
    }
    pub fn close(&self, unread: bool) -> io::Result<()> {
        let result = self.io.close(&mut &self.stream, unread);
        if self.slot().woken() {
            return Ok(());
        }
        result
    }
}
