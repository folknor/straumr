//! Deadline-bounded transport shared by callback, stub and web interpreters.
use super::{endpoint::Endpoint, *};
use crate::{
    TransportConfig,
    time::{MAX_WAIT, left},
};
use std::sync::Arc;

/// What ends a connection whatever it does: a stop of the server, or its own
/// time. It can be asked without the connection.
#[derive(Clone)]
pub(crate) struct Life {
    slot: Option<Arc<Slot>>,
    total: Deadline,
    clock: fn() -> Instant,
}
impl Life {
    pub(crate) fn new(config: &TransportConfig, start: Instant, slot: Option<&Arc<Slot>>) -> Self {
        Self {
            slot: slot.cloned(),
            total: Deadline::after(start, config.connection_timeout.unwrap_or(Duration::MAX)),
            clock: config.clocks.monotonic,
        }
    }
    /// When `connection_timeout` ends the connection.
    #[cfg(feature = "web")]
    pub(crate) fn total(&self) -> Deadline {
        self.total
    }
    /// The time, and the end by what is known now, from one clock sample.
    pub(crate) fn budget(&self) -> Result<(Instant, Deadline), Cancelled> {
        let (now, drain) = match &self.slot {
            Some(slot) => slot.check(self.clock)?,
            None => ((self.clock)(), Deadline::NEVER),
        };
        if self.total.passed(now) {
            return Err(Cancelled::ConnectionDeadline);
        }
        Ok((now, self.total.min(drain)))
    }
}

pub(crate) struct Conn {
    config: TransportConfig,
    life: Life,
    /// Whom to report for.
    whose: Whose,
    /// What the connection is doing. A slot says so to other threads too.
    phase: Cell<Phase>,
    discarded: Cell<bool>,
    /// The stream returned EOF or a permanent read error.
    ended: Cell<bool>,
}

impl Conn {
    pub(crate) fn new(
        config: TransportConfig,
        start: Instant,
        slot: Option<&std::sync::Arc<Slot>>,
        whose: Whose,
    ) -> Self {
        Self {
            config,
            life: Life::new(&config, start, slot),
            whose: slot.map_or(whose, |slot| slot.whose.clone()),
            phase: Cell::new(Phase::Setup),
            discarded: Cell::new(false),
            ended: Cell::new(false),
        }
    }

    pub(crate) fn now(&self) -> Instant {
        (self.config.clocks.monotonic)()
    }

    pub(super) fn slot(&self) -> Option<&Slot> {
        self.life.slot.as_deref()
    }

    pub(super) fn id(&self) -> u64 {
        self.whose.id
    }
    pub(crate) fn phase(&self, phase: Phase) {
        self.phase.set(phase);
        if let Some(slot) = self.slot() {
            slot.phase(phase);
        }
    }
    pub(crate) fn current(&self) -> Phase {
        self.phase.get()
    }
    /// Report a failure the driver answers itself. One that ends the
    /// connection is returned instead, and reported once by whoever owns it.
    pub(crate) fn failure(&self, phase: Phase, failed: Failed) {
        self.whose.failure(phase, failed);
    }
    pub(super) fn upload_failure(&self, error: &BodyError) {
        self.whose.upload_failure(error);
    }

    /// Take one clock sample for all the deadlines on an operation.
    fn budget(&self) -> Result<(Instant, Deadline), Cancelled> {
        self.life.budget().inspect_err(|reason| {
            if *reason == Cancelled::ConnectionDeadline {
                self.phase(Phase::Connection);
            }
        })
    }
    #[cfg(feature = "web")]
    pub(crate) fn life(&self) -> &Life {
        &self.life
    }

    pub(crate) fn remaining(&self) -> Result<Duration, Cancelled> {
        let (now, end) = self.budget()?;
        Ok(end.left(now))
    }

    pub(crate) fn left(&self, deadline: Deadline) -> io::Result<Duration> {
        let (now, end) = self.budget()?;
        left(deadline.min(end), now)
    }

    /// Budget every attempt including flush and retries, and recheck after
    /// successful I/O. What ended the stream for good is not blamed on
    /// `deadline`, however late it is: that would call for an answer, on a
    /// connection that is dead. It is blamed on the connection's own end,
    /// which may have caused it.
    fn attempt<T>(
        &self,
        deadline: Deadline,
        stop: Option<&dyn Fn() -> Option<io::Error>>,
        mut op: impl FnMut(Duration) -> io::Result<T>,
    ) -> io::Result<T> {
        crate::time::retry(
            || match stop.and_then(|stop| stop()) {
                Some(error) => Err(error),
                None => self.left(deadline),
            },
            |left| match op(left) {
                Ok(done) => self.left(deadline).map(|_| done),
                Err(error) => Err(self.blame(error)),
            },
        )
    }

    /// A failure of the stream, or the end of the connection behind it. Not if
    /// the server had ended the wait already. It is never a budget of this
    /// connection, see [`of_stream`](crate::time::of_stream), so every error of a
    /// stream comes through here, and none of [`left`](Self::left) does.
    /// Whatever can be tried again stays as it is, and so does a failure of a
    /// head that no end of the connection can have caused. Later there may be
    /// nobody who wants to know of that, as in a goodbye.
    pub(crate) fn blame(&self, error: io::Error) -> io::Error {
        use io::ErrorKind::{Interrupted, WouldBlock};
        let error = crate::time::of_stream(error);
        if self.current() == Phase::Head && crate::failure::stands(&error) {
            return error;
        }
        match self.remaining() {
            Err(reason)
                if !matches!(error.kind(), WouldBlock | Interrupted)
                    && !crate::failure::cut_short(&error) =>
            {
                reason.into()
            }
            _ => error,
        }
    }

    /// Whether the read of a head has given this, or the server has ended it,
    /// see [`settle`](crate::failure::settle). Nothing else is changed.
    pub(crate) fn settle<T>(&self, read: io::Result<T>) -> io::Result<T> {
        let called_back = || self.slot().is_some_and(Slot::called_back);
        crate::failure::settle(read, called_back)
    }

    /// The read of a head is still to be [settled](Self::settle).
    pub(crate) fn read(
        &self,
        stream: &mut impl Stream,
        deadline: Deadline,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        match self.slot().filter(|slot| slot.reading_head()) {
            Some(slot) => {
                let woken = || slot.woken().then(|| crate::failure::CutShort.into());
                self.read_unless(stream, deadline, Some(&woken), buf)
            }
            None => self.read_unless(stream, deadline, None, buf),
        }
    }

    /// A read that also ends when `stop` has an error for it, looked at once
    /// per read slice. The slice bounds the wait alone: bytes a read has
    /// taken from the socket are delivered however long it took.
    fn read_unless(
        &self,
        stream: &mut impl Stream,
        deadline: Deadline,
        stop: Option<&dyn Fn() -> Option<io::Error>>,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        let slice = match stop {
            Some(_) => self.read_slice(),
            None => MAX_WAIT,
        };
        self.attempt(deadline, stop, |left| {
            let result = stream.read_within(buf, left.min(slice), left);
            if !buf.is_empty() || result.is_err() {
                self.note(&result);
            }
            result
        })
    }

    /// Remember if that was the last there is to read, before anything else is
    /// made of it.
    pub(crate) fn note(&self, read: &io::Result<usize>) {
        use io::ErrorKind::{Interrupted, WouldBlock};
        let last = match read {
            Ok(n) => *n == 0,
            Err(error) => !matches!(error.kind(), WouldBlock | Interrupted),
        };
        if last {
            self.ended.set(true);
        }
    }

    pub(crate) fn output(
        &self,
        stream: &mut impl Stream,
        deadline: Deadline,
        parts: &[&[u8]],
    ) -> io::Result<()> {
        for mut data in parts.iter().copied() {
            while !data.is_empty() {
                let n = self.attempt(deadline, None, |left| stream.write_within(data, left))?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                data = &data[n..];
            }
        }
        self.attempt(deadline, None, |left| stream.flush_within(left))
    }

    /// The longest a read may go without looking at anything else.
    pub(crate) fn read_slice(&self) -> Duration {
        straumr_time::wait_step(self.config.read_slice.get())
    }

    pub(crate) fn write_deadline(&self) -> Deadline {
        Deadline::after(self.now(), self.config.write_timeout)
    }

    /// Whether there is nothing more to read, and nobody may try.
    #[cfg(feature = "web")]
    pub(crate) fn ended(&self) -> bool {
        self.ended.get()
    }

    #[cfg(feature = "web")]
    pub(crate) fn write_timeout(&self) -> Duration {
        self.config.write_timeout
    }

    pub(crate) fn date(&self) -> crate::HttpDate {
        self.config.clocks.date()
    }

    /// Close a connection that is done. What goes wrong with that during a
    /// stop or an eviction is no failure of the connection's, and neither is
    /// it that there was no time left: the server ends it itself.
    pub(crate) fn close(&self, stream: &mut impl Stream, unread: bool) -> io::Result<()> {
        let result = self.say_goodbye(stream, unread);
        if self.slot().is_some_and(Slot::woken) {
            return Ok(());
        }
        result
    }

    // Half-close even with no discard budget. A peer uploading past either
    // cap may still see a reset. Successful flush never proves delivery.
    fn say_goodbye(&self, stream: &mut impl Stream, unread: bool) -> io::Result<()> {
        self.phase(Phase::Linger);
        let shut = self.slot().is_some_and(Slot::closing);
        let (now, outer) = self.budget()?;
        if shut {
            return Ok(());
        }
        let policy = Closing::new(
            self.config,
            now,
            outer,
            (unread || self.discarded.get()) && !self.ended.get(),
        );
        stream
            .finish_writing(policy.end.left(now))
            .map_err(|error| self.blame(error))?;
        self.left(policy.end)?;
        let Some((deadline, mut left)) = policy.discard else {
            return Ok(());
        };
        let mut buf = [0; crate::DISCARD_BLOCK];
        while left > 0 {
            let n = left.min(buf.len());
            match self.read(stream, deadline, &mut buf[..n]) {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                // A TLS peer often leaves without close_notify once it has the
                // response. Nothing it sent here is used, so nothing is lost.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => {
                    self.remaining()?;
                    self.failure(Phase::Linger, Failed::wire(e));
                    return Ok(());
                }
            }
        }
        self.whose.linger_limit();
        Ok(())
    }
}

/// A half-close and any discard share a start time. With zero linger
/// we still owe the peer a FIN or a TLS close_notify.
pub(crate) struct Closing {
    /// Never quite over at once: the FIN itself takes no time.
    pub end: Deadline,
    pub discard: Option<(Deadline, usize)>,
}

impl Closing {
    pub(crate) fn new(cfg: TransportConfig, now: Instant, outer: Deadline, unread: bool) -> Self {
        let linger = cfg.linger_timeout;
        let write = if linger.is_zero() {
            cfg.write_timeout
        } else {
            cfg.write_timeout.min(linger)
        };
        Self {
            end: Deadline::after(now, write.max(Duration::from_nanos(1))).min(outer),
            discard: (unread && !linger.is_zero())
                .then(|| (Deadline::after(now, linger).min(outer), cfg.linger_bytes)),
        }
    }
}

/// What carries an admitted connection.
pub(crate) enum Transport {
    Plain(Endpoint),
    /// What a parked session sends does not wait for the peer.
    #[cfg(feature = "web")]
    Queued(Endpoint, Arc<crate::web::outbox::Outbox>),
    #[cfg(feature = "tls")]
    Tls(
        Box<std::cell::RefCell<crate::tls::Stream>>,
        Arc<crate::tls::Info>,
    ),
}
impl Transport {
    fn with<T>(&self, op: impl FnOnce(&mut dyn Stream) -> T) -> T {
        match self {
            Self::Plain(socket) => op(&mut &*socket),
            #[cfg(feature = "web")]
            Self::Queued(socket, outbox) => op(&mut Queued(socket, outbox)),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => op(&mut *stream.borrow_mut()),
        }
    }
}
impl Stream for &Transport {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, left: Duration) -> io::Result<usize> {
        self.with(|s| s.read_within(buf, wait, left))
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        self.with(|s| s.write_within(data, left))
    }
    fn flush_within(&mut self, left: Duration) -> io::Result<()> {
        self.with(|s| s.flush_within(left))
    }
    fn finish_writing(&mut self, left: Duration) -> io::Result<()> {
        self.with(|s| s.finish_writing(left))
    }
}

#[cfg(feature = "web")]
struct Queued<'a>(&'a Endpoint, &'a Arc<crate::web::outbox::Outbox>);
#[cfg(feature = "web")]
impl Stream for Queued<'_> {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, left: Duration) -> io::Result<usize> {
        let mut socket = self.0;
        socket.read_within(buf, wait, left)
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        let end = Deadline::after(self.1.now(), left);
        if let Some(n) = self.1.push(data, left)? {
            return Ok(n);
        }
        let mut socket = self.0;
        socket.write_within(data, end.left(self.1.now()))
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        self.1.check()
    }
    fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
        self.1.finish()
    }
}

impl Transport {
    /// From here on, all output goes through `outbox`.
    #[cfg(feature = "web")]
    pub(crate) fn queue(self, outbox: Arc<crate::web::outbox::Outbox>) -> Self {
        match self {
            Self::Plain(socket) | Self::Queued(socket, _) => Self::Queued(socket, outbox),
            #[cfg(feature = "tls")]
            Self::Tls(stream, info) => {
                stream.borrow_mut().queue(outbox);
                Self::Tls(stream, info)
            }
        }
    }

    /// With HTTP/2 on offer if the driver speaks it.
    pub(super) fn open(
        conn: &Conn,
        slot: &Arc<Slot>,
        _handshake: Duration,
        _http2: bool,
    ) -> Result<Self, Failed> {
        #[cfg(feature = "tls")]
        if let endpoint::Security::Tls(acceptor) = slot.socket().security() {
            conn.phase(Phase::Handshake);
            let end = Deadline::after(conn.now(), _handshake);
            conn.left(end).map_err(Failed::wire)?;
            let tcp = slot.tcp().ok_or(io::ErrorKind::Unsupported);
            let stream = crate::tls::Stream::accept(
                acceptor.connection(_http2),
                tcp.map_err(|kind| Failed::internal(kind.into()))?,
                Some(Arc::clone(slot)),
                end.min(conn.life.total),
                conn.config.clocks.monotonic,
            );
            let stream = stream.map_err(Failed::wire);
            // Name the connection's own budget if that is what ran out, but not
            // if the server had ended the handshake before.
            if !stream.as_ref().is_err_and(Failed::cut_short) {
                conn.remaining()?;
            }
            let stream = stream?;
            // The last flight can be done just too late.
            conn.left(end).map_err(Failed::wire)?;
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
            #[cfg(feature = "web")]
            Self::Queued(..) => None,
            Self::Plain(_) => None,
            Self::Tls(_, info) => Some(info),
        }
    }

    fn try_read(
        &self,
        buf: &mut [u8],
        _left: Duration,
        _reads: &mut usize,
    ) -> io::Result<Option<usize>> {
        match self {
            Self::Plain(socket) => socket.try_read(buf),
            #[cfg(feature = "web")]
            Self::Queued(socket, _) => socket.try_read(buf),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().try_read(buf, _left, _reads),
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
            // This waits for nothing, not even for room for what TLS has
            // to answer.
            let (now, outer) = self.budget()?;
            let write = end.min(outer).left(now);
            match stream.try_read(&mut buf, write, &mut reads) {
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
    /// How often to ask a quiet event stream among them for a heartbeat.
    pub(crate) heartbeat: Option<Duration>,
    /// Whether to look at the peer while such a source, or a handler, has
    /// nothing.
    pub(crate) on_disconnect: crate::web::OnDisconnect,
    /// What those looks have found. It comes before anything the stream has.
    pub(crate) ahead: crate::web::ahead::Ahead,
}
#[cfg(feature = "web")]
impl<S> Socket<S> {
    /// Read what is there already, if there is any.
    pub(crate) fn held(&mut self, buf: &mut [u8], d: Deadline) -> io::Result<Option<usize>> {
        if self.ahead.rest().is_empty() || buf.is_empty() {
            return Ok(None);
        }
        self.io.left(d)?;
        Ok(Some(self.ahead.take(buf)))
    }
}
#[cfg(feature = "web")]
impl Socket<Transport> {
    pub(crate) fn open(
        slot: &Arc<Slot>,
        admission: crate::Admission,
        start: Instant,
        web: &crate::web::Config,
    ) -> Result<Self, Failed> {
        let io = Conn::new(web.transport, start, Some(slot), Whose::default());
        let stream = Transport::open(&io, slot, admission.handshake_timeout, web.http2.is_some())?;
        Ok(Self {
            stream,
            io,
            silence: web.silence,
            heartbeat: web.beat(),
            on_disconnect: web.on_disconnect,
            ahead: Default::default(),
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
    pub fn write_timeout(&self) -> Duration {
        self.io.write_timeout()
    }
    pub fn total(&self) -> Deadline {
        self.io.life.total
    }
    /// Read what has arrived. TLS may have to answer it. For a parked session that
    /// has until `end` and no longer than a `write` may take, and otherwise the
    /// next output takes along what there is no room for, see
    /// [`offer`](Self::offer).
    pub fn try_read(
        &mut self,
        buf: &mut [u8],
        end: Deadline,
        write: Duration,
    ) -> io::Result<Option<usize>> {
        match self.held(buf, end)? {
            None => {
                let left = self.io.left(end)?.min(write);
                self.arrived(buf, left, &mut { crate::PROBE_READS })
            }
            held => Ok(held),
        }
    }
    /// The same past what a look has found before, in as many `reads` of the
    /// socket at most.
    pub fn arrived(
        &self,
        buf: &mut [u8],
        left: Duration,
        reads: &mut usize,
    ) -> io::Result<Option<usize>> {
        let read = self.stream.try_read(buf, left, reads);
        let read = read.map_err(|error| self.io.blame(error))?;
        self.remaining()?;
        Ok(read)
    }
    /// Send what TLS owes the peer, as far as there is room. Whether to come back
    /// once there is more.
    pub fn offer(&self) -> io::Result<bool> {
        self.at_once(|stream| match stream {
            Transport::Plain(_) | Transport::Queued(..) => Ok(false),
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().offer(),
        })
    }
    /// Read what is there, in any number of reads of the socket. Whether TLS has
    /// output then that needs room.
    pub fn read_at_once(&mut self, buf: &mut [u8]) -> io::Result<(Option<usize>, bool)> {
        if let Some(n) = self.held(buf, Deadline::NEVER)? {
            return Ok((Some(n), false));
        }
        self.at_once(|stream| match stream {
            Transport::Plain(socket) | Transport::Queued(socket, _) => {
                Ok((socket.try_read(buf)?, false))
            }
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().read_at_once(buf),
        })
    }
    /// Write what there is room for. `None` if there is none.
    pub fn write_at_once(&self, data: &[u8]) -> io::Result<Option<usize>> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) | Transport::Queued(socket, _) => socket.try_write(data),
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().write_at_once(data),
        })
    }
    pub fn flush_at_once(&self) -> io::Result<Option<()>> {
        self.at_once(|stream| match stream {
            Transport::Plain(_) | Transport::Queued(..) => Ok(Some(())),
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().flush_at_once(),
        })
    }
    fn at_once<T>(&self, op: impl FnOnce(&Transport) -> io::Result<T>) -> io::Result<T> {
        op(&self.stream).map_err(|error| self.io.blame(error))
    }
    pub fn read(&mut self, buf: &mut [u8], d: Deadline) -> io::Result<usize> {
        if let Some(n) = self.held(buf, d)? {
            return Ok(n);
        }
        self.io.read(&mut &self.stream, d, buf)
    }
    /// A read that gives up once `stop` has an error for it.
    pub fn read_unless(
        &mut self,
        buf: &mut [u8],
        d: Deadline,
        stop: &dyn Fn() -> Option<io::Error>,
    ) -> io::Result<usize> {
        if let Some(n) = self.held(buf, d)? {
            return Ok(n);
        }
        self.io.read_unless(&mut &self.stream, d, Some(stop), buf)
    }
    pub fn write(&self, data: &[u8], d: Deadline) -> io::Result<()> {
        self.io.output(&mut &self.stream, d, &[data])
    }
    pub fn close(&self, unread: bool) -> io::Result<()> {
        self.io.close(&mut &self.stream, unread)
    }
}
