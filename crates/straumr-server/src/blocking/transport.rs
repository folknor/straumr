//! Deadline-bounded transport shared by callback, stub and web interpreters.
use super::{endpoint::Endpoint, *};
use crate::{
    TransportConfig,
    exchange::Goodbye,
    time::{MAX_WAIT, left},
};
use std::sync::Arc;
use straumr_time::Clock;

/// What ends a connection whatever it does: a stop of the server, or its own
/// time. It can be asked without the connection.
#[derive(Clone)]
pub(crate) struct Life {
    slot: Option<Arc<Slot>>,
    total: Deadline,
    clock: Arc<dyn Clock>,
}
impl Life {
    pub(crate) fn new(config: &TransportConfig, start: Instant, slot: Option<&Arc<Slot>>) -> Self {
        Self {
            slot: slot.cloned(),
            total: Deadline::after(start, config.connection_timeout.unwrap_or(Duration::MAX)),
            clock: Arc::clone(config.clocks.clock()),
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
            Some(slot) => slot.check(|| self.clock.now())?,
            None => (self.clock.now(), Deadline::NEVER),
        };
        if self.total.passed(now) {
            return Err(Cancelled::ConnectionDeadline);
        }
        Ok((now, self.total.min(drain)))
    }
}

pub(crate) struct Conn {
    config: TransportConfig,
    /// See [`Clocks::look`](crate::Clocks::look).
    look: Duration,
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
            life: Life::new(&config, start, slot),
            look: config.clocks.look(),
            config,
            whose: slot.map_or(whose, |slot| slot.whose.clone()),
            phase: Cell::new(Phase::Setup),
            discarded: Cell::new(false),
            ended: Cell::new(false),
        }
    }

    pub(crate) fn now(&self) -> Instant {
        self.config.clocks.now()
    }

    pub(super) fn slot(&self) -> Option<&Slot> {
        self.life.slot.as_deref()
    }

    /// Whose events are told here, for the diagnostics.
    #[cfg(feature = "stub")]
    pub(crate) fn connection(&self) -> straumr_diagnostics::ServerConnection {
        self.whose.connection()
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

    /// When the connection ends, by what is known now.
    #[cfg(feature = "web")]
    pub(crate) fn end(&self) -> Result<Deadline, Cancelled> {
        self.budget().map(|(_, end)| end)
    }

    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        self.config.clocks.clock()
    }

    pub(crate) fn remaining(&self) -> Result<Duration, Cancelled> {
        let (now, end) = self.budget()?;
        Ok(end.left(now))
    }

    /// The same, and when that is.
    #[cfg(feature = "web")]
    pub(crate) fn rest(&self) -> Result<(Duration, Deadline), Cancelled> {
        let (now, end) = self.budget()?;
        Ok((end.left(now), end))
    }

    pub(crate) fn left(&self, deadline: Deadline) -> io::Result<Duration> {
        self.until(deadline).map(|(left, _)| left)
    }

    /// The same, and when it ends.
    pub(crate) fn until(&self, deadline: Deadline) -> io::Result<(Duration, Deadline)> {
        let (now, end) = self.budget()?;
        let end = deadline.min(end);
        Ok((left(end, now)?, end))
    }

    /// Let `delay` pass, which a stop of the server cuts short. Fails once `deadline` has
    /// passed before.
    #[cfg(feature = "stub")]
    pub(crate) fn pause(&self, delay: Duration, deadline: Deadline) -> io::Result<()> {
        let Some(slot) = self.slot().filter(|_| !delay.is_zero()) else {
            return Ok(());
        };
        let until = Deadline::after(self.now(), delay);
        let mut sleeper = listener::Sleeper::new(slot.stop(), self.clock());
        loop {
            sleeper.begin();
            let (_, end) = self.until(deadline)?;
            if slot.stopping() || until.passed(self.now()) {
                return Ok(());
            }
            let _late = sleeper.until_stop(until.min(end));
        }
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
        mut op: impl FnMut(Duration, Deadline) -> io::Result<T>,
    ) -> io::Result<T> {
        let end = Cell::new(deadline);
        crate::time::retry(
            || match stop.and_then(|stop| stop()) {
                Some(error) => Err(error),
                None => self.until(deadline).map(|(left, until)| {
                    end.set(until);
                    left
                }),
            },
            |left| match op(left, end.get()) {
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
            None if self.look == MAX_WAIT => MAX_WAIT,
            _ => self.read_slice(),
        };
        self.attempt(deadline, stop, |left, end| {
            stream.end_at(self.clock(), end);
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
                let n = self.attempt(deadline, None, |left, end| {
                    stream.end_at(self.clock(), end);
                    self.write_once(stream, data, left)
                })?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                data = &data[n..];
            }
        }
        self.attempt(deadline, None, |left, end| {
            stream.end_at(self.clock(), end);
            stream.flush_within(left)
        })
    }

    /// One write, which on a clock that cannot wake it comes back now and then. What was not
    /// written is for the next.
    pub(crate) fn write_once(
        &self,
        stream: &mut impl Stream,
        data: &[u8],
        left: Duration,
    ) -> io::Result<usize> {
        let steps = stream.steps();
        stream.write_within(data, if steps { left.min(self.look) } else { left })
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

    pub(crate) fn date(&self) -> Option<crate::HttpDate> {
        self.config.clocks.date()
    }

    /// Close a connection that is done. What goes wrong with that during a
    /// stop or an eviction is no failure of the connection's, and neither is
    /// it that there was no time left: the server ends it itself. Nor is it one that the
    /// client has left, see [`goodbye`](crate::failure::goodbye). An end that a
    /// reply still needs is as much a part of it as its last byte, and fails like that.
    pub(crate) fn close(&self, stream: &mut impl Stream, goodbye: Goodbye) -> Result<(), Failed> {
        let ended = match self.end_output(stream, goodbye) {
            Err(error) if goodbye.ends_reply => {
                return Err(Failed::wire(error).during(Phase::Response));
            }
            ended => ended,
        };
        let result = ended.and_then(|begun| match begun {
            Some((start, outer)) => self.discard(stream, goodbye.unread, start, outer),
            None => Ok(()),
        });
        if self.excused() {
            return Ok(());
        }
        crate::failure::goodbye(result)
    }

    /// Whether the server ends the connection itself, to stop or for another peer.
    fn excused(&self) -> bool {
        self.slot().is_some_and(Slot::woken)
    }

    // Half-close even with no discard budget. A peer uploading past either
    // cap may still see a reset. Successful flush never proves delivery.
    // Gives the start and the bound of the time for what is unread, unless the socket is
    // shut already.
    fn end_output(
        &self,
        stream: &mut impl Stream,
        goodbye: Goodbye,
    ) -> io::Result<Option<(Instant, Deadline)>> {
        // Whoever cuts this off goes by the phase.
        self.phase(goodbye.phase());
        let shut = self.slot().is_some_and(Slot::closing);
        let (now, outer) = self.budget()?;
        if shut && !goodbye.ends_reply {
            return Ok(None);
        }
        let end = goodbye.output(&self.config, now, outer);
        stream.end_at(self.clock(), end);
        stream
            .finish_writing(end.left(now))
            .map_err(|error| self.blame(error))?;
        self.left(end)?;
        let start = if goodbye.ends_reply { self.now() } else { now };
        Ok(Some((start, outer)))
    }

    fn discard(
        &self,
        stream: &mut impl Stream,
        unread: bool,
        start: Instant,
        outer: Deadline,
    ) -> io::Result<()> {
        self.phase(Phase::Linger);
        let unread = (unread || self.discarded.get()) && !self.ended.get();
        let Some((deadline, mut left)) = lingering(&self.config, start, outer, unread) else {
            return Ok(());
        };
        let mut buf = [0; crate::DISCARD_BLOCK];
        while left > 0 {
            let n = left.min(buf.len());
            match self.read(stream, deadline, &mut buf[..n]) {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                // Nothing the client sent here is used, so nothing is lost if it
                // leaves, as a TLS peer often does without close_notify.
                Err(error) => {
                    if let Err(failed) = crate::failure::goodbye(Err(error)) {
                        self.remaining()?;
                        if !self.excused() {
                            self.failure(Phase::Linger, failed);
                        }
                    }
                    return Ok(());
                }
            }
        }
        self.whose.linger_limit();
        Ok(())
    }
}

impl Goodbye {
    /// What the connection does while its output ends.
    pub(crate) fn phase(self) -> Phase {
        if self.ends_reply {
            Phase::Response
        } else {
            Phase::Linger
        }
    }
    /// When the output has to have ended. With zero linger we still owe the peer
    /// a FIN or a TLS close_notify, and what a reply needs has the time of any other
    /// write of it.
    pub(crate) fn output(self, cfg: &TransportConfig, now: Instant, outer: Deadline) -> Deadline {
        let linger = cfg.linger_timeout;
        let write = if linger.is_zero() || self.ends_reply {
            cfg.write_timeout
        } else {
            cfg.write_timeout.min(linger)
        };
        // Never quite over at once: the FIN itself takes no time.
        Deadline::after(now, write.max(Duration::from_nanos(1))).min(outer)
    }
}
/// How long and how much to read of what is `unread`. The time starts together with that
/// of the output, unless a reply had to end first.
pub(crate) fn lingering(
    cfg: &TransportConfig,
    start: Instant,
    outer: Deadline,
    unread: bool,
) -> Option<(Deadline, usize)> {
    let linger = cfg.linger_timeout;
    (unread && !linger.is_zero())
        .then(|| (Deadline::after(start, linger).min(outer), cfg.linger_bytes))
}

/// What carries an admitted connection.
pub(crate) enum Transport {
    Plain(Endpoint),
    /// What a parked session sends does not wait for the peer.
    #[cfg(feature = "web")]
    Queued(
        Endpoint,
        Arc<crate::web::outbox::Outbox>,
        /// When the next operation has to end.
        Cell<Deadline>,
    ),
    #[cfg(feature = "tls")]
    Tls(
        Box<std::cell::RefCell<crate::tls::stream::Channel>>,
        Arc<crate::tls::Info>,
    ),
}
impl Transport {
    fn with<T>(&self, op: impl FnOnce(&mut dyn Stream) -> T) -> T {
        match self {
            Self::Plain(socket) => op(&mut &*socket),
            #[cfg(feature = "web")]
            Self::Queued(socket, outbox, end) => op(&mut Queued(socket, outbox, end)),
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
    fn end_at(&mut self, clock: &Arc<dyn Clock>, end: Deadline) {
        self.with(|s| s.end_at(clock, end));
    }
    fn steps(&self) -> bool {
        self.with(|s| s.steps())
    }
}

#[cfg(feature = "web")]
struct Queued<'a>(
    &'a Endpoint,
    &'a Arc<crate::web::outbox::Outbox>,
    &'a Cell<Deadline>,
);
#[cfg(feature = "web")]
impl Stream for Queued<'_> {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, left: Duration) -> io::Result<usize> {
        let mut socket = self.0;
        socket.read_within(buf, wait, left)
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        let end = Deadline::after(self.1.now(), left).min(self.2.replace(Deadline::NEVER));
        if let Some(n) = self.1.push(data, end)? {
            return Ok(n);
        }
        let mut socket = self.0;
        socket.write_within(data, end.left(self.1.now()).min(self.1.look()))
    }
    fn end_at(&mut self, clock: &Arc<dyn Clock>, end: Deadline) {
        if self.1.keeps(clock) {
            self.2.set(end);
        }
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
            Self::Plain(socket) | Self::Queued(socket, ..) => {
                Self::Queued(socket, outbox, Cell::new(Deadline::NEVER))
            }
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
            let stream = crate::tls::stream::Channel::accept(
                acceptor.connection(_http2),
                tcp.map_err(|kind| Failed::internal(kind.into()))?,
                Some(Arc::clone(slot)),
                end.min(conn.life.total),
                Arc::clone(conn.clock()),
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
            Self::Queued(socket, ..) => socket.try_read(buf),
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
        let io = Conn::new(web.transport.clone(), start, Some(slot), Whose::default());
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
                let (left, end) = self.io.until(end)?;
                self.arrived(buf, (left.min(write), end), &mut { crate::PROBE_READS })
            }
            held => Ok(held),
        }
    }
    /// The same past what a look has found before, in as many `reads` of the
    /// socket at most. What TLS has to answer has until `end` at most.
    pub fn arrived(
        &self,
        buf: &mut [u8],
        (left, end): (Duration, Deadline),
        reads: &mut usize,
    ) -> io::Result<Option<usize>> {
        (&mut &self.stream).end_at(self.io.clock(), end);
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
        self.arrived_at_once(buf)
    }
    /// The same past what a look has found before.
    pub fn arrived_at_once(&self, buf: &mut [u8]) -> io::Result<(Option<usize>, bool)> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) | Transport::Queued(socket, ..) => {
                Ok((socket.try_read(buf)?, false))
            }
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().read_at_once(buf),
        })
    }
    /// Write what there is room for. `None` if there is none.
    pub fn write_at_once(&self, data: &[u8]) -> io::Result<Option<usize>> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) | Transport::Queued(socket, ..) => socket.try_write(data),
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
    /// End the output behind all that is owed. `None` if that takes more room, and then another
    /// call goes on. If there is nobody any more to tell of the end, nothing is left to end.
    pub fn finish_at_once(&self) -> io::Result<Option<()>> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) => match socket.shutdown(Shutdown::Write) {
                Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(Some(())),
                shut => shut.map(Some),
            },
            Transport::Queued(_, outbox, _) => outbox.finish().map(Some),
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().finish_at_once(),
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
    pub fn close(&self, goodbye: Goodbye) -> Result<(), Failed> {
        self.io.close(&mut &self.stream, goodbye)
    }
}
