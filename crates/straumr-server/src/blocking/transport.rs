//! Deadline-bounded transport shared by callback, stub and web interpreters.
use super::{endpoint::Endpoint, *};
use crate::{
    TransportConfig,
    goodbye::{self, Closes, Goodbye, Place},
    time::{MAX_WAIT, left},
};
use std::{
    future::Future as _,
    sync::Arc,
    task::{self, Poll, Waker},
};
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
            total: Deadline::after(start, config.connection_timeout),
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
            Some(slot) => slot.check(|| straumr_time::now(self.clock.as_ref()))?,
            None => (straumr_time::now(self.clock.as_ref()), Deadline::NEVER),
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
    /// What stops a connection without a slot. One with a slot goes by that alone, which knows
    /// of the stop of its server and of more.
    stop: crate::StopToken,
    /// Whether such a connection reads a head, or waits for one. A stop ends that.
    head: Cell<bool>,
}

impl Conn {
    pub(crate) fn attached(config: TransportConfig, start: Instant, slot: &Arc<Slot>) -> Self {
        let life = Life::new(&config, start, Some(slot));
        Self::new(config, life, slot.whose.clone())
    }
    pub(crate) fn standalone(config: TransportConfig, start: Instant, whose: Whose) -> Self {
        let life = Life::new(&config, start, None);
        Self::new(config, life, whose)
    }
    fn new(config: TransportConfig, life: Life, whose: Whose) -> Self {
        Self {
            life,
            look: config.clocks.look(),
            config,
            whose,
            phase: Cell::new(Phase::Setup),
            discarded: Cell::new(false),
            ended: Cell::new(false),
            stop: crate::StopToken::default(),
            head: Cell::new(true),
        }
    }
    /// For a connection without a slot.
    #[cfg(feature = "web")]
    pub(crate) fn stopped_by(self, stop: crate::StopToken) -> Self {
        Self { stop, ..self }
    }
    /// A connection without a slot reads a head from here on, or does no more. False if it is
    /// to close.
    #[cfg(feature = "web")]
    pub(crate) fn reads_head(&self, head: bool) -> bool {
        self.head.set(head);
        !self.stopping()
    }
    /// Whether the connection has to end: the server stops or wants the place, or there is none
    /// and the caller stops it.
    pub(crate) fn stopping(&self) -> bool {
        match self.slot() {
            Some(slot) => slot.woken(),
            None => self.stop.stopping(),
        }
    }
    /// Whether a stop can end the wait for a head on a connection without a slot.
    fn heeds_stop(&self) -> bool {
        self.life.slot.is_none() && self.head.get() && self.stop.can_stop()
    }
    /// The time was up, unless a stop has ended the wait. This is not for an error of the
    /// stream's: nobody but the caller can have shut that.
    fn late(&self, error: io::Error) -> io::Error {
        if self.heeds_stop() && self.stop.stopping() {
            return crate::failure::CutShort.into();
        }
        error
    }

    pub(crate) fn now(&self) -> Instant {
        self.config.clocks.now()
    }

    pub(crate) fn slot(&self) -> Option<&Slot> {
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
    pub(super) fn budget(&self) -> Result<(Instant, Deadline), Cancelled> {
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
        let mut sleeper = slot.stop().sleeper(self.clock());
        loop {
            sleeper.begin();
            let (_, end) = self.until(deadline)?;
            if slot.stopping() || until.passed(self.now()) {
                return Ok(());
            }
            let _late = sleeper.sleep(until.min(end), None, |state| !state.stopped());
        }
    }

    /// Budget every attempt including flush and retries, and recheck after
    /// successful I/O. What ended the stream for good is not blamed on
    /// `deadline`, however late it is: that would call for an answer, on a
    /// connection that is dead. It is blamed on the connection's own end,
    /// which may have caused it. `op` waits for `step` at a time at most.
    fn attempt<T>(
        &self,
        deadline: Deadline,
        step: Duration,
        stop: Option<&dyn Fn() -> Option<io::Error>>,
        mut op: impl FnMut(Duration, Deadline) -> io::Result<T>,
    ) -> io::Result<T> {
        let end = Cell::new(deadline);
        crate::time::retry_in_steps(
            || step,
            || match stop.and_then(|stop| stop()) {
                Some(error) => Err(error),
                None => {
                    let (left, until) = self.until(deadline).map_err(|e| self.late(e))?;
                    end.set(until);
                    Ok(left)
                }
            },
            |left| match op(left, end.get()) {
                Ok(done) => self.left(deadline).map(|_| done).map_err(|e| self.late(e)),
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
        let heeds = self.heeds_stop() || self.slot().is_some_and(Slot::reading_head);
        let woken = || self.stopping().then(|| crate::failure::CutShort.into());
        let stop: Option<&dyn Fn() -> Option<io::Error>> = if heeds { Some(&woken) } else { None };
        // Whoever ends one with a slot shuts its socket, and where that ends no wait, the wait is
        // made in steps. Without a slot whoever could stop it may be gone before the read is over.
        let watched = || heeds && self.slot().is_none() && self.stop.can_stop();
        self.read_unless(stream, deadline, stop, watched, buf)
    }

    /// A read that also ends when `stop` has an error for it, looked at once
    /// per read slice for as long as it is `watched`. The slice bounds the wait alone: bytes a read has
    /// taken from the socket are delivered however long it took.
    fn read_unless(
        &self,
        stream: &mut impl Stream,
        deadline: Deadline,
        stop: Option<&dyn Fn() -> Option<io::Error>>,
        watched: impl Fn() -> bool,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        let step = self.read_slice();
        self.attempt(deadline, step, stop, |left, end| {
            stream.end_at(self.clock(), end);
            let slice = if watched() || self.look != MAX_WAIT {
                step
            } else {
                MAX_WAIT
            };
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
                let n = self.attempt(deadline, MAX_WAIT, None, |left, end| {
                    stream.end_at(self.clock(), end);
                    self.write_once(stream, data, left)
                })?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                data = &data[n..];
            }
        }
        self.attempt(deadline, MAX_WAIT, None, |left, end| {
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

    /// The longest a read may go without looking at anything else that cannot end it.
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

    /// See [`goodbye::close`].
    pub(crate) fn close(&self, stream: &mut impl Stream, goodbye: Goodbye) -> Result<(), Failed> {
        let mut closing = Closing(self, stream);
        let closing = std::pin::pin!(goodbye::close(&mut closing, goodbye, &self.config));
        match closing.poll(&mut task::Context::from_waker(Waker::noop())) {
            Poll::Ready(closed) => closed,
            Poll::Pending => unreachable!("a blocking stream waits within its calls"),
        }
    }
}

/// None of its calls is ever pending.
struct Closing<'a, S>(&'a Conn, &'a mut S);
impl<S: Stream> Closes for Closing<'_, S> {
    fn enter(&mut self, phase: Phase) {
        self.0.phase(phase);
    }
    fn leave_place(&mut self) -> Place {
        self.0.head.set(false);
        self.0.slot().map_or(Place::Kept, Slot::closing)
    }
    fn now(&self) -> Instant {
        self.0.now()
    }
    fn whose(&self) -> &Whose {
        &self.0.whose
    }
    fn has_input(&self, unread: bool) -> bool {
        (unread || self.0.discarded.get()) && !self.0.ended.get()
    }
    fn is_stopping(&self) -> bool {
        self.0.stopping()
    }
    /// Goes by its own time, since a stream of the application's can say anything.
    fn over(&self, _: &io::Error) -> Option<Cancelled> {
        self.0.remaining().err()
    }
    async fn finish(&mut self, time: Duration) -> io::Result<Instant> {
        let Self(conn, stream) = self;
        // One sample for all of it, or no time would be left of a very short one.
        let (now, outer) = conn.budget()?;
        let end = Deadline::after(now, time).min(outer);
        stream.end_at(conn.clock(), end);
        stream
            .finish_writing(end.left(now))
            .map_err(|error| conn.blame(error))?;
        conn.left(end)?;
        Ok(now)
    }
    /// The TLS stream of a connection that has lost its place waits for no room.
    async fn finish_now(&mut self, time: Duration) {
        let _gone = self.finish(time).await;
    }
    async fn skip(&mut self, buf: &mut [u8], end: Deadline) -> io::Result<usize> {
        let Self(conn, stream) = self;
        conn.read(*stream, end, buf)
    }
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
        _http2: crate::exchange::Protocols,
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
            conn.whose.secured(&info);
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

    /// Whether TLS still has something for the peer. If it can never send that, a read tells.
    fn owes(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            #[cfg(feature = "web")]
            Self::Queued(..) => false,
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().offer().unwrap_or(true),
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
    /// Whether to come back without a word of the socket's: there may be more than this has read,
    /// also in TLS, or TLS owes the peer something that had no room.
    // Peeking would hide FIN behind unconsumed data indefinitely.
    pub(super) fn probe(&self, stream: &Transport) -> io::Result<bool> {
        let mut buf = [0; crate::tuning::DISCARD_BLOCK];
        let end = self.write_deadline();
        let mut reads = crate::tuning::PROBE_READS;
        for _ in 0..crate::tuning::PROBE_READS {
            // This waits for nothing, not even for room for what TLS has
            // to answer.
            let (now, outer) = self.budget()?;
            let write = end.min(outer).left(now);
            match stream.try_read(&mut buf, write, &mut reads) {
                Ok(Some(0)) => return Err(Cancelled::InputEnded.into()),
                Ok(Some(_)) => self.discarded.set(true),
                // TLS says the same once it is out of reads.
                Ok(None) => return Ok(reads == 0 || stream.owes()),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(Cancelled::InputEnded.into());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }
}

#[cfg(feature = "web")]
pub(crate) struct Socket<S> {
    pub stream: S,
    pub(crate) io: Conn,
    /// With asynchronous response sources.
    pub(crate) patience: crate::web::quiet::Patience,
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
        let io = Conn::attached(web.transport.clone(), start, slot);
        let stream = Transport::open(
            &io,
            slot,
            admission.handshake_timeout,
            crate::exchange::Protocols::web(web.http2),
        )?;
        Ok(Self {
            stream,
            io,
            patience: crate::web::quiet::Patience::of(web),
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
                self.arrived(buf, (left.min(write), end), &mut {
                    crate::tuning::PROBE_READS
                })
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
        // Before anything else is made of it, as `note` asks.
        let read = read.transpose().inspect(|read| self.io.note(read));
        let read = read.transpose().map_err(|error| self.io.blame(error))?;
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
    /// call goes on.
    pub fn finish_at_once(&self) -> io::Result<Option<()>> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) => {
                crate::goodbye::WriteEnd::send(|| socket.shutdown(Shutdown::Write)).map(Some)
            }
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
        self.io
            .read_unless(&mut &self.stream, d, Some(stop), || true, buf)
    }
    pub fn write(&self, data: &[u8], d: Deadline) -> io::Result<()> {
        self.io.output(&mut &self.stream, d, &[data])
    }
    pub fn close(&self, goodbye: Goodbye) -> Result<(), Failed> {
        self.io.close(&mut &self.stream, goodbye)
    }
}
