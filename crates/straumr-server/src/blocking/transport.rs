//! Deadline-bounded transport shared by callback, stub and web interpreters.
use super::{endpoint::Endpoint, *};
use crate::time::{Attempt, Budget, Halt, Transfer, Wait, attempt};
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
use straumr_time::Reading;

/// What ends a connection whatever it does: a stop of the server, or its own
/// time. It can be asked without the connection.
#[derive(Clone)]
pub(crate) struct Life {
    slot: Option<Arc<Slot>>,
    total: Deadline,
    clock: Arc<dyn Clock>,
}
impl Life {
    pub(crate) fn new(config: &TransportConfig, start: Reading, slot: Option<&Arc<Slot>>) -> Self {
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
    pub(crate) fn budget(&self) -> Result<(Reading, Deadline), Cancelled> {
        let sample = || straumr_time::now(self.clock.as_ref());
        crate::time::budget(
            self.total,
            match &self.slot {
                Some(slot) => slot.check(sample),
                None => Ok((sample(), Deadline::Never)),
            },
        )
    }
}

pub(crate) struct Conn {
    config: TransportConfig,
    /// See [`Clocks::look`](crate::Clocks::look).
    look: straumr_time::Remaining,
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
    pub(crate) fn attached(config: TransportConfig, start: Reading, slot: &Arc<Slot>) -> Self {
        let life = Life::new(&config, start, Some(slot));
        Self::new(config, life, slot.whose.clone())
    }
    pub(crate) fn standalone(config: TransportConfig, start: Reading, whose: Whose) -> Self {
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
        !self.woken()
    }
    /// Whether the connection has to end: the server stops or wants the place, or there is none
    /// and the caller stops it.
    pub(crate) fn woken(&self) -> bool {
        match self.slot() {
            Some(slot) => slot.woken(),
            None => self.stop.stopping(),
        }
    }
    /// Whether a stop can end the wait for a head on a connection without a slot.
    fn heeds_stop(&self) -> bool {
        self.life.slot.is_none() && self.head.get() && self.stop.can_stop()
    }
    pub(crate) fn now(&self) -> Reading {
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
    pub(super) fn id(&self) -> Option<crate::ConnectionId> {
        self.whose.info.id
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
    pub(super) fn budget(&self) -> Result<(Reading, Deadline), Cancelled> {
        self.life.budget()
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

    pub(crate) fn remaining(&self) -> Result<straumr_time::Remaining, Cancelled> {
        let (now, end) = self.budget()?;
        Ok(end.left(now).expect("one server clock"))
    }

    /// The same, and when that is.
    #[cfg(feature = "web")]
    pub(crate) fn rest(&self) -> Result<(straumr_time::Remaining, Deadline), Cancelled> {
        let (now, end) = self.budget()?;
        Ok((end.left(now).expect("one server clock"), end))
    }

    pub(crate) fn left(&self, deadline: Wait) -> Transfer<straumr_time::Remaining> {
        self.until(deadline).map(|(left, _)| left)
    }

    /// The same, and when it ends.
    pub(crate) fn until(&self, deadline: Wait) -> Transfer<(straumr_time::Remaining, Deadline)> {
        let (now, end) = self.budget()?;
        let end = deadline.0.earlier(end).expect("one connection clock");
        Ok((left(end, now, deadline.1)?, end))
    }

    /// Let `delay` pass, which a stop of the server cuts short. Fails once `deadline` has
    /// passed before.
    #[cfg(feature = "stub")]
    pub(crate) fn pause(&self, delay: Duration, deadline: Deadline) -> Transfer<()> {
        let Some(slot) = self.slot().filter(|_| !delay.is_zero()) else {
            return Ok(());
        };
        let until = Deadline::after(self.now(), delay);
        let mut sleeper = slot.stop().sleeper(self.clock());
        loop {
            sleeper.begin();
            let (_, end) = self.until(Wait(deadline, Budget::Write))?;
            if slot.stopping() || until.passed(self.now()).expect("one server clock") {
                return Ok(());
            }
            let _late = sleeper.sleep(
                until.earlier(end).expect("one connection clock"),
                None,
                |state| !state.stopped(),
            );
        }
    }

    /// Budget every attempt including flush and retries, and recheck after
    /// successful I/O. What ended the stream for good is not blamed on
    /// `deadline`, however late it is: that would call for an answer, on a
    /// connection that is dead. It is blamed on the connection's own end,
    /// which may have caused it. `op` waits for `step` at a time at most.
    fn attempt<T>(
        &self,
        deadline: Wait,
        step: Duration,
        stop: Option<&dyn Fn() -> bool>,
        mut op: impl FnMut(straumr_time::Remaining, Deadline) -> io::Result<T>,
    ) -> Transfer<T> {
        let end = Cell::new(deadline.0);
        let check = || {
            self.until(deadline).map_err(|halt| {
                if self.heeds_stop() && self.stop.stopping() {
                    Halt::CalledBack
                } else {
                    halt
                }
            })
        };
        crate::time::retry_in_steps(
            || step,
            || {
                if stop.is_some_and(|stop| stop()) {
                    return Err(Halt::CalledBack);
                }

                let (left, until) = check()?;
                end.set(until);
                Ok(left)
            },
            |left| match attempt(op(left, end.get())) {
                Ok(Attempt::Done(t)) => check().map(|_| Attempt::Done(t)),
                Ok(again) => Ok(again),
                Err(halt) => Err(self.resolve(halt)),
            },
        )
    }

    /// Shutdown may have caused a socket failure. Preserve independent evidence.
    pub(crate) fn resolve(&self, halt: Halt) -> Halt {
        if !matches!(halt, Halt::Lost(_))
            || self.current() == Phase::Head && crate::failure::stands(&halt)
        {
            return halt;
        }
        self.remaining().err().map_or(halt, Halt::Over)
    }

    /// Whether the read of a head has given this, or the server has ended it,
    /// see [`settle`](crate::failure::settle). Nothing else is changed.
    pub(crate) fn settle<T>(&self, read: Transfer<T>) -> Transfer<T> {
        let called_back = || self.slot().is_some_and(Slot::called_back);
        crate::failure::settle(read, called_back)
    }

    /// The read of a head is still to be [settled](Self::settle).
    pub(crate) fn read(
        &self,
        stream: &mut impl Stream,
        deadline: Wait,
        buf: &mut [u8],
    ) -> Transfer<usize> {
        let heeds = self.heeds_stop() || self.slot().is_some_and(Slot::reading_head);
        let woken = || self.woken();
        let stop: Option<&dyn Fn() -> bool> = if heeds { Some(&woken) } else { None };
        // Whoever ends one with a slot shuts its socket, and where that ends no wait, the wait is
        // made in steps. Without a slot whoever could stop it may be gone before the read is over.
        let watched = || heeds && self.slot().is_none() && self.stop.can_stop();
        self.read_unless(stream, deadline, stop, watched, buf)
    }

    /// A read that also ends when `stop` returns true, looked at once
    /// per read slice for as long as it is `watched`. The slice bounds the wait alone: bytes a read has
    /// taken from the socket are delivered however long it took.
    fn read_unless(
        &self,
        stream: &mut impl Stream,
        deadline: Wait,
        stop: Option<&dyn Fn() -> bool>,
        watched: impl Fn() -> bool,
        buf: &mut [u8],
    ) -> Transfer<usize> {
        let step = self.read_slice();
        self.attempt(deadline, step, stop, |left, end| {
            stream.end_at(self.clock(), end);
            let slice = if watched() || self.look != straumr_time::Remaining::Unlimited {
                step
            } else {
                MAX_WAIT
            };
            let result = stream.read_within(buf, left.capped(slice), left);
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
        limit: &mut crate::blocking::WriteLimit,
        parts: &[&[u8]],
    ) -> Transfer<()> {
        for mut data in parts.iter().copied() {
            while !data.is_empty() {
                let n = self.attempt(
                    Wait(limit.end(self.now()), Budget::Write),
                    MAX_WAIT,
                    None,
                    |left, end| {
                        stream.end_at(self.clock(), end);
                        self.write_once(stream, data, left)
                    },
                )?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                limit.moved(n);
                data = &data[n..];
            }
        }
        self.attempt(
            Wait(limit.end(self.now()), Budget::Write),
            MAX_WAIT,
            None,
            |left, end| {
                stream.end_at(self.clock(), end);
                stream.flush_within(left)
            },
        )?;
        limit.pause(self.now());
        Ok(())
    }

    /// One write, which on a clock that cannot wake it comes back now and then. What was not
    /// written is for the next.
    pub(crate) fn write_once(
        &self,
        stream: &mut impl Stream,
        data: &[u8],
        left: straumr_time::Remaining,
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
    pub(crate) fn write_policy(&self, timeout: straumr_time::Timeout) -> io::Result<()> {
        if let Some(slot) = self.slot() {
            slot.socket().write_policy(self.config.tcp, timeout)?;
        }
        Ok(())
    }
    #[cfg(feature = "web")]
    pub(crate) fn write_timeout(&self) -> straumr_time::Timeout {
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
    fn now(&self) -> Reading {
        self.0.now()
    }
    fn whose(&self) -> &Whose {
        &self.0.whose
    }
    fn has_input(&self, unread: bool) -> bool {
        (unread || self.0.discarded.get()) && !self.0.ended.get()
    }
    fn is_stopping(&self) -> bool {
        // leave_place has already dealt with any eviction.
        match self.0.slot() {
            Some(slot) => slot.stopping(),
            None => self.0.stop.stopping(),
        }
    }
    /// Goes by its own time, since a stream of the application's can say anything.
    fn over(&self, _: &Halt) -> Option<Cancelled> {
        self.0.remaining().err()
    }
    async fn finish(&mut self, time: straumr_time::Timeout) -> Transfer<Reading> {
        let Self(conn, stream) = self;
        // One sample for all of it, or no time would be left of a very short one.
        let (now, outer) = conn.budget()?;
        let end = Deadline::after(now, time)
            .earlier(outer)
            .expect("one connection clock");
        stream.end_at(conn.clock(), end);
        stream
            .finish_writing(end.left(now).expect("one server clock"))
            .map_err(|error| conn.resolve(Halt::Lost(error)))?;
        conn.left(Wait(end, Budget::Write))?;
        Ok(now)
    }
    /// The TLS stream of a connection that has lost its place waits for no room.
    async fn finish_now(&mut self, time: straumr_time::Timeout) {
        let _gone = self.finish(time).await;
    }
    async fn skip(&mut self, buf: &mut [u8], end: Deadline) -> Transfer<usize> {
        let Self(conn, stream) = self;
        conn.read(*stream, Wait(end, Budget::Linger), buf)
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
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        left: straumr_time::Remaining,
    ) -> io::Result<usize> {
        self.with(|s| s.read_within(buf, wait, left))
    }
    fn write_within(&mut self, data: &[u8], left: straumr_time::Remaining) -> io::Result<usize> {
        self.with(|s| s.write_within(data, left))
    }
    fn flush_within(&mut self, left: straumr_time::Remaining) -> io::Result<()> {
        self.with(|s| s.flush_within(left))
    }
    fn finish_writing(&mut self, left: straumr_time::Remaining) -> io::Result<()> {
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
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        left: straumr_time::Remaining,
    ) -> io::Result<usize> {
        let mut socket = self.0;
        socket.read_within(buf, wait, left)
    }
    fn write_within(&mut self, data: &[u8], left: straumr_time::Remaining) -> io::Result<usize> {
        let end = Deadline::after(self.1.now(), left.timeout())
            .earlier(self.2.replace(Deadline::Never))
            .expect("one connection clock");
        if let Some(n) = self.1.push(data, end).map_err(|e| self.1.reported(e))? {
            return Ok(n);
        }
        let mut socket = self.0;
        socket.write_within(
            data,
            end.left(self.1.now())
                .expect("one server clock")
                .min(self.1.look()),
        )
    }
    fn end_at(&mut self, clock: &Arc<dyn Clock>, end: Deadline) {
        if self.1.keeps(clock) {
            self.2.set(end);
        }
    }
    fn flush_within(&mut self, _: straumr_time::Remaining) -> io::Result<()> {
        self.1.check().map_err(|e| self.1.reported(e))
    }
    fn finish_writing(&mut self, _: straumr_time::Remaining) -> io::Result<()> {
        self.1.finish().map_err(|e| self.1.reported(e))
    }
}

impl Transport {
    /// From here on, all output goes through `outbox`.
    #[cfg(feature = "web")]
    pub(crate) fn queue(self, outbox: Arc<crate::web::outbox::Outbox>) -> Self {
        match self {
            Self::Plain(socket) | Self::Queued(socket, ..) => {
                Self::Queued(socket, outbox, Cell::new(Deadline::Never))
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
        _handshake: straumr_time::Timeout,
        _http2: crate::exchange::Protocols,
    ) -> Result<Self, Failed> {
        #[cfg(feature = "tls")]
        if let endpoint::Security::Tls(acceptor) = slot.socket().security() {
            conn.phase(Phase::Handshake);
            let end = Deadline::after(conn.now(), _handshake);
            conn.left(Wait(end, Budget::Handshake))?;
            let tcp = slot.tcp().ok_or(io::ErrorKind::Unsupported);
            let stream = crate::tls::stream::Channel::accept(
                acceptor.connection(_http2),
                tcp.map_err(|kind| Failed::internal(kind.into()))?,
                Some(Arc::clone(slot)),
                end.earlier(conn.life.total).expect("one connection clock"),
                Arc::clone(conn.clock()),
            );
            let stream = stream.map_err(Failed::from);
            // Name the connection's own budget if that is what ran out, but not
            // if the server had ended the handshake before.
            if !stream.as_ref().is_err_and(Failed::cut_short) {
                conn.remaining()?;
            }
            let stream = stream?;
            // The last flight can be done just too late.
            conn.left(Wait(end, Budget::Handshake))?;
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

    /// Offer pending TLS output and return whether any still needs room.
    fn offer(&self) -> io::Result<bool> {
        match self {
            Self::Plain(_) => Ok(false),
            #[cfg(feature = "web")]
            Self::Queued(..) => Ok(false),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().offer(),
        }
    }

    fn try_read(
        &self,
        buf: &mut [u8],
        _left: straumr_time::Remaining,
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
    pub(super) fn probe(&self, stream: &Transport) -> Transfer<bool> {
        let mut buf = [0; crate::tuning::DISCARD_BLOCK];
        let end = self.write_deadline();
        let mut reads = crate::tuning::PROBE_READS;
        for _ in 0..crate::tuning::PROBE_READS {
            // This waits for nothing, not even for room for what TLS has
            // to answer.
            let (now, outer) = self.budget()?;
            let write = end
                .earlier(outer)
                .expect("one connection clock")
                .left(now)
                .expect("one server clock");
            match stream.try_read(&mut buf, write, &mut reads) {
                Ok(Some(0)) => return Err(Cancelled::InputEnded.into()),
                Ok(Some(_)) => self.discarded.set(true),
                // TLS says the same once it is out of reads.
                Ok(None) if reads == 0 => return Ok(true),
                Ok(None) => match stream.offer() {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    result => return result.map_err(Halt::Lost),
                },
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Halt::Lost(e)),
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
    pub(crate) fn held(&mut self, buf: &mut [u8], d: Wait) -> Transfer<Option<usize>> {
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
        start: Reading,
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
    pub fn now(&self) -> Reading {
        self.io.now()
    }
    pub fn remaining(&self) -> Result<straumr_time::Remaining, Cancelled> {
        self.io.remaining()
    }
    pub fn write_timeout(&self) -> straumr_time::Timeout {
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
        end: Wait,
        write: straumr_time::Timeout,
    ) -> Transfer<Attempt<usize>> {
        match self.held(buf, end)? {
            None => {
                let (left, end) = self.io.until(end)?;
                self.arrived(buf, (left.min(write.budget()), end), &mut {
                    crate::tuning::PROBE_READS
                })
            }
            Some(n) => Ok(Attempt::Done(n)),
        }
    }
    /// The same past what a look has found before, in as many `reads` of the
    /// socket at most. What TLS has to answer has until `end` at most.
    pub fn arrived(
        &self,
        buf: &mut [u8],
        (left, end): (straumr_time::Remaining, Deadline),
        reads: &mut usize,
    ) -> Transfer<Attempt<usize>> {
        (&mut &self.stream).end_at(self.io.clock(), end);
        let read = self.stream.try_read(buf, left, reads);
        // Before anything else is made of it, as `note` asks.
        let read = read.transpose().inspect(|read| self.io.note(read));
        let read = match read {
            None => Attempt::Blocked,
            Some(read) => attempt(read).map_err(|e| self.io.resolve(e))?,
        };
        self.remaining()?;
        Ok(read)
    }
    /// Send what TLS owes the peer, as far as there is room. Whether to come back
    /// once there is more.
    pub fn offer(&self) -> Transfer<bool> {
        self.at_once(Transport::offer)
    }
    /// The one way from here to a call of the stream that waits for nothing, so that no error of
    /// one gets out before it is [resolved](Conn::resolve).
    fn at_once<T>(&self, op: impl FnOnce(&Transport) -> io::Result<T>) -> Transfer<T> {
        op(&self.stream).map_err(|error| self.io.resolve(Halt::Lost(error)))
    }
    /// Read without waiting, including any input held by the driver.
    pub fn read_at_once(&mut self, buf: &mut [u8]) -> Transfer<crate::time::Step<taken::ReadNow>> {
        if !self.ahead.rest().is_empty() && !buf.is_empty() {
            self.remaining()?;
            return Ok(crate::time::Step::Done(taken::ReadNow::plain(Some(
                self.ahead.take(buf),
            ))));
        }
        crate::time::step(self.arrived_at_once(buf))
    }
    /// The same past what a look has found before.
    pub fn arrived_at_once(&self, buf: &mut [u8]) -> Transfer<taken::ReadNow> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) | Transport::Queued(socket, ..) => {
                Ok(taken::ReadNow::plain(socket.try_read(buf)?))
            }
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().read_at_once(buf),
        })
    }
    /// Write what there is room for. `None` if there is none.
    pub fn write_at_once(&self, data: &[u8]) -> Transfer<Option<usize>> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) | Transport::Queued(socket, ..) => socket.try_write(data),
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().write_at_once(data),
        })
    }
    pub fn flush_at_once(&self) -> Transfer<Option<()>> {
        self.at_once(|stream| match stream {
            Transport::Plain(_) | Transport::Queued(..) => Ok(Some(())),
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().flush_at_once(),
        })
    }
    /// End the output behind all that is owed. `None` if that takes more room, and then another
    /// call goes on.
    pub fn finish_at_once(&self) -> Transfer<Option<()>> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) => {
                crate::goodbye::WriteEnd::send(|| socket.shutdown(Shutdown::Write)).map(Some)
            }
            Transport::Queued(_, outbox, _) => {
                outbox.finish().map(Some).map_err(|e| outbox.reported(e))
            }
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().finish_at_once(),
        })
    }
    pub fn read(&mut self, buf: &mut [u8], d: Wait) -> Transfer<usize> {
        if let Some(n) = self.held(buf, d)? {
            return Ok(n);
        }
        self.io.read(&mut &self.stream, d, buf)
    }
    /// A read that gives up once `stop` has an error for it.
    pub fn read_unless(
        &mut self,
        buf: &mut [u8],
        d: Wait,
        stop: &dyn Fn() -> bool,
    ) -> Transfer<usize> {
        if let Some(n) = self.held(buf, d)? {
            return Ok(n);
        }
        self.io
            .read_unless(&mut &self.stream, d, Some(stop), || true, buf)
    }
    pub fn write(&self, data: &[u8], d: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        self.io.output(&mut &self.stream, d, &[data])
    }
    pub fn close(&self, goodbye: Goodbye) -> Result<(), Failed> {
        self.io.close(&mut &self.stream, goodbye)
    }
}
