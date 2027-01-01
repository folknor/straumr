//! Deadline-bounded transport shared by callback, stub and web interpreters.
#[cfg(feature = "web")]
use super::{endpoint::Endpoint, outbox::Outbox, outlet::Outlet, taken::ReadNow};
use super::{listener::Unopened, outlet::Plain, source::Inbound, *};
use crate::time::{Attempt, Budget, Halt, Transfer, Wait, attempt};
use crate::{
    TransportConfig,
    goodbye::{self, Closes, Goodbye},
    time::MAX_WAIT,
};
use std::sync::Arc;
use straumr_base::time::Clock;
use straumr_base::time::Reading;

use crate::life::Life;

pub(crate) struct Conn {
    pub(crate) blocking: straumr_host::BlockingClock,
    config: TransportConfig,
    /// See [`Clocks::look`](crate::Clocks::look).
    look: straumr_base::time::Remaining,
    life: Life,
    discarded: Cell<bool>,
    /// The stream returned EOF or a permanent read error.
    ended: Cell<bool>,
}
impl Conn {
    pub(crate) fn attached(config: TransportConfig, start: Reading, slot: &Arc<Slot>) -> Self {
        let life = Life::attached(&config, start, slot);
        Self::new(config, life, slot.hall().driver.clock.clone())
    }
    pub(crate) fn standalone(
        clock: straumr_host::BlockingClock,
        config: TransportConfig,
        start: Reading,
        whose: Whose,
        stop: crate::StopToken,
    ) -> Self {
        let life = Life::own(&config, start, whose, stop);
        Self::new(config, life, clock)
    }
    pub(crate) fn new(
        config: TransportConfig,
        life: Life,
        blocking: straumr_host::BlockingClock,
    ) -> Self {
        Self {
            blocking,
            life,
            look: config.clocks.look(),
            config,
            discarded: Cell::new(false),
            ended: Cell::new(false),
        }
    }
    pub(crate) fn now(&self) -> Reading {
        self.life.time()
    }

    pub(crate) fn slot(&self) -> Option<&Slot> {
        self.life.slot()
    }

    /// Whose events are told here, for the diagnostics.
    #[cfg(feature = "stub")]
    pub(crate) fn connection(&self) -> crate::model::ServerConnection {
        self.life.whose().connection()
    }
    pub(super) fn id(&self) -> Option<crate::ConnectionId> {
        self.life.whose().info.id
    }
    pub(crate) fn phase(&self, phase: Phase) {
        self.life.phase(phase);
    }
    pub(crate) fn current(&self) -> Phase {
        self.life.current()
    }
    /// Report a failure the driver answers itself. One that ends the
    /// connection is returned instead, and reported once by whoever owns it.
    pub(crate) fn failure(&self, phase: Phase, failed: Failed) {
        self.life.whose().failure(phase, failed);
    }
    pub(super) fn upload_failure(&self, error: &ReceiveError) {
        self.life.whose().upload_failure(error);
    }

    /// Take one clock sample for all the deadlines on an operation.
    pub(super) fn budget(&self) -> Result<(Reading, Deadline), Cancelled> {
        self.life.budget()
    }
    pub(crate) fn life(&self) -> &Life {
        &self.life
    }

    /// When the connection ends, by what is known now.
    #[cfg(feature = "web")]
    pub(crate) fn end(&self) -> Result<Deadline, Cancelled> {
        self.budget().map(|(_, end)| end)
    }

    pub(crate) fn clock(&self) -> &straumr_base::Shared<dyn Clock> {
        self.life.limits().clock()
    }

    pub(crate) fn remaining(&self) -> Result<straumr_base::time::Remaining, Cancelled> {
        let (now, end) = self.budget()?;
        Ok(end.left(now).expect("one server clock"))
    }

    /// The same, and when that is.
    #[cfg(feature = "web")]
    pub(crate) fn rest(&self) -> Result<(straumr_base::time::Remaining, Deadline), Cancelled> {
        let (now, end) = self.budget()?;
        Ok((end.left(now).expect("one server clock"), end))
    }

    pub(crate) fn left(&self, deadline: Wait) -> Transfer<straumr_base::time::Remaining> {
        self.until(deadline).map(|(left, _)| left)
    }

    /// The same, and when it ends.
    pub(crate) fn until(
        &self,
        deadline: Wait,
    ) -> Transfer<(straumr_base::time::Remaining, Deadline)> {
        self.life.until(deadline)
    }

    /// Let `delay` pass, which a stop of the server cuts short. Fails once `deadline` has
    /// passed before.
    #[cfg(feature = "stub")]
    pub(crate) fn pause(&self, delay: Duration, deadline: Deadline) -> Transfer<()> {
        let Some(slot) = self.slot().filter(|_| !delay.is_zero()) else {
            return Ok(());
        };
        let until = Deadline::after(self.now(), delay);
        let mut sleeper = slot.hall().sleeper(&self.blocking);
        loop {
            sleeper.begin();
            let (_, end) = self.until(Wait(deadline, Budget::Write))?;
            if self.life.stopping() || until.passed(self.now()).expect("one server clock") {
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
        mut op: impl FnMut(straumr_base::time::Remaining, Deadline) -> io::Result<T>,
    ) -> Transfer<T> {
        let end = Cell::new(deadline.0);
        let check = || {
            self.until(deadline).map_err(|halt| {
                if self.life.watches() && self.life.stopping() {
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
        crate::failure::settle(read, || self.called_back())
    }
    /// Whether the server wants this connection to end while it waits for a head. Nobody wants
    /// that of one without a server.
    pub(crate) fn called_back(&self) -> bool {
        self.slot().is_some_and(Slot::called_back)
    }

    /// The read of a head is still to be [settled](Self::settle).
    pub(crate) fn read(
        &self,
        stream: &mut impl Stream,
        deadline: Wait,
        buf: &mut [u8],
    ) -> Transfer<usize> {
        let heeds = self.life.reading();
        let woken = || self.life.woken();
        let stop: Option<&dyn Fn() -> bool> = if heeds { Some(&woken) } else { None };
        // Whoever ends one with a slot shuts its socket, and where that ends no wait, the wait is
        // made in steps. Without a slot whoever could stop it may be gone before the read is over.
        let watched = || heeds && self.life.watches();
        self.read_unless(stream, deadline, stop, watched, buf)
    }

    /// A read that also ends when `stop` returns true, looked at once
    /// per read slice for as long as it is `watched`. The slice bounds the wait alone: bytes a read has
    /// taken from the socket are delivered however long it took.
    pub(crate) fn read_unless(
        &self,
        stream: &mut impl Stream,
        deadline: Wait,
        stop: Option<&dyn Fn() -> bool>,
        watched: impl Fn() -> bool,
        buf: &mut [u8],
    ) -> Transfer<usize> {
        let step = self.read_slice();
        self.attempt(deadline, step, stop, |left, end| {
            let slice = if watched() || self.look != straumr_base::time::Remaining::Unlimited {
                step
            } else {
                MAX_WAIT
            };
            let result = stream.read_within(
                buf,
                left.capped(slice),
                super::Bounds::new(self.clock(), end, left),
            );
            let result = straumr_base::Transfer::Read.count(buf.len(), result);
            if !buf.is_empty() || result.is_err() {
                self.note(&result);
            }
            result
        })
    }

    /// Remember if that was the last there is to read, before anything else is
    /// made of it.
    pub(crate) fn note(&self, read: &io::Result<usize>) {
        let last = match read {
            Ok(n) => *n == 0,
            Err(error) => crate::time::retryable(error).is_none(),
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
        limit.settle(|| stream.has_left());
        for mut data in parts.iter().copied() {
            while !data.is_empty() {
                if stream.write_policy() == super::WritePolicy::Paced
                    && let Some(wrote) = self.output_paced(stream, limit, data)?
                {
                    data = &data[wrote..];
                    continue;
                }
                let n = self.attempt(
                    Wait(limit.end(self.now()), Budget::Write),
                    MAX_WAIT,
                    None,
                    |left, end| {
                        self.write_once(stream, data, super::Bounds::new(self.clock(), end, left))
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
            |left, end| stream.flush_within(super::Bounds::new(self.clock(), end, left)),
        )?;
        limit.pause(self.now());
        Ok(())
    }

    /// One write to a stream that knows itself when each block has left. None if this is no reply,
    /// which has one end for all of it.
    fn output_paced(
        &self,
        stream: &mut impl Stream,
        limit: &mut crate::blocking::WriteLimit,
        data: &[u8],
    ) -> Transfer<Option<usize>> {
        self.left(Wait(limit.end(self.now()), Budget::Write))?;
        let Some(wrote) = limit.lend(|pace| {
            // The stream keeps to the pace, and this to the end of the connection.
            let end = Wait(Deadline::Never, Budget::Write);
            self.attempt(end, MAX_WAIT, None, |left, end| {
                let wrote =
                    stream.write_paced(data, super::Bounds::new(self.clock(), end, left), pace);
                straumr_base::Transfer::Write.count(data.len(), wrote)
            })
        }) else {
            return Ok(None);
        };
        match wrote? {
            0 => Err(io::ErrorKind::WriteZero.into()),
            n => Ok(Some(n)),
        }
    }

    /// One write, which on a clock that cannot wake it comes back now and then. What was not
    /// written is for the next.
    pub(crate) fn write_once(
        &self,
        stream: &mut impl Stream,
        data: &[u8],
        left: super::Bounds<'_>,
    ) -> io::Result<usize> {
        let steps = stream.write_policy() == super::WritePolicy::Sliced;
        let wrote = stream.write_within(data, if steps { left.capped(self.look) } else { left });
        straumr_base::Transfer::Write.count(data.len(), wrote)
    }

    /// The longest a read may go without looking at anything else that cannot end it.
    pub(crate) fn read_slice(&self) -> Duration {
        straumr_base::time::wait_step(self.config.read_slice.get())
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
    pub(crate) fn write_policy(&self, timeout: straumr_base::time::Timeout) -> io::Result<()> {
        if let Some(slot) = self.slot() {
            slot.socket().write_policy(self.config.tcp, timeout)?;
        }
        Ok(())
    }
    #[cfg(feature = "web")]
    pub(crate) fn write_timeout(&self) -> straumr_base::time::Timeout {
        self.config.write_timeout
    }

    pub(crate) fn date(&self) -> Option<crate::HttpDate> {
        self.config.clocks.date()
    }

    /// See [`goodbye::close`].
    pub(crate) fn close(&self, stream: &mut impl Stream, goodbye: Goodbye) -> Result<(), Failed> {
        let mut closing = Closing(self, stream);
        super::ready(goodbye::close(
            &self.life,
            &mut closing,
            goodbye,
            &self.config,
        ))
    }
}

/// None of its calls is ever pending.
struct Closing<'a, S>(&'a Conn, &'a mut S);
impl<S: Stream> Closes for Closing<'_, S> {
    fn has_input(&self, unread: bool) -> bool {
        (unread || self.0.discarded.get()) && !self.0.ended.get()
    }
    async fn finish(&mut self, time: straumr_base::time::Timeout) -> Transfer<Reading> {
        let Self(conn, stream) = self;
        // One sample for all of it, or no time would be left of a very short one.
        let (now, outer) = conn.budget()?;
        let end = Deadline::after(now, time)
            .earlier(outer)
            .expect("one connection clock");

        stream
            .finish_writing(super::Bounds::new(
                conn.clock(),
                end,
                end.left(now).expect("one server clock"),
            ))
            .map_err(|error| conn.resolve(Halt::from(error)))?;
        conn.left(Wait(end, Budget::Write))?;
        Ok(now)
    }
    /// The TLS stream of a connection that has lost its place waits for no room.
    async fn finish_now(&mut self, time: straumr_base::time::Timeout) {
        let _gone = self.finish(time).await;
    }
    async fn skip(&mut self, buf: &mut [u8], end: Deadline) -> Transfer<usize> {
        let Self(conn, stream) = self;
        conn.read(*stream, Wait(end, Budget::Linger), buf)
    }
}

/// What carries an admitted connection.
pub(crate) enum Transport {
    Plain(Plain),
    #[cfg(feature = "tls")]
    Tls(
        Box<std::cell::RefCell<crate::tls::stream::Channel>>,
        Arc<crate::tls::Info>,
    ),
}
impl Transport {
    fn with<T>(&self, op: impl FnOnce(&mut dyn Stream) -> T) -> T {
        match self {
            Self::Plain(plain) => op(&mut &*plain),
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
        left: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        self.with(|s| s.read_within(buf, wait, left))
    }
    fn write_within(
        &mut self,
        data: &[u8],
        left: crate::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        self.with(|s| s.write_within(data, left))
    }
    fn flush_within(&mut self, left: crate::blocking::Bounds<'_>) -> io::Result<()> {
        self.with(|s| s.flush_within(left))
    }
    fn finish_writing(&mut self, left: crate::blocking::Bounds<'_>) -> io::Result<()> {
        self.with(|s| s.finish_writing(left))
    }
    fn write_policy(&self) -> super::WritePolicy {
        self.with(|s| s.write_policy())
    }
    fn has_left(&self) -> bool {
        self.with(|s| s.has_left())
    }
    fn write_paced(
        &mut self,
        data: &[u8],
        bounds: super::Bounds<'_>,
        pace: &mut crate::pace::Paced,
    ) -> io::Result<usize> {
        self.with(|s| s.write_paced(data, bounds, pace))
    }
}

#[cfg(feature = "web")]
impl Transport {
    /// From here on, all output goes through `outbox`, which is the one place that says so:
    /// whoever wants to know asks [`outbox`](Self::outbox).
    pub(crate) fn queue(&mut self, outbox: Arc<Outbox>) {
        let outlet = Outlet::Queue(outbox);
        match self {
            Self::Plain(plain) => plain.set_outlet(outlet),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.get_mut().set_outlet(outlet),
        }
    }
    /// That of a parked session. It holds nothing of the stream, which can be used beside it.
    pub(crate) fn outbox(&self) -> Option<Arc<Outbox>> {
        match self {
            Self::Plain(plain) => plain.outlet().queue().cloned(),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow().outlet().queue().cloned(),
        }
    }
    pub(crate) fn is_queued(&self) -> bool {
        match self {
            Self::Plain(plain) => plain.outlet().is_queued(),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow().outlet().is_queued(),
        }
    }
    /// The socket below it all, to wait for it or to shut it.
    pub(crate) fn endpoint(&self) -> Endpoint {
        match self {
            Self::Plain(plain) => plain.socket().clone(),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => Endpoint::Tcp(Arc::clone(stream.borrow().socket())),
        }
    }

    // What these do waits for nothing, and goes past the queue: see `Outlet`.

    pub(crate) fn read_at_once(&self, buf: &mut [u8]) -> io::Result<ReadNow> {
        match self {
            Self::Plain(plain) => Ok(ReadNow::plain(plain.socket().try_read(buf)?)),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().read_at_once(buf),
        }
    }
    /// Write what there is room for. `None` if there is none.
    pub(crate) fn write_at_once(&self, data: &[u8]) -> io::Result<Option<usize>> {
        match self {
            Self::Plain(plain) => plain.socket().try_write(data),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().write_at_once(data),
        }
    }
    pub(crate) fn flush_at_once(&self) -> io::Result<Option<()>> {
        match self {
            Self::Plain(_) => Ok(Some(())),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().flush_at_once(),
        }
    }
    /// End the output behind all that is owed, a queue included. `None` if that takes more room,
    /// and then another call goes on.
    pub(crate) fn finish_at_once(&self) -> io::Result<Option<()>> {
        match self {
            Self::Plain(plain) => plain.finish().map(Some),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().finish_at_once(),
        }
    }
}

impl Transport {
    /// `best` is what the driver would rather speak.
    pub(crate) fn open(
        conn: &Conn,
        unopened: Unopened,
        _handshake: straumr_base::time::Timeout,
        _best: crate::HttpProtocol,
    ) -> Result<Self, Failed> {
        // Inbound::Tls carries TCP itself. A Unix socket can only arrive as Plain.
        let (inbound, _slot) = unopened.into_inbound();
        #[cfg_attr(
            not(feature = "tls"),
            expect(
                clippy::infallible_destructuring_match,
                reason = "with TLS there is another"
            )
        )]
        let socket = match inbound {
            Inbound::Plain(socket) => socket,
            #[cfg(feature = "tls")]
            Inbound::Tls(socket, acceptor) => {
                return Self::secure(conn, (socket, &acceptor), _slot, _handshake, _best);
            }
        };
        #[cfg(not(feature = "tls"))]
        let _ = conn;
        Ok(Self::Plain(Plain::new(socket)))
    }

    #[cfg(feature = "tls")]
    fn secure(
        conn: &Conn,
        (socket, acceptor): (Arc<TcpStream>, &crate::tls::Acceptor),
        slot: Arc<Slot>,
        handshake: straumr_base::time::Timeout,
        best: crate::HttpProtocol,
    ) -> Result<Self, Failed> {
        conn.phase(Phase::Handshake);
        let end = Deadline::after(conn.now(), handshake);
        conn.left(Wait(end, Budget::Handshake))?;
        let stream = crate::tls::stream::Channel::accept(
            acceptor.connection(best),
            socket,
            Some(slot),
            end.earlier(conn.life.limits().total())
                .expect("one connection clock"),
            conn.clock().clone(),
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
        conn.life.whose().secured(&info);
        Ok(Self::Tls(Box::new(std::cell::RefCell::new(stream)), info))
    }

    #[cfg(feature = "tls")]
    pub(crate) fn info(&self) -> Option<&Arc<crate::tls::Info>> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(_, info) => Some(info),
        }
    }

    /// Offer pending TLS output and return whether any still needs room.
    pub(crate) fn offer(&self) -> io::Result<bool> {
        match self {
            Self::Plain(_) => Ok(false),
            #[cfg(feature = "tls")]
            Self::Tls(stream, _) => stream.borrow_mut().offer(),
        }
    }

    pub(crate) fn try_read(
        &self,
        buf: &mut [u8],
        _left: super::Bounds<'_>,
        _reads: &mut usize,
    ) -> io::Result<Option<usize>> {
        match self {
            Self::Plain(plain) => plain.socket().try_read(buf),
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
        use crate::{
            exchange::{Found, probe},
            time::Attempt,
        };
        let end = self.write_deadline();
        probe(
            &mut (),
            |_| usize::MAX,
            |(), buf, reads| {
                let (now, outer) = self.budget()?;
                let hard = end.earlier(outer).expect("one connection clock");
                let write = hard.left(now).expect("one server clock");
                let read =
                    stream.try_read(buf, super::Bounds::new(self.clock(), hard, write), reads);
                match read {
                    Ok(Some(n)) => Ok(Attempt::Done(n)),
                    Ok(None) if *reads == 0 => Ok(Attempt::Blocked),
                    Ok(None) => match stream.offer() {
                        Err(e) if crate::time::interrupted(&e) => Ok(Attempt::Interrupted),
                        Err(e) => Err(Halt::from(e)),
                        Ok(more) => {
                            if more {
                                *reads = 0;
                            }
                            Ok(Attempt::Blocked)
                        }
                    },
                    Err(e) if crate::time::interrupted(&e) => Ok(Attempt::Interrupted),
                    Err(e) => Err(Halt::from(e)),
                }
            },
            |(), _| self.discarded.set(true),
        )
        .map(|found| matches!(found, Found::More | Found::Interrupted))
    }
}
