//! Blocking TLS over a socket shared with the listener's registry.
use super::{Info, Offered};
use crate::{
    blocking::{
        self,
        endpoint::{self, Endpoint, Security},
        listener::Slot,
        taken::{Attempt, ReadNow, Taken},
    },
    pace::{Pace, Paced},
    time::{Budget, Deadline, Halt, Transfer, attempt, left, retry_in_steps},
};
use rustix::event::{PollFd, PollFlags, poll};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::TcpStream,
    sync::Arc,
    time::{Duration, Instant},
};
use straumr_base::time::Clock;
use straumr_host::{
    socket::{at_once, write_failed},
    stream::{BoundedIo, transport::TransportWaits},
};
use straumr_tls::{Attempt as Call, Awaited, Needs, SignerInput, SignerWait, TlsStream};

/// One TLS operation can take many socket operations, and a read can write.
/// They share two deadlines, so a trickling peer gains nothing. A read that
/// runs out of time can go on later. A record that was not sent whole in time
/// ends the connection: a write here never says `WouldBlock`, which is all the
/// TLS stream goes on from. So output has a deadline of its own, and nothing
/// that merely wants to look up ends it.
struct Wire {
    /// The TLS constructor consumes its transport on failure. Only this handshake
    /// shares the reason with the caller. Never infer it from a TLS error payload.
    opening: Option<Arc<std::sync::OnceLock<Halt<()>>>>,

    clock: Arc<dyn Clock>,
    socket: Arc<TcpStream>,
    /// The connection's registration.
    slot: Option<Arc<Slot>>,
    read_end: Deadline,
    write_end: Deadline,
    /// For a reply: the pace that its blocks keep to, and when it has to end whatever that says.
    /// It moves `write_end` on as blocks leave, also in the middle of a record.
    pace: Option<(Pace, Deadline)>,
    /// When a read comes back to its driver, by the time of the system: that wants to look at
    /// something else, on a clock that stands still too.
    slice: Option<Instant>,
    /// Reads left in a probe, none of which waits.
    probe: Option<usize>,
    /// Nothing waits, output included. What does not go now stays in the TLS
    /// stream, in front of all later output.
    restless: bool,
    /// Sending the close_notify, which a stop is no reason to leave out.
    closing: bool,
    /// Where the output of a parked session goes.
    #[cfg(feature = "web")]
    outbox: Option<Arc<crate::streaming::outbox::Outbox>>,
}

impl Wire {
    /// Read and Write require an error here. Signal the TLS machine separately
    /// from the decision returned to the server.
    fn signal(&self, halt: Halt, kind: ErrorKind) -> io::Error {
        if let Halt::Lost(error) = halt {
            return error;
        }
        if let Some(opening) = &self.opening {
            let _first = opening.set(halt.map(drop));
        }
        kind.into()
    }
    fn bridge(&self, halt: Halt) -> io::Error {
        let kind = halt.kind();
        self.signal(halt, kind)
    }
    /// Whether a stop or an eviction wants this thread back. It shuts the
    /// read side of a head reader and of nobody else.
    fn called_back(&self) -> bool {
        self.slot.as_ref().is_some_and(|slot| slot.called_back())
    }

    /// Whether to give up on output the peer does not take. Once evicted, the
    /// connection holds up another peer.
    fn given_up(&self) -> bool {
        self.slot.as_ref().is_some_and(|slot| slot.evicted())
            || (!self.closing && self.called_back())
    }

    /// Shut the write side, behind all output.
    fn shut(&self) -> io::Result<()> {
        #[cfg(feature = "web")]
        if let Some(outbox) = &self.outbox {
            return outbox.finish().map_err(|e| outbox.reported(e));
        }
        crate::goodbye::WriteEnd::send(|| self.socket.shutdown(std::net::Shutdown::Write))
    }

    /// One write to the socket, of what goes into one.
    fn send(&self, buf: &[u8]) -> io::Result<usize> {
        let sent = (&*self.socket).write(endpoint::first(buf));
        sent.map_err(write_failed)
    }

    /// What a stop leaves the connection. Nothing goes on after that.
    fn remaining(&self) -> Transfer<straumr_base::time::Remaining> {
        match &self.slot {
            Some(slot) => Ok(slot.remaining()?),
            None => Ok(straumr_base::time::Remaining::Unlimited),
        }
    }

    /// What may end a handshake that waits for a signer, or the time it still has.
    fn may_wait(&self) -> io::Result<Duration> {
        let drain = self.remaining().map_err(|e| self.bridge(e))?;
        if self.called_back() {
            return Err(self.bridge(Halt::CalledBack));
        }
        let left = left(
            self.read_end,
            straumr_base::time::now(self.clock.as_ref()),
            Budget::Handshake,
        );
        let left = left.map_err(|e| self.signal(e, ErrorKind::WouldBlock))?;
        Ok(left.min(drain).capped(straumr_base::time::MAX_WAIT))
    }

    /// Wait for the signer and for the peer at once, for a while. Nothing shuts the
    /// signer's descriptor for a stop or an eviction, so there is a look for them now and
    /// then. Neither the signer nor the peer goes on once the time is up.
    fn await_signer(
        &self,
        signer: &SignerWait<'_>,
        buf: Option<SignerInput<'_>>,
    ) -> io::Result<Awaited> {
        let mut step = straumr_base::time::wait_step(self.may_wait()?).min(self.step());
        if let SignerWait::Pause(length) = signer {
            step = step.min(*length);
        }
        let mut awaited = Awaited::default();
        let mut fds = Vec::with_capacity(2);
        // Without room for input it would only end every wait at once.
        let listens = buf.is_some();
        if listens {
            fds.push(PollFd::new(&*self.socket, endpoint::READABLE));
        }
        #[cfg(unix)]
        if let SignerWait::Descriptor(readiness) = signer {
            fds.push(readiness.poll_fd());
        }
        #[cfg(not(unix))]
        if let SignerWait::Descriptor(_) = signer {
            // There are none.
            awaited = Awaited::Ready;
        }
        // Winsock refuses to wait for nothing.
        if fds.is_empty() {
            // real-time: it is the pause that the signer asks for, or a part of it.
            std::thread::sleep(step);
        } else {
            // real-time: neither a stop nor a clock ends this, so the step is short.
            match poll(&mut fds, Some(&endpoint::timespec(step))) {
                Ok(_) => {}
                // Nothing is known then, and a stop or the end of the time still counts.
                Err(rustix::io::Errno::INTR) => fds.clear(),
                Err(error) => return Err(error.into()),
            }
        }
        let ready = |fd: Option<&PollFd<'_>>| fd.is_some_and(|fd| !fd.revents().is_empty());
        if ready(fds.get(usize::from(listens))) {
            awaited = Awaited::Ready;
        }
        if let Some(slot) = buf
            && ready(fds.first())
        {
            match slot.read_with(|buf| (&*self.socket).read(buf)) {
                Ok(()) => {}
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(error) => return Err(error),
            }
        }
        // Also if the end of the input is that of a stop.
        self.may_wait()?;
        Ok(awaited)
    }

    /// How long to wait for the socket alone. The registry can shut its read side, but wakes
    /// nobody who waits for anything else, and neither does a clock of another time.
    fn step(&self) -> Duration {
        if self.slot.is_some() {
            endpoint::SAMPLE
        } else {
            crate::clock::look(&*self.clock).capped(straumr_base::time::MAX_WAIT)
        }
    }

    /// Do `op` until `end`, the limit for this direction. Before each wait, of `step` at
    /// most, ask whether to `stop`: what needs no wait is done in any case.
    fn attempt<T>(
        &self,
        flags: PollFlags,
        (end, direction): (Deadline, Budget),
        slice: Option<Instant>,
        step: Duration,
        stop: impl Fn(&Self) -> bool,
        mut op: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        let budget = || {
            let drain = self.remaining()?;
            let limit = if self.opening.is_some() {
                Budget::Handshake
            } else {
                direction
            };
            Ok(left(end, straumr_base::time::now(self.clock.as_ref()), limit)?.min(drain))
        };
        let steps = || match slice {
            // real-time: so is the slice.
            Some(end) => step.min(end.saturating_duration_since(Instant::now())),
            None => step,
        };
        let result = retry_in_steps(steps, budget, |left| {
            let first = op();
            if !matches!(&first,Err(e) if e.kind()==ErrorKind::WouldBlock) {
                return attempt(first.map(Some));
            }
            if stop(self) {
                return Err(Halt::CalledBack);
            }
            let wait = left.capped(steps());
            if wait.is_zero() {
                return attempt(Ok(None));
            }
            if endpoint::wait(&*self.socket, flags, wait)? {
                budget()?;
                attempt(op().map(Some))
            } else {
                attempt(first.map(Some))
            }
        });
        match result {
            Ok(Some(t)) => Ok(t),
            Ok(None) => Err(ErrorKind::WouldBlock.into()),
            #[cfg(feature = "web")]
            Err(e @ Halt::Budget(Budget::Write)) if let Some(outbox) = &self.outbox => {
                Err(outbox.reported(outbox.fail(e)))
            }
            Err(e @ Halt::Budget(_)) => {
                let kind = if direction == Budget::TlsRead {
                    ErrorKind::WouldBlock
                } else {
                    ErrorKind::TimedOut
                };
                Err(self.signal(e, kind))
            }
            Err(e) => Err(self.bridge(e)),
        }
    }
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = match &mut self.probe {
            Some(0) => return Err(ErrorKind::WouldBlock.into()),
            Some(left) => {
                *left -= 1;
                endpoint::read(&*self.socket, buf, Duration::ZERO)?
            }
            None if self.restless => at_once(|| (&*self.socket).read(buf))?,
            None => self.attempt(
                endpoint::READABLE,
                (self.read_end, Budget::TlsRead),
                self.slice,
                crate::clock::look(&*self.clock).capped(straumr_base::time::MAX_WAIT),
                Self::called_back,
                || (&*self.socket).read(buf),
            )?,
        };
        // Reporting the shut read side as the end would fail the TLS stream,
        // which still has to say goodbye. Anybody else's end is the peer's,
        // unless the server has cut the connection off.
        if n == 0 {
            #[cfg(feature = "web")]
            if let Some(outbox) = &self.outbox {
                outbox.check().map_err(|e| outbox.reported(e))?;
            }
            self.remaining().map_err(|e| self.bridge(e))?;
            if self.called_back() {
                return Err(self.bridge(Halt::CalledBack));
            }
        }
        Ok(n)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.put(buf)?;
        if let Some((pace, end)) = &mut self.pace {
            if pace.moved(n) {
                pace.watch(true, straumr_base::time::now(self.clock.as_ref()));
            }
            self.write_end = pace.end().earlier(*end).expect("one connection clock");
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        #[cfg(feature = "web")]
        if let Some(outbox) = &self.outbox {
            return outbox.check().map_err(|e| outbox.reported(e));
        }
        Ok(())
    }
}
impl Wire {
    fn put(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.restless {
            self.remaining().map_err(|e| self.bridge(e))?;
            return at_once(|| self.send(buf));
        }
        // Whole, whether or not there is room. What fails here ends the stream.
        #[cfg(feature = "web")]
        if let Some(outbox) = &self.outbox {
            self.remaining().map_err(|e| self.bridge(e))?;
            if let Some(n) = outbox
                .push(buf, self.write_end)
                .map_err(|e| outbox.reported(e))?
            {
                return Ok(n);
            }
        }
        // Half a record is of no use to the peer, and ends the stream.
        // `TimedOut` is not the driver's own error for a budget: after this
        // one there is no stream left to answer on.
        self.attempt(
            PollFlags::OUT,
            (self.write_end, Budget::Write),
            None,
            self.step(),
            Self::given_up,
            || self.send(buf),
        )
    }
}

/// A TLS connection and the two ways to use it. The operations of a driver of HTTP wait below
/// TLS, see [`Wire`]. Those that do nothing but what can be done at once are for whoever waits
/// above it, see [`Taken`].
pub(crate) struct Channel {
    tls: TlsStream<Wire>,
    socket: Arc<TcpStream>,
    info: Arc<Info>,
    /// That of the next operation of a driver, whose durations it bounds.
    end: Deadline,
    /// The goodbye is said, and this has come of the end of the socket behind it: the code of
    /// the system if that failed, which every later call says again.
    ended: Option<Result<(), i32>>,
}

/// A blocking TLS connection. Each read, write and close is bounded as a whole
/// by the timeout last set for its direction. A peer that disappears without
/// close_notify gives [`ErrorKind::UnexpectedEof`].
///
/// A read, a write, a flush or a close that gives [`ErrorKind::WouldBlock`] has run out of time
/// and can be made again. A write returns what TLS has taken, and the next
/// call sends what is left of that first. One that gives an error has taken nothing, but
/// `write_all` does not say how much it had written before it. A timeout of zero makes one
/// attempt.
///
/// A driver with timers of its own, such as the blocking WebSocket of `straumr-ws`, can have a call
/// return for them (`straumr_host::stream::Operation`), and needs no timeout here. If this stream was given
/// [a clock](super::Acceptor::accept_with_clock), that has to go on together with the driver's.
///
/// Dropping it sends nothing. Call [`close`](Self::close) to end a connection
/// that you took over after an upgrade, also one that the peer has ended: before TLS 1.3 it is
/// owed an answer to that, which a read sends only as far as there is room.
pub struct Stream {
    channel: Channel,
    waits: TransportWaits,
    timeouts: crate::tuning::StreamTimeouts,
}

impl Stream {
    pub(crate) fn accept(
        offered: Offered,
        socket: Arc<TcpStream>,
        end: Deadline,
        clock: Arc<dyn Clock>,
    ) -> io::Result<Self> {
        Ok(Self {
            channel: Channel::accept(offered, socket, None, end, clock)
                .map_err(Halt::into_error)?,
            waits: TransportWaits::default(),
            timeouts: crate::tuning::StreamTimeouts::standalone(),
        })
    }

    pub fn info(&self) -> &Arc<Info> {
        &self.channel.info
    }

    /// The socket, for its addresses or to shut it down from another thread.
    /// Reading from it, writing to it or changing its blocking mode breaks
    /// the connection.
    pub fn socket(&self) -> &TcpStream {
        &self.channel.socket
    }

    /// Bound every later read. The default after accepting is a day.
    /// [`straumr_base::time::Timeout::Off`] is no limit.
    pub fn set_read_timeout(&mut self, timeout: straumr_base::time::Timeout) {
        self.timeouts.read = timeout;
    }

    /// Bound every later write and the close.
    pub fn set_write_timeout(&mut self, timeout: straumr_base::time::Timeout) {
        self.timeouts.write = timeout;
    }

    /// Send close_notify and shut the write side. Reading remains possible. After a
    /// [`WouldBlock`](ErrorKind::WouldBlock) nothing more can be written, and another call goes on.
    /// Any other error is final and is returned again, and the write side is shut all the same if
    /// it could be.
    pub fn close(&mut self) -> io::Result<()> {
        let timeout = self.timeouts.write;
        let (call, channel) = self.call();
        call.write(timeout, no_end, || room(channel.finish_at_once()))
    }

    /// Nobody but the caller ends such a connection, so there is no server to look at.
    fn call(&mut self) -> (Taken<'_>, &mut Channel) {
        let clock = Arc::clone(&self.channel.tls.get_ref().clock);
        let call = Taken {
            waits: &self.waits,
            // It is only waited for.
            socket: Endpoint::Tcp(Arc::clone(&self.channel.socket), Security::Plain),
            slice: crate::clock::look(&*clock).capped(straumr_base::time::MAX_WAIT),
            clock,
        };
        (call, &mut self.channel)
    }
}

fn no_end() -> Transfer<Deadline> {
    Ok(Deadline::Never)
}

/// What cannot go on is for want of room.
fn room<T>(done: io::Result<Option<T>>) -> Transfer<Attempt<T>> {
    Ok(done?.map_or(Attempt::Later(PollFlags::OUT), Attempt::Done))
}

impl Channel {
    pub(crate) fn accept(
        Offered { conn, best }: Offered,
        socket: Arc<TcpStream>,
        slot: Option<Arc<Slot>>,
        end: Deadline,
        clock: Arc<dyn Clock>,
    ) -> Transfer<Self> {
        let signer_clock = Arc::clone(&clock);
        let opening = Arc::new(std::sync::OnceLock::new());
        let wire = Wire {
            opening: Some(Arc::clone(&opening)),
            clock,
            socket: std::sync::Arc::<_>::clone(&socket),
            slot,
            read_end: end,
            write_end: end,
            pace: None,
            slice: None,
            probe: None,
            restless: false,
            closing: false,
            #[cfg(feature = "web")]
            outbox: None,
        };
        let tls =
            TlsStream::new_awaiting_on(wire, conn, signer_clock.as_ref(), |wire, signer, buf| {
                wire.await_signer(signer, buf)
            });
        let mut tls = tls.map_err(|e| match opening.get() {
            Some(halt) => halt.clone().map(|()| e.into_io()),
            None => Halt::Lost(e.into_io()),
        })?;
        tls.get_mut().opening = None;
        // The last flight can be done just too late.
        left(
            end,
            straumr_base::time::now(tls.get_ref().clock.as_ref()),
            Budget::Handshake,
        )?;
        let info = Info::new(tls.connection(), best)?;
        Ok(Self {
            tls,
            socket,
            info,
            end: Deadline::Never,
            ended: None,
        })
    }

    pub(crate) fn info(&self) -> &Arc<Info> {
        &self.info
    }

    fn finish(&mut self, left: straumr_base::time::Remaining) -> io::Result<()> {
        if let Some(ended) = self.outcome() {
            return ended;
        }
        self.start(straumr_base::time::Remaining::For(Duration::ZERO), left);
        self.tls.get_mut().closing = true;
        match self.tls.try_close() {
            Call::Later { reason, .. } => Err(reason),
            said => self.end_socket(said.into_io()),
        }
    }
    pub(crate) fn finish_at_once(&mut self) -> io::Result<Option<()>> {
        if let Some(ended) = self.outcome() {
            return ended.map(Some);
        }
        match self.at_once(TlsStream::try_close) {
            Call::Later {
                needs: Needs::Room, ..
            } => Ok(None),
            Call::Later { reason, .. } => Err(reason),
            said => self.end_socket(said.into_io()).map(Some),
        }
    }

    fn outcome(&self) -> Option<io::Result<()>> {
        let ended = self.ended?;
        Some(ended.map_err(io::Error::from_raw_os_error))
    }

    /// The end of the socket behind the goodbye, also if that has failed for good: the peer is to
    /// hear of the end at least. TLS says such a failure again whenever it is asked.
    fn end_socket(&mut self, said: io::Result<()>) -> io::Result<()> {
        let shut = self.tls.get_mut().shut();
        said?;
        self.ended = match &shut {
            Ok(()) => Some(Ok(())),
            // Without a code it is a failure of the outbox, which keeps it itself.
            Err(error) => error.raw_os_error().map(Err),
        };
        shut
    }

    #[cfg(feature = "web")]
    pub(crate) fn queue(&mut self, outbox: Arc<crate::streaming::outbox::Outbox>) {
        self.tls.get_mut().outbox = Some(outbox);
    }

    /// Every transport operation in this call returns immediately.
    fn at_once<T>(&mut self, op: impl FnOnce(&mut TlsStream<Wire>) -> Call<T>) -> Call<T> {
        self.tls.get_mut().restless = true;
        let result = op(&mut self.tls);
        self.tls.get_mut().restless = false;
        result
    }
    fn ready<T>(call: Call<T>) -> io::Result<Option<T>> {
        match call {
            Call::Later {
                needs: Needs::Room | Needs::Input | Needs::Either,
                ..
            } => Ok(None),
            other => other.into_io().map(Some),
        }
    }
    pub(crate) fn read_at_once(&mut self, buf: &mut [u8]) -> io::Result<ReadNow> {
        match self.at_once(|tls| tls.read_immediate(buf)) {
            Call::Done(read) => Ok(ReadNow::Done {
                count: read.count(),
                #[cfg(feature = "h2")]
                owes: self.tls.output_owed(),
            }),
            Call::Later { needs, reason } => Ok(ReadNow::Later(match needs {
                Needs::Room => PollFlags::OUT,
                // Taken attaches its own wait token to the loss before polling.
                Needs::Input | Needs::Loss => endpoint::READABLE,
                Needs::Either => endpoint::READABLE | PollFlags::OUT,
                Needs::Retry | Needs::Recalled => return Err(reason),
            })),
            Call::Failed(e) => Err(e.into_io()),
        }
    }
    pub(crate) fn write_at_once(&mut self, data: &[u8]) -> io::Result<Option<usize>> {
        Self::ready(self.at_once(|tls| tls.try_write(data)))
    }
    pub(crate) fn flush_at_once(&mut self) -> io::Result<Option<()>> {
        Self::ready(self.at_once(TlsStream::try_flush))
    }
    pub(crate) fn offer(&mut self) -> io::Result<bool> {
        Ok(self.tls.output_owed() && self.flush_at_once()?.is_none())
    }

    fn start(&mut self, read: straumr_base::time::Remaining, write: straumr_base::time::Remaining) {
        let wire = self.tls.get_mut();
        let now = straumr_base::time::now(wire.clock.as_ref());
        let end = std::mem::replace(&mut self.end, Deadline::Never);
        wire.read_end = Deadline::after(now, read.timeout())
            .earlier(end)
            .expect("one connection clock");
        wire.write_end = Deadline::after(now, write.timeout())
            .earlier(end)
            .expect("one connection clock");
        wire.slice = None;
    }

    /// Read decrypted bytes that are there without waiting. `None` when the
    /// records that have arrived hold none. A record cut short stays where
    /// it is until the rest comes. An answer to the peer, its goodbye for one,
    /// goes out as far as there is room, and the rest with the next output. Only
    /// that of a parked session has until `left`, in its outbox.
    pub(crate) fn try_read(
        &mut self,
        buf: &mut [u8],
        left: straumr_base::time::Remaining,
        reads: &mut usize,
    ) -> io::Result<Option<usize>> {
        self.start(straumr_base::time::Remaining::For(Duration::ZERO), left);
        self.tls.get_mut().probe = Some(*reads);
        #[cfg(feature = "web")]
        let parked = self.tls.get_ref().outbox.is_some();
        #[cfg(not(feature = "web"))]
        let parked = false;
        let result = if parked {
            Self::ready(self.tls.try_read(buf)).map(|read| read.map(straumr_tls::Received::count))
        } else {
            self.read_at_once(buf).map(|read| match read {
                ReadNow::Done { count, .. } => Some(count),
                ReadNow::Later(_) => None,
            })
        };
        *reads = self
            .tls
            .get_mut()
            .probe
            .take()
            .expect("probe budget installed");
        result
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let timeout = self.timeouts.read;
        let (call, channel) = self.call();
        call.read(timeout, no_end, || Ok(channel.read_at_once(buf)?.attempt()))
    }
}

/// Its waits are made here, above TLS, and end by the timers of a driver.
impl BoundedIo for Stream {
    fn bounded(&self) -> bool {
        true
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = self.timeouts.write;
        let (call, channel) = self.call();
        call.write_some(
            timeout,
            no_end,
            channel,
            |channel| Ok(channel.write_at_once(buf)?),
            |channel| Ok(channel.offer()?),
        )
    }
    fn flush(&mut self) -> io::Result<()> {
        let timeout = self.timeouts.write;
        let (call, channel) = self.call();
        call.write(timeout, no_end, || room(channel.flush_at_once()))
    }
}

/// For a driver that serves the connection.
impl blocking::Stream for Stream {
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        left: straumr_base::time::Remaining,
    ) -> io::Result<usize> {
        self.channel.read_within(buf, wait, left)
    }
    fn write_within(
        &mut self,
        data: &[u8],
        left: straumr_base::time::Remaining,
    ) -> io::Result<usize> {
        self.channel.write_within(data, left)
    }
    fn flush_within(&mut self, left: straumr_base::time::Remaining) -> io::Result<()> {
        self.channel.flush_within(left)
    }
    fn finish_writing(&mut self, left: straumr_base::time::Remaining) -> io::Result<()> {
        self.channel.finish_writing(left)
    }
    fn tls(&self) -> Option<&Arc<Info>> {
        Some(self.info())
    }
    fn end_at(&mut self, clock: &Arc<dyn Clock>, end: Deadline) {
        self.channel.end_at(clock, end);
    }
    fn has_left(&self) -> bool {
        self.channel.has_left()
    }
    fn paces(&self) -> bool {
        self.channel.paces()
    }
    fn write_paced(&mut self, data: &[u8], pace: &mut Paced) -> io::Result<usize> {
        self.channel.write_paced(data, pace)
    }
}

impl blocking::Stream for Channel {
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        left: straumr_base::time::Remaining,
    ) -> io::Result<usize> {
        self.start(left, left);
        // real-time: it bounds the wait, and no budget.
        self.tls.get_mut().slice = Some(Instant::now() + straumr_base::time::wait_step(wait));
        self.tls.read(buf)
    }
    fn write_within(
        &mut self,
        data: &[u8],
        left: straumr_base::time::Remaining,
    ) -> io::Result<usize> {
        self.start(straumr_base::time::Remaining::For(Duration::ZERO), left);
        self.tls.write(data)
    }
    fn has_left(&self) -> bool {
        #[cfg(feature = "web")]
        if let Some(outbox) = &self.tls.get_ref().outbox {
            return !self.tls.output_owed() && outbox.has_left();
        }
        !self.tls.output_owed() && endpoint::has_left(&*self.socket)
    }
    fn paces(&self) -> bool {
        true
    }
    fn write_paced(&mut self, data: &[u8], pace: &mut Paced) -> io::Result<usize> {
        let end = self.end;
        self.start(
            straumr_base::time::Remaining::For(Duration::ZERO),
            straumr_base::time::Remaining::Unlimited,
        );
        let own = std::mem::replace(&mut pace.0, Pace::new(straumr_base::time::Timeout::Off));
        let wire = self.tls.get_mut();
        wire.write_end = own.end().earlier(end).expect("one connection clock");
        wire.pace = Some((own, end));
        let wrote = self.tls.write(data);
        if let Some((own, _)) = self.tls.get_mut().pace.take() {
            pace.0 = own;
        }
        wrote
    }
    fn flush_within(&mut self, left: straumr_base::time::Remaining) -> io::Result<()> {
        self.start(straumr_base::time::Remaining::For(Duration::ZERO), left);
        self.tls.flush()
    }
    fn finish_writing(&mut self, left: straumr_base::time::Remaining) -> io::Result<()> {
        self.finish(left)
    }
    fn end_at(&mut self, clock: &Arc<dyn Clock>, end: Deadline) {
        let own = &mut self.tls.get_mut().clock;
        if !straumr_base::time::same_time(clock, own) {
            *own = Arc::clone(clock);
        }
        self.end = end;
    }
}

#[cfg(test)]
mod tests;

impl straumr_host::stream::Punctual for Stream {
    fn say_goodbye(&mut self, _: straumr_host::stream::Confirmation) -> io::Result<()> {
        self.close()
    }
    fn shut_output(&self) -> io::Result<straumr_host::stream::WriteEnd> {
        Ok(straumr_host::stream::WriteEnd::Sent)
    }
    fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        let timeout = self.timeouts.read;
        self.call().0.discard(timeout, no_end, chunk)
    }
}
