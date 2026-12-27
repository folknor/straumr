//! Blocking TLS over a socket shared with the listener's registry.
use super::Info;
use crate::{
    blocking::{
        self,
        endpoint::{self, Endpoint, Security},
        listener::Slot,
        taken::{Attempt, Taken, input},
    },
    failure::CutShort,
    time::{Deadline, MAX_WAIT, expired, left, retry},
};
use rustix::event::{PollFd, PollFlags, poll};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::TcpStream,
    sync::Arc,
    time::{Duration, Instant},
};
use straumr_time::{Clock, Waits};
use straumr_tls::{Awaited, SignerWait, TlsStream, tls::Connection};

/// One TLS operation can take many socket operations, and a read can write.
/// They share two deadlines, so a trickling peer gains nothing. A read that
/// runs out of time can go on later. A record that was not sent whole in time
/// ends the connection: a write here never says `WouldBlock`, which is all the
/// TLS stream goes on from. So output has a deadline of its own, and nothing
/// that merely wants to look up ends it.
struct Wire {
    clock: Arc<dyn Clock>,
    socket: Arc<TcpStream>,
    /// The connection's registration.
    slot: Option<Arc<Slot>>,
    read_end: Deadline,
    write_end: Deadline,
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
    outbox: Option<Arc<crate::web::outbox::Outbox>>,
}

/// A wait on this socket ran out. A system timeout has a different cause
/// even if the handshake deadline has passed by the time TLS returns it.
#[derive(Debug)]
pub(crate) struct WireTimeout;

impl std::fmt::Display for WireTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the wait for the TLS socket expired")
    }
}

impl std::error::Error for WireTimeout {}

fn wire_timeout(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(cause) if cause.is::<WireTimeout>())
}

fn handshake_error(error: io::Error) -> io::Error {
    if wire_timeout(&error) {
        expired()
    } else {
        error
    }
}

impl Wire {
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
            return outbox.finish();
        }
        loop {
            return match self.socket.shutdown(std::net::Shutdown::Write) {
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                // If the socket is connected no more, nothing is left to shut.
                Err(error) if error.kind() == ErrorKind::NotConnected => Ok(()),
                result => result,
            };
        }
    }

    /// What a stop leaves the connection. Nothing goes on after that.
    fn remaining(&self) -> io::Result<Duration> {
        match &self.slot {
            Some(slot) => Ok(slot.remaining()?),
            None => Ok(Duration::MAX),
        }
    }

    /// What may end a handshake that waits for a signer, or the time it still has.
    fn may_wait(&self) -> io::Result<Duration> {
        let drain = self.remaining()?;
        if self.called_back() {
            return Err(CutShort.into());
        }
        let left = left(self.read_end, self.clock.now());
        let left = left.map_err(|_| io::Error::new(ErrorKind::WouldBlock, WireTimeout))?;
        Ok(left.min(drain))
    }

    /// Wait for the signer and for the peer at once, for a while. Nothing shuts the
    /// signer's descriptor for a stop or an eviction, so there is a look for them now and
    /// then. Neither the signer nor the peer goes on once the time is up.
    fn await_signer(&self, signer: &SignerWait<'_>, buf: &mut [u8]) -> io::Result<Awaited> {
        let mut step = straumr_time::wait_step(self.may_wait()?).min(self.step());
        if let SignerWait::Pause(length) = signer {
            step = step.min(*length);
        }
        let mut awaited = Awaited::default();
        let mut fds = Vec::with_capacity(2);
        // Without room for input it would only end every wait at once.
        let listens = !buf.is_empty();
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
            awaited.signer = Some(Ok(()));
        }
        // Winsock refuses to wait for nothing.
        if fds.is_empty() {
            // real-time: it is a look at the clock now and then.
            std::thread::sleep(step);
        } else {
            match poll(&mut fds, Some(&endpoint::timespec(step))) {
                Ok(_) => {}
                // Nothing is known then, and a stop or the end of the time still counts.
                Err(rustix::io::Errno::INTR) => fds.clear(),
                Err(error) => return Err(error.into()),
            }
        }
        let ready = |fd: Option<&PollFd<'_>>| fd.is_some_and(|fd| !fd.revents().is_empty());
        if ready(fds.get(usize::from(listens))) {
            awaited.signer = Some(Ok(()));
        }
        if listens && ready(fds.first()) {
            match (&*self.socket).read(buf) {
                Ok(n) => awaited.input = Some(n),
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
            crate::clock::look(&*self.clock)
        }
    }

    /// Do `op` until `end`, which gives `over`. Before each wait, of `step` at
    /// most, ask whether to `stop`: what needs no wait is done in any case.
    fn attempt<T>(
        &self,
        flags: PollFlags,
        (end, over): (Deadline, ErrorKind),
        slice: Option<Instant>,
        step: Duration,
        stop: impl Fn(&Self) -> bool,
        mut op: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        let budget = || {
            let drain = self.remaining()?;
            let left =
                left(end, self.clock.now()).map_err(|_| io::Error::new(over, WireTimeout))?;
            Ok(left.min(drain))
        };
        retry(budget, |left| match op() {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if stop(self) {
                    return Err(CutShort.into());
                }
                let mut step = left.min(step);
                if let Some(end) = slice {
                    // real-time: so is the slice.
                    let left = end.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(None);
                    }
                    step = step.min(left);
                }
                if endpoint::wait(&*self.socket, flags, step)? {
                    budget()?;
                    op().map(Some)
                } else {
                    Err(error)
                }
            }
            result => result.map(Some),
        })?
        // Nothing was wrong, so the stream goes on from there.
        .ok_or_else(|| io::Error::new(ErrorKind::WouldBlock, WireTimeout))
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
            None if self.restless => (&*self.socket).read(buf)?,
            None => self.attempt(
                endpoint::READABLE,
                (self.read_end, ErrorKind::WouldBlock),
                self.slice,
                crate::clock::look(&*self.clock),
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
                outbox.check()?;
            }
            self.remaining()?;
            if self.called_back() {
                return Err(CutShort.into());
            }
        }
        Ok(n)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.restless {
            self.remaining()?;
            return (&*self.socket).write(endpoint::first(buf));
        }
        // Whole, whether or not there is room. What fails here ends the stream.
        #[cfg(feature = "web")]
        if let Some(outbox) = &self.outbox {
            self.remaining()?;
            if let Some(n) = outbox.push(buf, self.write_end)? {
                return Ok(n);
            }
        }
        // Half a record is of no use to the peer, and ends the stream.
        // `TimedOut` is not the driver's own error for a budget: after this
        // one there is no stream left to answer on.
        let result = self.attempt(
            PollFlags::OUT,
            (self.write_end, ErrorKind::TimedOut),
            None,
            self.step(),
            Self::given_up,
            || (&*self.socket).write(endpoint::first(buf)),
        );
        // The TLS stream keeps this to itself if it has taken the plaintext,
        // and may never be called again.
        #[cfg(feature = "web")]
        let result = match (&self.outbox, result) {
            (Some(outbox), Err(error)) if wire_timeout(&error) => Err(outbox.fail(error)),
            (_, result) => result,
        };
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        #[cfg(feature = "web")]
        if let Some(outbox) = &self.outbox {
            return outbox.check();
        }
        Ok(())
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
/// A read that gives [`ErrorKind::TimedOut`] can be made again, and so can a write, a flush or
/// a close that gives [`ErrorKind::WouldBlock`]. A write returns what TLS has taken, and the next
/// call sends what is left of that first. One that gives an error has taken nothing, but
/// `write_all` does not say how much it had written before it. A timeout of zero makes one
/// attempt.
///
/// A driver with timers of its own, such as the blocking WebSocket of `straumr-ws`, can have a call
/// return for them (`straumr_time::Operation`), and needs no timeout here. If this stream was given
/// [a clock](super::Acceptor::accept_with_clock), that has to go on together with the driver's.
///
/// Dropping it sends nothing. Call [`close`](Self::close) to end a connection
/// that you took over after an upgrade, also one that the peer has ended: before TLS 1.3 it is
/// owed an answer to that, which a read sends only as far as there is room.
pub struct Stream {
    channel: Channel,
    waits: Waits,
    read: Duration,
    write: Duration,
}

impl Stream {
    pub(crate) fn accept(
        conn: Connection,
        socket: Arc<TcpStream>,
        end: Deadline,
        clock: Arc<dyn Clock>,
    ) -> io::Result<Self> {
        Ok(Self {
            channel: Channel::accept(conn, socket, None, end, clock)?,
            waits: Waits::default(),
            read: crate::time::TAKEN_OVER_TIMEOUT,
            write: crate::time::TAKEN_OVER_TIMEOUT,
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
    /// [`Duration::MAX`] is no limit.
    pub fn set_read_timeout(&mut self, timeout: Duration) {
        self.read = timeout;
    }

    /// Bound every later write and the close.
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write = timeout;
    }

    /// Send close_notify and shut the write side. Reading remains possible. After a
    /// [`WouldBlock`](ErrorKind::WouldBlock) nothing more can be written, and another call goes on.
    /// Any other error is final and is returned again, and the write side is shut all the same if
    /// it could be.
    pub fn close(&mut self) -> io::Result<()> {
        let timeout = self.write;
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
            slice: crate::clock::look(&*clock),
            clock,
        };
        (call, &mut self.channel)
    }
}

fn no_end() -> io::Result<Deadline> {
    Ok(Deadline::NEVER)
}

/// What cannot go on is for want of room.
fn room<T>(done: io::Result<Option<T>>) -> io::Result<Attempt<T>> {
    Ok(done?.map_or(Attempt::Later(PollFlags::OUT), Attempt::Done))
}

impl Channel {
    pub(crate) fn accept(
        conn: Connection,
        socket: Arc<TcpStream>,
        slot: Option<Arc<Slot>>,
        end: Deadline,
        clock: Arc<dyn Clock>,
    ) -> io::Result<Self> {
        let wire = Wire {
            clock,
            socket: std::sync::Arc::<_>::clone(&socket),
            slot,
            read_end: end,
            write_end: end,
            slice: None,
            probe: None,
            restless: false,
            closing: false,
            #[cfg(feature = "web")]
            outbox: None,
        };
        let tls = TlsStream::new_awaiting(wire, conn, |wire, signer, buf| {
            wire.await_signer(signer, buf)
        });
        let tls = tls.map_err(handshake_error)?;
        // The last flight can be done just too late.
        left(end, tls.get_ref().clock.now())?;
        let info = Info::new(tls.connection())?;
        Ok(Self {
            tls,
            socket,
            info,
            end: Deadline::NEVER,
            ended: None,
        })
    }

    pub(crate) fn info(&self) -> &Arc<Info> {
        &self.info
    }

    fn finish(&mut self, left: Duration) -> io::Result<()> {
        if let Some(ended) = self.outcome() {
            return ended;
        }
        self.start(Duration::ZERO, left);
        self.tls.get_mut().closing = true;
        match self.tls.close() {
            Err(error) if error.kind() == ErrorKind::WouldBlock => Err(error),
            said => self.end_socket(said),
        }
    }

    /// End the output as far as there is room. `None` if that takes more, and then another call
    /// goes on where this one was.
    pub(crate) fn finish_at_once(&mut self) -> io::Result<Option<()>> {
        if let Some(ended) = self.outcome() {
            return ended.map(Some);
        }
        let said = match self.at_once(TlsStream::close) {
            Ok((None, _)) => return Ok(None),
            said => said.map(drop),
        };
        self.end_socket(said).map(Some)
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
    pub(crate) fn queue(&mut self, outbox: Arc<crate::web::outbox::Outbox>) {
        self.tls.get_mut().outbox = Some(outbox);
    }

    /// Do `op` without a wait for anything. `None` if it cannot go on now, and
    /// whether that is for want of room, whatever else it needs.
    fn at_once<T>(
        &mut self,
        op: impl FnOnce(&mut TlsStream<Wire>) -> io::Result<T>,
    ) -> io::Result<(Option<T>, bool)> {
        self.tls.get_mut().restless = true;
        let done = op(&mut self.tls);
        self.tls.get_mut().restless = false;
        match done {
            Ok(done) => Ok((Some(done), self.tls.output_owed())),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok((None, self.tls.output_owed())),
            Err(e) => Err(e),
        }
    }
    /// Read what has arrived, also while there is no room for output.
    pub(crate) fn read_at_once(&mut self, buf: &mut [u8]) -> io::Result<(Option<usize>, bool)> {
        self.at_once(|tls| {
            let read = tls.read_past_output(buf);
            // An answer to the peer goes out with whatever there is room for.
            // If it never can, the connection is over, once all that has come
            // is read.
            if tls.output_owed()
                && let Err(lost) = tls.flush()
                && lost.kind() != ErrorKind::WouldBlock
                && matches!(&read, Err(e) if e.kind() == ErrorKind::WouldBlock)
            {
                return Err(lost);
            }
            read
        })
    }
    pub(crate) fn write_at_once(&mut self, data: &[u8]) -> io::Result<Option<usize>> {
        Ok(self.at_once(|tls| tls.write(data))?.0)
    }
    pub(crate) fn flush_at_once(&mut self) -> io::Result<Option<()>> {
        Ok(self.at_once(Write::flush)?.0)
    }
    /// Send what the peer is owed, as far as there is room. Whether there is
    /// more of it, which takes room.
    pub(crate) fn offer(&mut self) -> io::Result<bool> {
        Ok(self.tls.output_owed() && self.flush_at_once()?.is_none())
    }

    fn start(&mut self, read: Duration, write: Duration) {
        let wire = self.tls.get_mut();
        let now = wire.clock.now();
        let end = std::mem::replace(&mut self.end, Deadline::NEVER);
        wire.read_end = Deadline::after(now, read).min(end);
        wire.write_end = Deadline::after(now, write).min(end);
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
        left: Duration,
        reads: &mut usize,
    ) -> io::Result<Option<usize>> {
        self.start(Duration::ZERO, left);
        self.tls.get_mut().probe = Some(*reads);
        #[cfg(feature = "web")]
        let parked = self.tls.get_ref().outbox.is_some();
        #[cfg(not(feature = "web"))]
        let parked = false;
        let result = if parked {
            match self.tls.read(buf) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
                read => read.map(Some),
            }
        } else {
            self.read_at_once(buf).map(|(read, _)| read)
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
        let timeout = self.read;
        let (call, channel) = self.call();
        call.read(timeout, no_end, || {
            let (read, owes) = channel.read_at_once(buf)?;
            Ok(read.map_or(Attempt::Later(input(owes)), Attempt::Done))
        })
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = self.write;
        let (call, channel) = self.call();
        call.write_some(
            timeout,
            no_end,
            channel,
            |channel| channel.write_at_once(buf),
            Channel::offer,
        )
    }
    fn flush(&mut self) -> io::Result<()> {
        let timeout = self.write;
        let (call, channel) = self.call();
        call.write(timeout, no_end, || room(channel.flush_at_once()))
    }
}

/// For a driver that serves the connection.
impl blocking::Stream for Stream {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, left: Duration) -> io::Result<usize> {
        self.channel.read_within(buf, wait, left)
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        self.channel.write_within(data, left)
    }
    fn flush_within(&mut self, left: Duration) -> io::Result<()> {
        self.channel.flush_within(left)
    }
    fn finish_writing(&mut self, left: Duration) -> io::Result<()> {
        self.channel.finish_writing(left)
    }
    fn end_at(&mut self, clock: &Arc<dyn Clock>, end: Deadline) {
        self.channel.end_at(clock, end);
    }
}

impl blocking::Stream for Channel {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, left: Duration) -> io::Result<usize> {
        self.start(left, left);
        if wait < MAX_WAIT {
            // real-time: it bounds the wait, and no budget.
            self.tls.get_mut().slice = Some(Instant::now() + wait);
        }
        self.tls.read(buf)
    }
    fn write_within(&mut self, data: &[u8], left: Duration) -> io::Result<usize> {
        self.start(Duration::ZERO, left);
        self.tls.write(data)
    }
    fn flush_within(&mut self, left: Duration) -> io::Result<()> {
        self.start(Duration::ZERO, left);
        self.tls.flush()
    }
    fn finish_writing(&mut self, left: Duration) -> io::Result<()> {
        self.finish(left)
    }
    fn end_at(&mut self, clock: &Arc<dyn Clock>, end: Deadline) {
        let own = &mut self.tls.get_mut().clock;
        if !straumr_time::same_time(clock, own) {
            *own = Arc::clone(clock);
        }
        self.end = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{blocking::listener::Fate, clock::system};
    use std::net::TcpListener;

    const DRAIN: Duration = Duration::from_secs(60);

    /// The socket of a client that keeps what comes over the wire.
    struct Tap(TcpStream, Vec<u8>);
    impl Read for Tap {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1.extend_from_slice(&buf[..n]);
            Ok(n)
        }
    }
    impl Write for Tap {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.write(data)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// As an application gets it, and its client.
    fn accepted(version: straumr_tls::tls::ProtocolVersion) -> (Stream, TlsStream<Tap>) {
        use straumr_tls::tls::{ClientConfig, ClientPolicy, RootCertStore, Trust};
        let identity = crate::tls::Identity::self_signed(&["localhost"]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let policy = ClientPolicy::public().versions(&[version]);
        let client = ClientConfig::builder(policy, Trust::roots(roots).unwrap())
            .server_name("localhost")
            .build()
            .unwrap();
        let acceptor = crate::tls::Acceptor::new(identity).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let connecting = std::thread::spawn(move || {
            let tap = Tap(TcpStream::connect(addr).unwrap(), Vec::new());
            TlsStream::new(tap, Connection::client(&client).unwrap()).unwrap()
        });
        let socket = listener.accept().unwrap().0;
        let stream = acceptor.accept(socket, DRAIN).unwrap();
        (stream, connecting.join().unwrap())
    }

    /// The client takes nothing until the server has tried to close more than once.
    #[test]
    fn a_goodbye_without_room_is_said_once_behind_all_that_was_taken() {
        use straumr_test_support::{patience, watched};
        watched(patience() * 2, || {
            let (mut stream, mut client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
            // The system of the client may take more for a moment.
            stream.set_write_timeout(endpoint::SAMPLE * 3);
            let mut sent = 0;
            let full = loop {
                match stream.write(&[7; 1 << 14]) {
                    Ok(n) => sent += n,
                    Err(error) => break error,
                }
            };
            assert_eq!(full.kind(), ErrorKind::WouldBlock);
            for timeout in [Duration::ZERO, Duration::from_millis(20), Duration::ZERO] {
                stream.set_write_timeout(timeout);
                assert_eq!(stream.close().unwrap_err().kind(), ErrorKind::WouldBlock);
            }
            assert!(stream.write(b"late").is_err());
            stream.set_write_timeout(Duration::MAX);
            let reading = std::thread::spawn(move || {
                let mut got = Vec::new();
                client.read_to_end(&mut got).unwrap();
                let tap = client.get_mut();
                assert_eq!(tap.read(&mut [0]).unwrap(), 0, "the socket has no end");
                (got, std::mem::take(&mut tap.1))
            });
            stream.close().unwrap();
            stream.close().unwrap();
            let (got, wire) = reading.join().unwrap();
            assert!(got.len() == sent && got.iter().all(|b| *b == 7));
            // An alert of TLS 1.3 is the only record of that length: two bytes, the type and a tag.
            let (mut rest, mut goodbyes) = (&wire[..], 0);
            while let [_, _, _, high, low, tail @ ..] = rest {
                let len = usize::from(u16::from_be_bytes([*high, *low]));
                goodbyes += usize::from(len == 2 + 1 + 16);
                rest = &tail[len..];
            }
            assert_eq!(goodbyes, 1);
        });
    }

    /// Something that is no socket stands in for one that fails.
    #[cfg(unix)]
    fn no_socket() -> Arc<TcpStream> {
        let null = std::fs::File::open("/dev/null").unwrap();
        Arc::new(std::os::fd::OwnedFd::from(null).into())
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_that_cannot_be_shut_is_told_again() {
        let (mut stream, mut client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
        let (said, _) = stream.channel.at_once(TlsStream::close).unwrap();
        said.expect("there is room");
        let wire = stream.channel.tls.get_mut();
        let socket = std::mem::replace(&mut wire.socket, no_socket());
        let failed = stream.close().unwrap_err().raw_os_error();
        assert_eq!(failed, Some(rustix::io::Errno::NOTSOCK.raw_os_error()));
        // Also to a driver, and although it would work now.
        stream.channel.tls.get_mut().socket = socket;
        assert_eq!(stream.close().unwrap_err().raw_os_error(), failed);
        let again = blocking::Stream::finish_writing(&mut stream, DRAIN).unwrap_err();
        assert_eq!(again.raw_os_error(), failed);
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_goodbye_that_fails_for_good_still_ends_the_socket() {
        let (mut stream, mut client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_3);
        let wire = stream.channel.tls.get_mut();
        let socket = std::mem::replace(&mut wire.socket, no_socket());
        // TLS has taken it, and says at the next call what has become of it.
        assert_eq!(stream.write(b"lost").unwrap(), 4);
        stream.channel.tls.get_mut().socket = socket;
        for _ in 0..2 {
            let failed = stream.close().unwrap_err().raw_os_error();
            assert_eq!(failed, Some(rustix::io::Errno::NOTSOCK.raw_os_error()));
        }
        let cut = client.read(&mut [0]).unwrap_err();
        assert_eq!(cut.kind(), ErrorKind::UnexpectedEof);
    }

    /// Before TLS 1.3 it is owed an answer.
    #[test]
    fn a_read_that_finds_the_end_answers_it() {
        let (mut stream, mut client) = accepted(straumr_tls::tls::ProtocolVersion::TLSv1_2);
        client.write_all(b"all").unwrap();
        client.close().unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"all");
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
        stream.close().unwrap();
        assert_eq!(client.get_mut().read(&mut [0]).unwrap(), 0);
    }

    fn wire(reading_head: bool) -> (TcpStream, Wire) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = blocking::Socket::new(listener.accept().unwrap().0).unwrap();
        let socket = Arc::new(socket.release());
        // Woken as a TLS connection is.
        let identity = crate::tls::Identity::self_signed(&["localhost"]).unwrap();
        let security = Security::Tls(crate::tls::Acceptor::new(identity).unwrap());
        let endpoint = Endpoint::Tcp(Arc::clone(&socket), security);
        let wire = Wire {
            clock: system(),
            socket,
            slot: Some(Arc::new(Slot::register(endpoint, reading_head))),
            read_end: Deadline::NEVER,
            write_end: Deadline::NEVER,
            slice: None,
            probe: None,
            restless: false,
            closing: false,
            #[cfg(feature = "web")]
            outbox: None,
        };
        (peer, wire)
    }
    fn soon() -> Deadline {
        Deadline::after(Instant::now(), Duration::from_millis(250))
    }
    /// Write until the peer's buffers are full and more.
    fn fill(wire: &mut Wire) -> ErrorKind {
        loop {
            if let Err(error) = wire.write(&[0; 1 << 16]) {
                return error.kind();
            }
        }
    }

    #[test]
    fn only_the_wires_own_wait_expires_the_handshake() {
        let (_peer, mut wire) = wire(false);
        let end = Deadline::at(Instant::now());
        wire.read_end = end;
        wire.write_end = end;
        for error in [
            wire.read(&mut [0]).unwrap_err(),
            wire.write(b"x").unwrap_err(),
        ] {
            assert!(crate::time::is_expired(&handshake_error(error)));
        }
        let other = io::Error::new(ErrorKind::TimedOut, "transport timeout");
        let reported = handshake_error(other);
        assert!(!crate::time::is_expired(&reported));
        assert_eq!(reported.to_string(), "transport timeout");
    }

    /// Its reset has come before the shutdown. What could not be written is no such end.
    #[test]
    fn a_peer_that_is_gone_leaves_nothing_to_shut() {
        let (peer, mut wire) = wire(false);
        assert_eq!(wire.write(b"unread").unwrap(), 6);
        while peer.peek(&mut [0]).unwrap() == 0 {}
        drop(peer);
        let start = Instant::now();
        // By then the system says so, to whoever asks the socket itself.
        while wire.socket.shutdown(std::net::Shutdown::Write).is_ok() {
            assert!(start.elapsed() < Duration::from_secs(5), "no reset");
            std::thread::sleep(Duration::from_millis(1));
        }
        wire.shut().unwrap();
        assert!(wire.write(b"x").is_err());
    }

    #[test]
    fn a_read_goes_on_after_its_time_but_a_record_does_not() {
        let (mut peer, mut wire) = wire(false);
        wire.read_end = soon();
        let mut buf = [0; 4];
        let error = wire.read(&mut buf).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        // Output has its own time, although that of the read is over.
        assert_eq!(wire.write(b"out").unwrap(), 3);
        peer.write_all(b"in").unwrap();
        wire.read_end = Deadline::NEVER;
        assert_eq!(wire.read(&mut buf).unwrap(), 2);

        wire.write_end = soon();
        let error = loop {
            if let Err(error) = wire.write(&[0; 1 << 16]) {
                break error;
            }
        };
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(!crate::exchange::phase_timeout(&error));
    }

    /// The slice of a read ends by the system's time, and the read itself by that of a clock
    /// that tells nobody of it.
    #[test]
    fn a_read_on_a_clock_that_stands_still_comes_back() {
        const HOUR: Duration = Duration::from_secs(3600);
        straumr_test_support::watched(straumr_test_support::patience(), || {
            let (_peer, mut wire) = wire(false);
            let clock = straumr_test_support::HandClock::new();
            wire.clock = clock.handle();
            wire.slot = None;
            wire.read_end = Deadline::after(clock.time(), HOUR);
            wire.slice = Some(Instant::now() + Duration::from_millis(20));
            let read = wire.read(&mut [0]).unwrap_err();
            assert_eq!(read.kind(), ErrorKind::WouldBlock);
            assert!(!wire.read_end.passed(clock.time()));

            wire.slice = None;
            let read = std::thread::scope(|scope| {
                let reading = scope.spawn(|| wire.read(&mut [0]).unwrap_err());
                std::thread::sleep(Duration::from_millis(20));
                clock.slip(HOUR);
                reading.join().unwrap()
            });
            assert_eq!(read.kind(), ErrorKind::WouldBlock);
        });
    }

    /// The peer takes nothing and there is no limit to that, or one that ends
    /// after everything that is to be noticed.
    #[test]
    fn a_stop_ends_the_wait_for_output_unless_that_is_the_goodbye() {
        use ErrorKind::{ConnectionAborted, TimedOut};
        // None of it is waited for for ever, should it go wrong.
        const LIMIT: Duration = Duration::from_secs(2);
        for (fate, head, closing, expected) in [
            (Fate::Stopped, true, false, ConnectionAborted),
            (Fate::Stopped, true, true, TimedOut),
            (Fate::Stopped, false, false, TimedOut),
            (Fate::Evicted, true, false, ConnectionAborted),
            (Fate::Evicted, true, true, ConnectionAborted),
            (Fate::Forced, true, true, ConnectionAborted),
            (Fate::Forced, false, false, ConnectionAborted),
        ] {
            let at = format!("{fate:?} head={head} closing={closing}");
            let (_peer, mut wire) = wire(head);
            wire.closing = closing;
            wire.write_end = Deadline::after(Instant::now(), LIMIT);
            let slot = Arc::clone(wire.slot.as_ref().unwrap());
            let end = std::thread::scope(|scope| {
                let writing = scope.spawn(|| fill(&mut wire));
                std::thread::sleep(Duration::from_millis(100));
                slot.meet(fate);
                writing.join().unwrap()
            });
            // The system may be the first to say so once both sides are shut.
            assert!(
                end == expected || (matches!(fate, Fate::Forced) && end == ErrorKind::BrokenPipe),
                "{at}: {end:?}"
            );
        }
    }

    /// A look at the client waits for no room, whatever there is to answer. The
    /// end comes at once, and an answer that a client still wants goes out once
    /// there is room.
    #[cfg(feature = "web")]
    #[test]
    fn a_look_does_not_wait_for_a_client_that_takes_nothing() {
        use straumr_tls::tls::{ClientConfig, ClientPolicy, ProtocolVersion, RootCertStore, Trust};
        const LONG: Duration = Duration::from_secs(10);
        for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            let identity = crate::tls::Identity::self_signed(&["localhost"]).unwrap();
            let mut roots = RootCertStore::new();
            roots.add_pem(&identity.certificate_pem()).unwrap();
            let client = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                Trust::roots(roots).unwrap(),
            )
            .server_name("localhost")
            .build()
            .unwrap();
            let acceptor = crate::tls::Acceptor::new(identity).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let connecting = std::thread::spawn(move || {
                let tcp = TcpStream::connect(addr).unwrap();
                TlsStream::new(tcp, Connection::client(&client).unwrap()).unwrap()
            });
            let socket = blocking::Socket::new(listener.accept().unwrap().0).unwrap();
            let mut stream = Channel::accept(
                acceptor.connection(false),
                Arc::new(socket.release()),
                None,
                Deadline::after(Instant::now(), LONG),
                system(),
            )
            .unwrap();
            let mut peer = connecting.join().unwrap();
            // Its system may still take some of that for a moment.
            endpoint::fill(&stream.socket);
            let ends = version == ProtocolVersion::TLSv1_2;
            if ends {
                peer.close().unwrap();
            } else {
                peer.request_key_update().unwrap();
            }
            peer.get_ref().set_nonblocking(true).unwrap();
            let start = Instant::now();
            let mut buf = [0; 9];
            while !stream.tls.output_owed() {
                assert!(start.elapsed() < LONG / 2, "{version:?}: not heard");
                let read = stream.try_read(&mut buf, LONG, &mut { crate::PROBE_READS });
                if ends && read.as_ref().is_ok_and(Option::is_some) {
                    assert_eq!(read.unwrap(), Some(0));
                    break;
                }
                assert_eq!(read.unwrap(), None);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(start.elapsed() < LONG / 2, "it waits");
            if ends {
                continue;
            }
            assert!(stream.offer().unwrap(), "there is no room");
            // It has not failed either then.
            while stream.offer().unwrap() {
                assert!(start.elapsed() < LONG, "it never goes out");
                let mut tcp: &TcpStream = peer.get_ref();
                let _read = tcp.read(&mut [0; 1 << 16]);
            }
        }
    }

    /// Whichever of the two clocks stands still, or is far from the other.
    #[test]
    fn a_stream_goes_by_the_clock_of_whoever_drives_it() {
        use straumr_test_support::{HandClock, patience, watched};
        use straumr_tls::tls::{ClientConfig, ClientPolicy, RootCertStore, Trust};
        const HOUR: Duration = Duration::from_secs(3600);
        const SHORT: Duration = Duration::from_millis(20);
        watched(patience(), || {
            let identity = crate::tls::Identity::self_signed(&["localhost"]).unwrap();
            let mut roots = RootCertStore::new();
            roots.add_pem(&identity.certificate_pem()).unwrap();
            let client =
                ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
                    .server_name("localhost")
                    .build()
                    .unwrap();
            let acceptor = crate::tls::Acceptor::new(identity).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let hand = HandClock::at(Instant::now() + HOUR);
            for (own, drivers, end) in [
                (
                    hand.handle(),
                    system(),
                    Deadline::after(Instant::now(), SHORT),
                ),
                (system(), hand.handle(), Deadline::after(hand.time(), HOUR)),
            ] {
                let client = client.clone();
                let connecting = std::thread::spawn(move || {
                    let tcp = TcpStream::connect(addr).unwrap();
                    TlsStream::new(tcp, Connection::client(&client).unwrap()).unwrap()
                });
                let socket = blocking::Socket::new(listener.accept().unwrap().0).unwrap();
                let mut stream = Channel::accept(
                    acceptor.connection(false),
                    Arc::new(socket.release()),
                    None,
                    Deadline::NEVER,
                    own,
                )
                .unwrap();
                let _peer = connecting.join().unwrap();
                blocking::Stream::end_at(&mut stream, &drivers, end);
                let read = std::thread::scope(|scope| {
                    let reading = scope.spawn(|| {
                        blocking::Stream::read_within(&mut stream, &mut [0], MAX_WAIT, HOUR * 9)
                    });
                    std::thread::sleep(SHORT);
                    if !drivers.keeps_system_time() {
                        assert!(!reading.is_finished(), "by the system's time");
                        hand.slip(HOUR);
                    }
                    reading.join().unwrap()
                });
                assert_eq!(read.unwrap_err().kind(), ErrorKind::WouldBlock);
            }
        });
    }

    /// What has room goes out after an eviction, and nothing is waited for: a
    /// peer that takes a little now and then would hold the place for ever.
    #[test]
    fn an_evicted_peer_gets_what_it_takes_at_once() {
        let (_peer, mut wire) = wire(true);
        wire.closing = true;
        wire.write_end = Deadline::after(Instant::now(), Duration::from_secs(5));
        let slot = Arc::clone(wire.slot.as_ref().unwrap());
        slot.meet(Fate::Evicted);
        assert_eq!(wire.write(b"goodbye").unwrap(), 7);
        assert_eq!(fill(&mut wire), ErrorKind::ConnectionAborted);
        // Best of a few, since any one of them may be held up.
        let quickest = (0..5).map(|_| {
            let start = Instant::now();
            assert_eq!(fill(&mut wire), ErrorKind::ConnectionAborted);
            start.elapsed()
        });
        assert!(quickest.min().unwrap() < endpoint::SAMPLE / 2);
    }

    #[test]
    fn a_connection_cut_off_did_not_lose_its_peer() {
        for (fate, drain) in [(Fate::Forced, DRAIN), (Fate::Stopped, Duration::ZERO)] {
            for head in [false, true] {
                let (_peer, mut wire) = wire(head);
                wire.closing = true;
                let slot = wire.slot.as_ref().unwrap();
                slot.set_drain(drain);
                slot.meet(fate);
                // Although there is room for it.
                let errors = [
                    wire.write(b"late").unwrap_err(),
                    wire.read(&mut [0; 4]).unwrap_err(),
                ];
                for error in errors {
                    assert!(error.get_ref().unwrap().is::<crate::Cancelled>());
                }
            }
        }
    }

    /// The TLS stream may keep it to itself, so the outbox hears of it here.
    #[cfg(feature = "web")]
    #[test]
    fn a_record_not_sent_in_time_fails_the_outbox() {
        use crate::web::{Threads, outbox::Outbox, park::Poller};
        let (_peer, mut wire) = wire(false);
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let outbox = Outbox::new(
            (
                Endpoint::Tcp(Arc::clone(&wire.socket), Security::Plain),
                1.into(),
            ),
            &poller,
            blocking::ShutdownHandle::detached(),
            Deadline::NEVER,
            system(),
            (1, DRAIN),
        );
        wire.outbox = Some(Arc::clone(&outbox));
        // Full before the time begins. The peer's system may go on taking some.
        endpoint::fill(&wire.socket);
        // No call of a session goes on, so it waits for the socket itself.
        wire.write_end = soon();
        let error = wire.write(b"x").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(!crate::time::is_expired(&error), "found by the outbox");
        assert_eq!(outbox.check().unwrap_err().kind(), ErrorKind::TimedOut);
        drop(watcher);
    }

    /// The server ends the socket when the output of a parked session has
    /// failed. That is not the peer cutting its records short.
    #[cfg(feature = "web")]
    #[test]
    fn a_failed_queue_is_not_taken_for_the_end_of_the_peer() {
        use crate::web::{Threads, outbox::Outbox, park::Poller};
        let (_peer, mut wire) = wire(false);
        let (poller, watcher) =
            Poller::start(system(), Threads::default(), crate::DEFAULT_POLL_RETRY).unwrap();
        let security = Security::Plain;
        let outbox = Outbox::new(
            (Endpoint::Tcp(Arc::clone(&wire.socket), security), 1.into()),
            &poller,
            blocking::ShutdownHandle::detached(),
            Deadline::NEVER,
            system(),
            (1, DRAIN),
        );
        wire.outbox = Some(Arc::clone(&outbox));
        drop(outbox.fail(expired()));
        for probe in [None, Some(1)] {
            wire.probe = probe;
            let error = wire.read(&mut [0; 4]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::TimedOut, "{error:?}");
        }
        drop(watcher);
    }

    /// The end of what a head reader reads is its own server's doing then,
    /// and that of anybody else the peer's.
    #[test]
    fn a_stop_is_not_taken_for_the_end_of_the_peer() {
        for head in [true, false] {
            let (peer, mut wire) = wire(head);
            let slot = Arc::clone(wire.slot.as_ref().unwrap());
            slot.meet(Fate::Stopped);
            assert!(wire.remaining().is_ok());
            if !head {
                peer.shutdown(std::net::Shutdown::Write).unwrap();
            }
            for probe in [None, Some(1)] {
                wire.probe = probe;
                let result = wire.read(&mut [0; 4]).map_err(|error| error.kind());
                let expected = if head {
                    // Nothing shuts the read side there.
                    let quiet = cfg!(windows) && probe.is_some();
                    Err(if quiet {
                        ErrorKind::WouldBlock
                    } else {
                        ErrorKind::ConnectionAborted
                    })
                } else {
                    Ok(0)
                };
                assert_eq!(result, expected, "{probe:?}");
            }
        }
    }
}
