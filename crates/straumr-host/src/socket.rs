#[cfg(unix)]
use crate::sockets::{SAMPLE, timespec};
use crate::{
    SystemClock, TransportWaits, Until, Watch, Way, over,
    sockets::{PACE, READABLE, STEP, Stage, Vain, first, no_linger, wait, write_failed},
};
use rustix::event::PollFlags;
#[cfg(unix)]
use rustix::event::poll;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(test)]
use std::time::Instant;
use std::{
    fmt,
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, TcpStream},
    sync::{Arc, Weak},
    time::Duration,
};
use straumr_base::time::{Deadline, MAX_WAIT, Reading, Timeout};

mod family {
    use super::{Duration, Shutdown, io};
    use rustix::fd::AsFd;

    pub trait Family: AsFd + 'static {
        /// The longest wait for room at a time.
        const WRITE_STEP: Duration;
        /// What a socket must not have that is never to make its owner wait.
        fn prepare(&self) -> io::Result<()>;
        fn set_nonblocking(&self, on: bool) -> io::Result<()>;
        fn timeouts(&self) -> io::Result<[Option<Duration>; 2]>;
        fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
        fn write(&self, data: &[u8]) -> io::Result<usize>;
        fn shutdown(&self, how: Shutdown) -> io::Result<()>;
    }
}
use family::Family;

/// The sockets that a [`TimedSocket`] can hold: a [`TcpStream`], and on Unix a
/// `UnixStream`. How one behaves on each system is part of what keeps the time, so
/// nobody else can implement this.
pub trait Socket: Family {}

/// Shared nonblocking takeover. The safe socket APIs used here expose no
/// SO_RCVLOWAT access. The caller must keep it at one and must not change
/// blocking mode through a duplicate descriptor during ownership.
#[derive(Debug)]
pub struct Prepared<S>(S);
impl<S: Socket> Prepared<S> {
    pub fn new(socket: S) -> io::Result<Self> {
        socket.prepare()?;
        Stage::Nonblocking.check(socket.set_nonblocking(true))?;
        Ok(Self(socket))
    }
    pub fn get_ref(&self) -> &S {
        &self.0
    }
    pub fn release(self) -> S {
        self.0
    }
    pub fn into_inner(self) -> io::Result<S> {
        Stage::Blocking.check(self.0.set_nonblocking(false))?;
        Ok(self.0)
    }
    pub fn end_writing(&self) -> io::Result<()> {
        self.0.shutdown(Shutdown::Write)
    }
}

macro_rules! family {
    ($socket:ty, $write_step:expr, $prepare:expr) => {
        impl Socket for $socket {}
        impl Family for $socket {
            const WRITE_STEP: Duration = $write_step;
            fn prepare(&self) -> io::Result<()> {
                $prepare(self)
            }
            fn set_nonblocking(&self, on: bool) -> io::Result<()> {
                self.set_nonblocking(on)
            }
            fn timeouts(&self) -> io::Result<[Option<Duration>; 2]> {
                Ok([
                    Stage::ReadTimeout.check(self.read_timeout())?,
                    Stage::WriteTimeout.check(self.write_timeout())?,
                ])
            }
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                Read::read(&mut &*self, buf)
            }
            fn write(&self, data: &[u8]) -> io::Result<usize> {
                Write::write(&mut &*self, data).map_err(write_failed)
            }
            fn shutdown(&self, how: Shutdown) -> io::Result<()> {
                self.shutdown(how)
            }
        }
    };
}
family!(TcpStream, STEP, no_linger);
// Linux does not tell whoever waits for room in one of these that its output was shut
// down, or that the peer reads no more: neither ends a poll, and a new poll says nothing of
// them either, whatever it is asked for. Only another write does. That the peer has closed the
// socket, or that this side has shut both directions, ends a poll. So the look costs a stalled
// writer ten wakes a second, and without it one whose peer has stopped reading for good would wait for
// all the time it has.
#[cfg(unix)]
family!(UnixStream, SAMPLE, |_: &UnixStream| Ok(()));

/// A connected socket for blocking code, whose timeouts hold.
///
/// Those of the system start over with every call. A signal ends a call on a socket
/// that has one, on Linux also if its handler was installed with `SA_RESTART`, and if
/// there is none but the process was stopped and continued. Nearly everybody makes an
/// interrupted call again at once, `read_exact` and [`io::copy`] as much as the
/// drivers of the straumr crates. So signals that come more often than the timeout
/// put it off for ever. On Windows a socket is of no use any more after a timeout.
///
/// Here a call has its timeout once, whatever interrupts it, and
/// [`WouldBlock`](ErrorKind::WouldBlock) says that it has passed. The same call can be
/// made again then, on every system. A read that says so has looked for input after
/// the end of its time. If the process was stopped meanwhile, what came is found, but
/// the time that it was stopped may not count. A connection that the system has given
/// up is [`ConnectionAborted`](ErrorKind::ConnectionAborted), see [`over`].
///
/// If a full turn of attempts in a row is interrupted, even before expiry,
/// the call returns [`crate::deferred`]. Retry on a later turn. A wait that is interrupted
/// goes on, however often that happens: signals at an interval end no call that is waiting.
///
/// A write that found no room says so in a way that lets a stream above look for input
/// all the same. Whoever puts a stream of their own in between and passes that error on
/// makes a promise with it: see [`without_waiting`](crate::without_waiting). In there no call
/// waits, whatever its timeout or deadline, and `WouldBlock` is said at once. With
/// [`exchange`](crate::exchange) that stream can wait for input and for room together.
///
/// A driver with timers of its own can have a call return earlier, whatever the timeouts
/// are: see [`Operation`](crate::Operation).
///
/// ```
/// use std::{io::{ErrorKind, Read}, net::{TcpListener, TcpStream}, time::Duration};
/// use straumr_host::TimedSocket;
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let mut socket = TimedSocket::new(TcpStream::connect(listener.local_addr()?)?)?;
/// socket.set_read_timeout(straumr_base::time::Timeout::After(Duration::from_millis(20)));
/// let error = socket.read(&mut [0]).unwrap_err();
/// assert_eq!(error.kind(), ErrorKind::WouldBlock);
/// # Ok::<(), std::io::Error>(())
/// ```
///
/// # The socket below
///
/// It is non-blocking in here, and so is every clone of it. Leave the mode alone, and
/// have no two of these over clones of one socket: [`into_inner`](Self::into_inner) of
/// one takes the mode from under the other. Another handle can look at the socket, or
/// shut it down, which ends a call that waits. If this is dropped, clones that are left
/// stay non-blocking.
///
/// A TCP linger time other than zero is turned off for good, except on macOS if the
/// connection is over already. `SO_RCVLOWAT` has to be 1, as it is unless somebody sets
/// it: a wait for input goes by it, even if less was asked for.
pub struct TimedSocket<S = TcpStream> {
    /// Shared only for as long as an exchange waits.
    socket: Arc<S>,
    read_timeout: Timeout,
    write_timeout: Timeout,
    waits: TransportWaits,
}

impl<S> fmt::Debug for TimedSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimedSocket")
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .finish_non_exhaustive()
    }
}

/// Why a timed socket could not be returned in blocking mode.
pub enum HandoffError<S> {
    /// Another thread is waiting on the socket. Retry when its exchange ends.
    Busy(TimedSocket<S>),
    /// The operating system refused to restore blocking mode.
    Restore(io::Error),
}

impl<S> fmt::Debug for HandoffError<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy(socket) => f.debug_tuple("Busy").field(socket).finish(),
            Self::Restore(error) => f
                .debug_tuple("Restore")
                .field(&straumr_base::Shown::new(error))
                .finish(),
        }
    }
}

impl<S> fmt::Display for HandoffError<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy(_) => f.write_str("another thread waits for the socket"),
            Self::Restore(_) => f.write_str("could not restore blocking mode"),
        }
    }
}

impl<S: 'static> straumr_base::QuotesNobody for HandoffError<S> {}
// bounds proved: a busy handoff retains the socket through an Arc.
impl<S: 'static> std::error::Error for HandoffError<S> {
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Busy(_) => None,
            Self::Restore(error) => Some(error),
        }
    }
}

impl<S: Socket> TimedSocket<S> {
    /// Takes the socket over, with the timeouts that are set on it now. Setting them
    /// on the socket later changes nothing here.
    pub fn new(socket: S) -> io::Result<Self> {
        let [read_timeout, write_timeout] = socket.timeouts()?;
        let socket = Prepared::new(socket)?.release();
        Ok(Self {
            socket: Arc::new(socket),
            read_timeout: read_timeout.map_or(Timeout::Off, Timeout::After),
            write_timeout: write_timeout.map_or(Timeout::Off, Timeout::After),
            waits: TransportWaits::default(),
        })
    }

    /// The socket, blocking, also if it was not before. Its own timeouts are what they
    /// were. It fails if an [`exchange`](crate::exchange) in another thread waits for the
    /// socket, which takes one whose step has given the socket away.
    /// [`HandoffError::Busy`] returns the usable wrapper for another attempt.
    pub fn into_inner(self) -> Result<S, HandoffError<S>> {
        let socket = match Arc::try_unwrap(self.socket) {
            Ok(socket) => socket,
            Err(socket) => return Err(HandoffError::Busy(Self { socket, ..self })),
        };
        Prepared(socket).into_inner().map_err(HandoffError::Restore)
    }

    /// The socket, to ask for its addresses, say. Reading from it or writing to it
    /// goes past the timeouts, and past any TLS above.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.socket
    }

    /// Ends one direction or both, for every clone of the socket. After
    /// [`Shutdown::Write`] the peer reads the end, and what it still sends can be read. It
    /// goes past any TLS above, which has a goodbye of its own to say first.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        Family::shutdown(&*self.socket, how)
    }

    #[must_use]
    pub fn read_timeout(&self) -> Timeout {
        self.read_timeout
    }

    #[must_use]
    pub fn write_timeout(&self) -> Timeout {
        self.write_timeout
    }

    /// The longest that one read waits, from the next one on. `Timeout::Off` waits without a limit. Zero does not wait.
    pub fn set_read_timeout(&mut self, timeout: Timeout) {
        self.read_timeout = timeout;
    }

    /// The same for one write.
    pub fn set_write_timeout(&mut self, timeout: Timeout) {
        self.write_timeout = timeout;
    }

    /// A read that waits until `end` and not for the read timeout. It takes what is
    /// there even if `end` has passed.
    pub fn read_until(&mut self, buf: &mut [u8], end: Deadline) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.read_by(
            buf,
            &self
                .waits
                .until_given(Way::Read, end, SystemClock::shared()),
        )
    }

    fn read_by(&self, buf: &mut [u8], until: &Until) -> io::Result<usize> {
        let read = self.call(READABLE, until.end(), Deadline::Never, |socket| {
            socket.read(buf)
        });
        read.map_err(|error| match error.kind() {
            ErrorKind::WouldBlock => {
                self.waits
                    .no_input(until, || Box::new(BothWays(Arc::downgrade(&self.socket))));
                self.waits.nothing_by(until)
            }
            _ => error,
        })
    }

    /// A write that waits until `end` and not for the write timeout. Once it has seen that
    /// `end` has passed it begins nothing, though there may be room by now. What it had
    /// begun by then can still succeed.
    pub fn write_until(&mut self, data: &[u8], end: Deadline) -> io::Result<usize> {
        self.write_by(data, end, true)
    }

    /// By a deadline that the call was `given`, or by the write timeout.
    fn write_by(&mut self, data: &[u8], end: Deadline, given: bool) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let data = first(data);
        if self.waits.suspended() {
            // It does not wait, so nothing but the socket ends it.
            let bar = if given { end } else { Deadline::Never };
            let written = self.call(PollFlags::OUT, end, bar, |socket| socket.write(data));
            return written.map_err(|error| match error.kind() {
                ErrorKind::WouldBlock => self.waits.no_room(),
                _ => error,
            });
        }
        let clock = SystemClock::shared();
        let until = if given {
            self.waits.until_given(Way::Write, end, clock)
        } else {
            self.waits.until(Way::Write, end, clock)
        };
        let written = self.call(PollFlags::OUT, until.end(), until.bar(), |socket| {
            socket.write(data)
        });
        written.map_err(|error| match error.kind() {
            ErrorKind::WouldBlock => self.waits.no_room_by(&until),
            _ => error,
        })
    }

    fn call(
        &self,
        flags: PollFlags,
        end: Deadline,
        bar: Deadline,
        op: impl FnMut(&S) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let steps = OnSocket {
            socket: &*self.socket,
            flags,
            op,
        };
        complete(steps, end, bar, !self.waits.suspended())
    }
}

/// Waits for input and for room, whichever is first.
struct BothWays<S>(Weak<S>);

impl<S: Socket> Watch for BothWays<S> {
    fn wait(&self, end: Deadline) -> io::Result<bool> {
        // Without the socket the next step says what there is to say.
        let Some(socket) = self.0.upgrade() else {
            return Ok(true);
        };
        // What no wait for room is told of, the next attempt finds out.
        wait(
            &*socket,
            READABLE | PollFlags::OUT,
            self.left(end).capped(MAX_WAIT),
        )
    }
}

fn end(timeout: Timeout) -> Deadline {
    timeout.starting(Reading::system())
}

impl<S: Socket> Read for TimedSocket<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let end = end(self.read_timeout);
        self.read_by(
            buf,
            &self.waits.until(Way::Read, end, SystemClock::shared()),
        )
    }
}

impl<S: Socket> crate::BoundedIo for TimedSocket<S> {
    fn bounded(&self) -> bool {
        true
    }
}

impl<S: Socket> Write for TimedSocket<S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_by(data, end(self.write_timeout), false)
    }
    /// A socket keeps nothing back.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What [`complete`] is made of.
trait Steps<T> {
    fn now(&self) -> Reading;
    /// The call itself, which never waits.
    fn attempt(&mut self) -> io::Result<T>;
    /// Until the socket may be ready, `limit` at most. False can come back early.
    fn wait(&mut self, limit: Duration) -> io::Result<bool>;
    /// Leave the socket alone. It can end early.
    fn pause(&mut self, length: Duration) -> io::Result<()>;
}

/// Attempts until one says more than "not now", or `end` has passed. An interruption
/// comes back to here, where `end` is known, and starts nothing over.
///
/// "Not now" is only said of an attempt that began after `end`: the process can have
/// been stopped at any point, and what came meanwhile is no silence. But no attempt is
/// begun once `bar` was seen to have passed, which is not before `end`. If it `may_wait` not, the first "not now" is the answer.
fn complete<T>(
    mut steps: impl Steps<T>,
    end: Deadline,
    bar: Deadline,
    may_wait: bool,
) -> io::Result<T> {
    let not_now = || Err(ErrorKind::WouldBlock.into());
    // An error queue that nobody empties says for ever that the socket is ready.
    let mut vain = Vain::new(PACE);
    let mut cuts = crate::Budget::default();
    loop {
        let turn = crate::Opportunity::at(steps.now(), end, bar, may_wait)
            .unwrap_or(crate::Opportunity::Barred);
        if turn == crate::Opportunity::Barred {
            return not_now();
        }
        match steps.attempt() {
            Err(error) if error.kind() == ErrorKind::Interrupted => {
                cuts.retry()?;
                continue;
            }
            // It has said something, so the row of interruptions is over.
            Err(error) if error.kind() == ErrorKind::WouldBlock => cuts = crate::Budget::default(),
            result => return result.map_err(over),
        }
        if turn == crate::Opportunity::AttemptOnly {
            return not_now();
        }
        if vain.failed()
            && let Err(error) =
                steps.pause(end.left(steps.now()).expect("one timer clock").capped(PACE))
        {
            if error.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(crate::sockets::poll_failure(error));
        }
        let start = steps.now();
        let left = end.left(start).expect("one timer clock");
        if left.is_zero() {
            continue;
        }
        let ready = match steps.wait(left.capped(MAX_WAIT)) {
            Ok(ready) => ready,
            // It has waited all the same, and `end` stays where it is. A profiler or a timer with
            // a handler does this many times a second for as long as nothing comes.
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(crate::sockets::poll_failure(error)),
        };
        let now = steps.now();
        vain.waited(
            ready,
            now.saturating_duration_since(start)
                .expect("one socket clock"),
        );
    }
}

struct OnSocket<'a, S, F> {
    socket: &'a S,
    flags: PollFlags,
    op: F,
}

impl<T, S: Socket, F: FnMut(&S) -> io::Result<T>> Steps<T> for OnSocket<'_, S, F> {
    fn now(&self) -> Reading {
        // real-time: the system does the waiting.
        Reading::system()
    }
    fn attempt(&mut self) -> io::Result<T> {
        (self.op)(self.socket)
    }
    fn wait(&mut self, limit: Duration) -> io::Result<bool> {
        wait(self.socket, self.flags, limit)
    }
    fn pause(&mut self, length: Duration) -> io::Result<()> {
        // A sleep of the standard library goes on after a signal.
        #[cfg(unix)]
        // real-time: so does `now`.
        poll(&mut [], Some(&timespec(length)))?;
        #[cfg(not(unix))]
        // real-time: so does `now`.
        std::thread::sleep(length);
        Ok(())
    }
}

#[cfg(test)]
mod traces;
const _: () = {
    const fn shared<T: Send + Sync + 'static>() {}
    const fn check<S: Send + Sync + 'static>() {
        shared::<HandoffError<S>>();
    }
    check::<std::net::TcpStream>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use ErrorKind::WouldBlock;
    use rustix::net::sockopt::{set_socket_linger, socket_linger};
    use std::{net::TcpListener, thread};
    use straumr_test_wait::{Guard, joined, patience};

    const MS: Duration = Duration::from_millis(1);

    /// A bound around leaves out the timeout that is set, and not the end of one call.
    #[test]
    fn only_a_timeout_that_is_set_can_be_left_out() {
        let (mut near, _far) = pair();
        near.set_read_timeout(Timeout::After(Duration::ZERO));
        let mut took = |given: bool| {
            let start = Instant::now();
            let bound = crate::Bound {
                cutoff: straumr_base::time::Cutoff::from_engine(
                    Arc::clone(SystemClock::shared()),
                    Deadline::after(straumr_base::time::TimeBase::System.reading(start), MS * 30),
                ),
                write: crate::WritePolicy::FinalAttempt,
                transport: crate::TransportTimeout::Ignore,
            };
            let mut read = crate::Operation::default();
            let error = read
                .within(Some(bound), || {
                    if given {
                        near.read_until(
                            &mut [0],
                            Deadline::At(straumr_base::time::TimeBase::System.reading(start)),
                        )
                    } else {
                        near.read(&mut [0])
                    }
                })
                .unwrap();
            (read.resume(&error.unwrap_err()), start.elapsed() >= MS * 30)
        };
        assert_eq!(took(false), (true, true));
        assert!(!took(true).0);
    }

    fn pair() -> (TimedSocket, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (
            TimedSocket::new(near).unwrap(),
            listener.accept().unwrap().0,
        )
    }

    #[test]
    fn a_socket_goes_on_after_every_timeout() {
        let (mut near, mut far) = pair();
        near.set_read_timeout(Timeout::After(MS * 20));
        near.set_write_timeout(Timeout::After(MS * 20));
        for _ in 0..2 {
            let start = Instant::now();
            let error = near.read(&mut [0]).unwrap_err();
            assert_eq!(error.kind(), WouldBlock);
            assert!(start.elapsed() >= MS * 20);
        }
        // Until the peer has no room, and then every byte once and in order.
        let data: Vec<u8> = (0..=250).cycle().take(1 << 20).collect();
        let mut sent = 0;
        let (error, took) = loop {
            let start = Instant::now();
            match near.write(&data[sent % data.len()..]) {
                Ok(n) => sent += n,
                Err(error) => break (error, start.elapsed()),
            }
        };
        assert_eq!(error.kind(), WouldBlock);
        assert!(took >= MS * 20, "{took:?}");
        let reader = thread::spawn(move || {
            let mut all = Vec::new();
            far.read_to_end(&mut all).unwrap();
            all
        });
        near.set_write_timeout(Timeout::After(patience()));
        near.write_all(b"the end").unwrap();
        near.shutdown(Shutdown::Write).unwrap();
        let all = joined("socket reader", patience(), reader);
        assert_eq!(all.len(), sent + 7);
        assert!(
            all[..sent]
                .chunks(data.len())
                .all(|part| data.starts_with(part))
        );
        assert_eq!(&all[sent..], b"the end");
    }

    /// No timeout is set, and the deadlines given are far away.
    #[test]
    fn a_socket_without_room_can_be_read_without_waiting() {
        let (mut near, mut far) = pair();
        near.set_write_timeout(Timeout::After(MS));
        let full = io::copy(&mut io::repeat(0), &mut near).unwrap_err();
        near.set_write_timeout(Timeout::Off);
        far.write_all(b"x").unwrap();
        // A wrong wait would be for ever.
        let clone = near.get_ref().try_clone().unwrap();
        let shut = move || clone.shutdown(std::net::Shutdown::Both).unwrap();
        let guard = Guard::new(patience(), shut);
        crate::without_waiting(&full, || {
            let mut byte = [0];
            loop {
                match near.read(&mut byte) {
                    Err(error) if error.kind() == WouldBlock => {}
                    read => break assert_eq!(read.unwrap(), 1),
                }
                // real-time: the pause between two looks. The guard has the time.
                thread::sleep(MS);
            }
            for _ in 0..2 {
                assert_eq!(near.read(&mut byte).unwrap_err().kind(), WouldBlock);
            }
            let error = near.read_until(&mut byte, Deadline::Never).unwrap_err();
            assert_eq!(error.kind(), WouldBlock);
            // The system may still find room for a little.
            let mut until = false;
            for _ in 0..2 {
                let error = loop {
                    let written = if until {
                        near.write_until(&[0; 1 << 16], Deadline::Never)
                    } else {
                        near.write(&[0; 1 << 16])
                    };
                    if let Err(error) = written {
                        break error;
                    }
                };
                assert!(crate::without_waiting(&error, || ()).is_some());
                until = true;
            }
        })
        .unwrap();
        guard.disarm();
        near.set_read_timeout(Timeout::After(MS * 20));
        let start = Instant::now();
        assert_eq!(near.read(&mut [0]).unwrap_err().kind(), WouldBlock);
        assert!(start.elapsed() >= MS * 20, "it waits again");
    }

    /// One write and one read, as a driver above makes them.
    fn both_ways(near: &mut TimedSocket, last: bool, for_room: bool) -> crate::Step<&'static str> {
        let moved = !last
            && match near.write(b"rest") {
                Ok(n) => {
                    assert!(n > 0);
                    true
                }
                Err(error) => {
                    assert_eq!(error.kind(), WouldBlock);
                    false
                }
            };
        if moved && for_room {
            return crate::Step::Done("room");
        }
        match near.read(&mut [0]) {
            Ok(n) => {
                assert_eq!(n, 1);
                crate::Step::Done("input")
            }
            Err(error) => {
                assert_eq!(error.kind(), WouldBlock);
                if moved {
                    crate::Step::Again
                } else {
                    crate::Step::Blocked
                }
            }
        }
    }

    /// Writes until there is no room. More can turn up although the peer reads nothing:
    /// its system may acknowledge later what it has, with its own data for instance, and
    /// then this side lets go of that. So only a test for room may stop at some.
    fn fill(near: &mut TimedSocket) -> io::Error {
        near.set_write_timeout(Timeout::After(MS * 50));
        let full = io::copy(&mut io::repeat(0), near).unwrap_err();
        // Nothing may wait for the time of a write any more.
        near.set_write_timeout(Timeout::Off);
        full
    }

    fn when_waiting() -> impl FnOnce() {
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(crate::sockets::ON_WAIT.replace(Some(tx)).is_none());
        move || rx.recv_timeout(patience()).expect("no socket poll")
    }

    fn waiting_for<T: Send + 'static>(
        work: impl FnOnce() -> T + Send + 'static,
    ) -> thread::JoinHandle<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            crate::sockets::ON_WAIT.set(Some(tx));
            work()
        });
        rx.recv_timeout(patience()).expect("no socket poll");
        handle
    }

    #[test]
    fn an_exchange_waits_for_input_and_for_room() {
        use crate::Exchanged::Done;
        let (mut near, mut far) = pair();
        let full = fill(&mut near);

        near.set_read_timeout(Timeout::After(MS * 60));
        let start = Instant::now();
        let ended = crate::exchange(&full, |last| both_ways(&mut near, last, false));
        assert!(matches!(ended, crate::Exchanged::NotNow(_)), "{ended:?}");
        assert!(start.elapsed() >= MS * 60);

        near.set_read_timeout(Timeout::After(patience()));
        let waiting = when_waiting();
        let peer = thread::spawn(move || {
            waiting();
            far.write_all(b"x").unwrap();
            far
        });
        let ended = crate::exchange(&full, |last| both_ways(&mut near, last, false));
        assert!(matches!(ended, Done("input")), "{ended:?}");
        let mut far = joined("exchange peer", patience(), peer);

        let full = fill(&mut near);
        let waiting = when_waiting();
        let peer = thread::spawn(move || {
            waiting();
            io::copy(&mut far, &mut io::sink()).unwrap()
        });
        let ended = crate::exchange(&full, |last| both_ways(&mut near, last, true));
        assert!(matches!(ended, Done("room")), "{ended:?}");
        // Nobody holds on to the socket.
        drop(near.into_inner().unwrap());
        joined("exchange peer", patience(), peer);
    }

    #[test]
    fn shutting_a_clone_down_ends_a_wait() {
        let (mut near, _far) = pair();
        let clone = near.get_ref().try_clone().unwrap();
        let waiting = waiting_for(move || near.read(&mut [0]));
        clone.shutdown(std::net::Shutdown::Both).unwrap();
        assert_eq!(joined("the read", patience(), waiting).unwrap(), 0);
    }

    #[test]
    fn socket_settings_survive_a_busy_handoff() {
        let (mut near, _far) = pair();
        near.set_read_timeout(Timeout::After(MS));
        let waiting = Arc::clone(&near.socket);
        let Err(HandoffError::Busy(near)) = near.into_inner() else {
            panic!("socket lost")
        };
        assert_eq!(near.read_timeout(), Timeout::After(MS));
        drop(waiting);
        assert!(near.into_inner().is_ok());
    }

    #[test]
    fn only_a_timeout_that_is_off_never_ends() {
        let (mut near, _far) = pair();
        for timeout in [Timeout::Off, Timeout::After(Duration::MAX)] {
            near.set_read_timeout(timeout);
            near.set_write_timeout(timeout);
            assert_eq!([near.read_timeout(), near.write_timeout()], [timeout; 2]);
            assert_eq!(
                end(near.read_timeout()) == Deadline::Never,
                timeout == Timeout::Off
            );
        }
    }

    #[test]
    fn the_timeouts_of_the_socket_are_taken_over_and_left_alone() {
        let (near, _far) = pair();
        let socket = near.into_inner().unwrap();
        let [read, write] = [Some(MS * 40), Some(MS * 80)];
        #[expect(clippy::disallowed_methods, reason = "the peer is held here")]
        socket.set_read_timeout(read).unwrap(); // held-peer
        #[expect(clippy::disallowed_methods, reason = "the peer is held here")]
        socket.set_write_timeout(write).unwrap(); // held-peer
        #[expect(clippy::disallowed_methods, reason = "the peer is held here")]
        set_socket_linger(&socket, Some(Duration::from_secs(3))).unwrap();
        // Kernel ticks can round the requested values up.
        let [read, write] = socket.timeouts().unwrap();
        assert!(read.is_some() && write.is_some());
        let mut near = TimedSocket::new(socket).unwrap();
        assert_eq!(
            [near.read_timeout(), near.write_timeout()],
            [read, write].map(|t| Timeout::After(t.unwrap()))
        );
        near.set_read_timeout(Timeout::Off);
        near.set_write_timeout(Timeout::After(Duration::ZERO));
        assert_eq!(near.read(&mut []).unwrap(), 0);
        assert_eq!(near.write(&[]).unwrap(), 0);
        let socket = near.into_inner().unwrap();
        assert_eq!(socket.timeouts().unwrap(), [read, write]);
        assert_eq!(socket_linger(&socket).unwrap(), None);
        // It is a reset, which waits for nobody.
        #[expect(clippy::disallowed_methods, reason = "the peer is held here")]
        set_socket_linger(&socket, Some(Duration::ZERO)).unwrap();
        let near = TimedSocket::new(socket).unwrap();
        assert_eq!(socket_linger(near.get_ref()).unwrap(), Some(Duration::ZERO));
    }

    /// macOS takes no option of it any more.
    #[cfg(unix)]
    #[test]
    fn a_connection_that_is_over_is_taken() {
        let (near, far) = pair();
        let socket = near.into_inner().unwrap();
        #[expect(clippy::disallowed_methods, reason = "the peer is held here")]
        set_socket_linger(&socket, Some(Duration::from_secs(3))).unwrap();
        drop(far);
        // Once the peer's end is here, this shuts the other direction as well.
        assert_eq!((&socket).read(&mut [0]).unwrap(), 0);
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let mut near = TimedSocket::new(socket).unwrap();
        // Or macOS has refused nothing, and this shows nothing there.
        let lingers = socket_linger(near.get_ref()).unwrap().is_some();
        assert_eq!(lingers, cfg!(target_vendor = "apple"));
        near.set_read_timeout(Timeout::After(patience()));
        assert_eq!(near.read(&mut [0]).unwrap(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_socket_keeps_the_time_too() {
        let (near, mut far) = UnixStream::pair().unwrap();
        let mut near = TimedSocket::new(near).unwrap();
        near.set_read_timeout(Timeout::After(Duration::ZERO));
        assert_eq!(near.read(&mut [0]).unwrap_err().kind(), WouldBlock);
        far.write_all(b"x").unwrap();
        assert_eq!(near.read(&mut [0]).unwrap(), 1);
    }

    /// Linux tells no wait of it, so the write has to be tried again now and then.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_exchange_notices_a_unix_peer_that_reads_no_more() {
        let (near, far) = UnixStream::pair().unwrap();
        let mut near = TimedSocket::new(near).unwrap();
        near.set_write_timeout(Timeout::After(MS));
        let full = io::copy(&mut io::repeat(0), &mut near).unwrap_err();
        near.set_read_timeout(Timeout::After(patience()));
        let waiting = when_waiting();
        let peer = thread::spawn(move || {
            waiting();
            far.shutdown(std::net::Shutdown::Read).unwrap();
            far
        });
        let ended = crate::exchange(&full, |last| {
            assert!(!last, "nobody noticed");
            match near.write(b"x") {
                Err(error) if error.kind() == WouldBlock => {}
                written => return crate::Step::Done(written),
            }
            assert_eq!(near.read(&mut [0]).unwrap_err().kind(), WouldBlock);
            crate::Step::Blocked
        });
        let crate::Exchanged::Done(Err(error)) = ended else {
            panic!("{ended:?}")
        };
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        drop(joined("exchange peer", patience(), peer));
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_socket_that_is_shut_down_ends_a_wait_for_room() {
        use std::net::Shutdown;
        // On macOS the peer's end of reading says nothing to whoever writes.
        for by_the_peer in [false, true]
            .into_iter()
            .take(if cfg!(target_os = "linux") { 2 } else { 1 })
        {
            let (near, far) = UnixStream::pair().unwrap();
            let clone = near.try_clone().unwrap();
            let mut near = TimedSocket::new(near).unwrap();
            near.set_write_timeout(Timeout::After(patience()));
            let waiting = waiting_for(move || io::copy(&mut io::repeat(0), &mut near));
            if by_the_peer {
                far.shutdown(Shutdown::Read).unwrap();
            } else {
                clone.shutdown(Shutdown::Write).unwrap();
            }
            let error = joined("blocked write", patience(), waiting).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        }
    }
}
