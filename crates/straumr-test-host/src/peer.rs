//! The other end of a connection.

use rustix::event::{PollFd, poll};
use socket2::{Domain, Type};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    time::{Duration, Instant},
};
use straumr_base::time::Timeout;
use straumr_base::time::{Deadline, Reading, Remaining};
use straumr_host::socket::{self as sockets, TimedSocket};
use straumr_test_wait::patience;

/// A connected socket for tests, whose timeouts can be set at any time.
///
/// macOS refuses every option of a socket that is shut in both directions, and whoever
/// has the other end can do that at any moment: by closing it if it is a Unix socket,
/// with a reset if it is TCP. A test that sets a timeout on the socket then fails now
/// and then. Here timeouts are kept beside the socket, and what really is an option is
/// set before there is a peer.
///
/// Two times are apart: how long the connection may take to come about, and how long one read or
/// one write may take after that. `limit` is always the second. The first is [`patience`], or what
/// [`accept_within`](Self::accept_within) is given. A test that has to wait for a connection for as
/// long as it takes asks the listener itself, and hands the socket to [`new`](Self::new).
///
/// The socket below is non-blocking and so can only be had as a [`TimedSocket`]. For a call that goes past a
/// timeout, [`WouldBlock`](io::ErrorKind::WouldBlock) is the error on every system.
#[derive(Debug)]
pub struct Peer<S = TcpStream>(TimedSocket<S>);

mod family {
    use super::*;

    pub trait Family: straumr_host::socket::Socket + Sized {
        fn try_clone(&self) -> io::Result<Self>;
    }
    macro_rules! family {
        ($socket:ty) => {
            impl Family for $socket {
                fn try_clone(&self) -> io::Result<Self> {
                    self.try_clone()
                }
            }
        };
    }
    family!(TcpStream);
    #[cfg(unix)]
    family!(UnixStream);
}
use family::Family;

impl<S: Family> Peer<S> {
    /// Takes over a connected socket. `limit` is for one read and for one write, and
    /// `None` is none.
    #[track_caller]
    pub fn new(socket: S, limit: impl Into<Timeout>) -> Self {
        let limit = limit.into();
        let mut socket = TimedSocket::new(socket).unwrap();
        socket.set_read_timeout(limit);
        socket.set_write_timeout(limit);
        Self(socket)
    }

    /// For what takes only that.
    pub fn into_timed(self) -> TimedSocket<S> {
        self.0
    }

    pub fn set_read_timeout(&mut self, limit: Timeout) {
        self.0.set_read_timeout(limit);
    }

    pub fn set_write_timeout(&mut self, limit: Timeout) {
        self.0.set_write_timeout(limit);
    }

    /// The same socket with the same timeouts, each with its own from here on.
    pub fn try_clone(&self) -> io::Result<Self> {
        let mut socket = TimedSocket::new(self.0.get_ref().try_clone()?)?;
        socket.set_read_timeout(self.0.read_timeout());
        socket.set_write_timeout(self.0.write_timeout());
        Ok(Self(socket))
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.0.shutdown(how)
    }
}

/// How often somebody is looked for once the time is up. Neither signals nor clients that leave
/// the queue may go on for ever.
const LAST_LOOKS: usize = 64;

/// The loop behind [`next_client`]. `wait` returns when there may be somebody or the time is up.
fn take<T>(
    end: Deadline,
    mut wait: impl FnMut(Remaining) -> io::Result<()>,
    mut accept: impl FnMut() -> io::Result<T>,
) -> io::Result<Option<T>> {
    let mut late = 0;
    loop {
        let left = end.step(Reading::system()).expect("one peer clock");
        if left.is_zero() {
            late += 1;
        }
        match wait(left) {
            Err(error) if error.kind() != io::ErrorKind::Interrupted => return Err(error),
            _ => {}
        }
        match accept() {
            Ok(client) => return Ok(Some(client)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if late > 0 {
                    return Ok(None);
                }
            }
            // The last two are somebody who left before he was accepted, the last one on Windows.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                if late >= LAST_LOOKS {
                    return Ok(None);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

/// The next connection of a non-blocking listener, as a blocking socket. None if nobody has come
/// by the `end`, after a last look then. Without one it waits for ever.
pub(crate) fn next_client(listener: &TcpListener, end: Deadline) -> io::Result<Option<TcpStream>> {
    let client = take(
        end,
        |left| {
            let limit = match left {
                Remaining::For(span) => Some(sockets::timespec(span)),
                Remaining::Unlimited => None,
            };
            let mut queue = [PollFd::new(listener, sockets::READABLE)];
            // real-time: the system does the waiting.
            poll(&mut queue, limit.as_ref())?;
            Ok(())
        },
        || listener.accept(),
    )?;
    let Some((socket, _)) = client else {
        return Ok(None);
    };
    // Some systems hand on the mode of the listener.
    socket.set_nonblocking(false)?;
    Ok(Some(socket))
}

/// Leaves the listener nonblocking and returns a blocking stream. A queued
/// connection is taken even at an expired deadline.
pub fn accept_until(listener: &TcpListener, deadline: Instant) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    next_client(
        listener,
        Deadline::At(straumr_base::time::TimeBase::System.reading(deadline)),
    )?
    .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "test peer did not connect"))
}

impl Peer {
    /// Bounds both acceptance and subsequent socket operations. Leaves the listener
    /// blocking. Nobody else may accept from it meanwhile.
    #[track_caller]
    pub fn accept_within(listener: &TcpListener, limit: Duration) -> Self {
        Self::accept_for(listener, limit, limit)
    }

    /// Connect to a test server with the usual patience for each operation.
    pub fn loopback(address: SocketAddr) -> Self {
        Self::connect(address, patience())
    }

    /// A writer and a peer for tests that need backpressure across calls.
    /// On Unix a held socket stays full until the peer reads. Where only TCP
    /// is available, bound the receive window before connecting.
    pub fn backpressure() -> (TcpStream, Self) {
        #[cfg(unix)]
        let (writer, peer) = {
            let ends = straumr_test_base::Connection::held();
            (ends.near, Self::new(ends.far, patience()))
        };
        #[cfg(not(unix))]
        let (writer, peer) = Self::tcp_backpressure();
        #[expect(clippy::disallowed_methods, reason = "both ends are still here")]
        socket2::SockRef::from(&writer)
            .set_send_buffer_size(1 << 16)
            .unwrap();
        (writer, peer)
    }

    /// For tests of TCP itself. Keep the receive window small so a full
    /// send buffer cannot drain into the other kernel buffer without a read.
    /// TCP can still make room for another write.
    pub fn tcp_backpressure() -> (TcpStream, Self) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = Self::connect_with_buffer(listener.local_addr().unwrap(), 1 << 14, patience());
        (listener.accept().unwrap().0, peer)
    }

    /// Tries every address, all of them within one [`patience`]. How long it takes to look up a
    /// name is up to the system.
    #[track_caller]
    pub fn connect(address: impl ToSocketAddrs, limit: impl Into<Timeout>) -> Self {
        let addresses = address.to_socket_addrs().unwrap();
        let start = Instant::now();
        let mut failure = None;
        for address in addresses {
            let left = patience().saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(&address, left) {
                Ok(socket) => return Self::new(socket, limit),
                Err(error) => failure = Some((address, error)),
            }
        }
        panic!("no connection to a test server: {failure:?}");
    }

    /// Waits for the next connection for as long as [`patience`], and leaves the listener
    /// blocking. Nobody else may accept from it meanwhile.
    #[track_caller]
    pub fn accept(listener: &TcpListener, limit: impl Into<Timeout>) -> Self {
        Self::accept_for(listener, patience(), limit)
    }

    #[track_caller]
    fn accept_for(listener: &TcpListener, wait: Duration, limit: impl Into<Timeout>) -> Self {
        // Not a blocking accept once somebody is there: he can have left by then.
        listener.set_nonblocking(true).unwrap();
        let client = next_client(listener, Deadline::after(Reading::system(), wait));
        listener.set_nonblocking(false).unwrap();
        let client = client.unwrap();
        Self::new(client.expect("test peer did not connect"), limit)
    }

    /// Connects with a receive buffer of that size. It stays so, where the system would
    /// let another one grow.
    #[track_caller]
    pub fn connect_with_buffer(
        address: SocketAddr,
        size: usize,
        limit: impl Into<Timeout>,
    ) -> Self {
        Self::connect_as(address, limit, |socket| {
            #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
            socket.set_recv_buffer_size(size)
        })
    }

    /// Connects a client that ends with a reset when it is dropped, in place of a FIN. It
    /// must not be shut down before, and the last clone of it counts.
    #[track_caller]
    pub fn connect_to_reset(address: SocketAddr, limit: impl Into<Timeout>) -> Self {
        Self::connect_as(address, limit, |socket| {
            #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
            socket.set_linger(Some(Duration::ZERO))
        })
    }

    #[track_caller]
    fn connect_as(
        address: SocketAddr,
        limit: impl Into<Timeout>,
        set: impl FnOnce(&socket2::Socket) -> io::Result<()>,
    ) -> Self {
        let socket =
            socket2::Socket::new(Domain::for_address(address), Type::STREAM, None).unwrap();
        set(&socket).unwrap();
        socket.connect_timeout(&address.into(), patience()).unwrap();
        Self::new(socket.into(), limit)
    }

    /// Waits as long as a read does, and leaves there what it finds.
    pub fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        let socket = self.0.get_ref();
        let end = self
            .0
            .read_timeout()
            .starting(straumr_base::time::Reading::system());
        loop {
            // Before the look, so that there is one after the end.
            let left = end
                .left(straumr_base::time::Reading::system())
                .expect("one peer clock")
                .capped(straumr_base::time::MAX_WAIT);
            match sockets::at_once(|| socket.peek(buf)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && !left.is_zero() => {}
                result => return result,
            }
            // That nothing was seen can come early, and an interruption says nothing.
            match sockets::wait(socket, sockets::READABLE, left) {
                Err(error) if error.kind() != io::ErrorKind::Interrupted => return Err(error),
                _ => {}
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().peer_addr()
    }
}

impl<S: straumr_host::socket::Socket> Read for Peer<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl<S: straumr_host::socket::Socket> Write for Peer<S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use straumr_test_wait::eventually;

    #[test]
    fn acceptance_checks_the_queue_even_at_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let error = accept_until(&listener, Instant::now()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let past = Instant::now();
        // The handshake is over, and yet the listener can hear of it a moment later.
        eventually("the queued connection", || {
            match accept_until(&listener, past) {
                Ok(socket) => {
                    assert_eq!(socket.peer_addr().unwrap(), client.local_addr().unwrap());
                    true
                }
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::TimedOut);
                    false
                }
            }
        });
    }

    #[test]
    fn whoever_leaves_the_queue_and_every_signal_is_passed_over() {
        use ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted, OutOfMemory, WouldBlock};
        let run = |end: Deadline, answers: &[Option<ErrorKind>]| {
            let mut answers = answers.iter();
            // Each wait is cut short too.
            let taken = take(
                end,
                |_| Err(Interrupted.into()),
                || {
                    let answer = answers.next().expect("one look too many");
                    answer.map_or(Ok(7), |kind| Err(kind.into()))
                },
            );
            (taken.map_err(|error| error.kind()), answers.len())
        };
        let late = Deadline::At(Reading::system());
        let gone = [Interrupted, ConnectionAborted, ConnectionReset].map(Some);
        for end in [
            Deadline::Never,
            Deadline::after(Reading::system(), patience()),
            late,
        ] {
            let [one, two, three] = gone;
            assert_eq!(run(end, &[one, two, three, None]), (Ok(Some(7)), 0));
            assert_eq!(run(end, &[one, Some(OutOfMemory)]), (Err(OutOfMemory), 0));
        }
        // An empty queue is asked again until the end, and once behind it.
        assert_eq!(
            run(Deadline::Never, &[Some(WouldBlock), None]),
            (Ok(Some(7)), 0)
        );
        assert_eq!(run(late, &[Some(WouldBlock), None]), (Ok(None), 1));
        // They cannot go on for ever.
        for kind in gone {
            assert_eq!(run(late, &[kind; LAST_LOOKS + 1]), (Ok(None), 1));
        }
    }

    #[test]
    fn a_listener_that_was_accepted_from_is_blocking_and_so_is_the_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _first = Peer::connect(address, SHORT);
        let _taken = Peer::accept(&listener, SHORT);
        let raw = std::thread::spawn(move || listener.accept().unwrap().0);
        // real-time: nothing tells that it waits. What it returns is the same if not.
        std::thread::sleep(SHORT);
        let mut second = Peer::connect(address, patience());
        let mut raw = straumr_test_wait::joined("a raw accept", patience(), raw);
        second.write_all(b"x").unwrap();
        raw.read_exact(&mut [0]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut late = Peer::connect(listener.local_addr().unwrap(), patience());
        let deadline = Instant::now() + patience();
        let mut blocking = accept_until(&listener, deadline).unwrap();
        let reads = std::thread::spawn(move || blocking.read(&mut [0]).unwrap());
        // real-time: as above.
        std::thread::sleep(SHORT);
        late.write_all(b"x").unwrap();
        assert_eq!(straumr_test_wait::joined("a read", patience(), reads), 1);
    }

    #[test]
    fn a_name_is_tried_at_every_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = crate::ClosedPort::new();
        let addresses = [closed.address(), listener.local_addr().unwrap()];
        let near = Peer::connect(&addresses[..], patience());
        assert_eq!(near.peer_addr().unwrap(), addresses[1]);
    }

    const SHORT: Duration = Duration::from_millis(20);

    fn silent<S: Family>(peer: &mut Peer<S>) {
        let start = Instant::now();
        let error = peer.read(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert!(start.elapsed() >= SHORT);
    }

    #[test]
    fn a_clone_has_the_timeouts_of_the_moment() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut near = Peer::connect(listener.local_addr().unwrap(), patience());
        let mut far = Peer::accept(&listener, patience());
        near.set_read_timeout(Timeout::After(SHORT));
        let mut clone = near.try_clone().unwrap();
        near.set_read_timeout(Timeout::Off);
        silent(&mut clone);
        assert_eq!(
            clone.peek(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        far.write_all(b"x").unwrap();
        assert_eq!(near.peek(&mut [0]).unwrap(), 1);
        assert_eq!(near.read(&mut [0]).unwrap(), 1);
        assert_eq!(near.peer_addr().unwrap(), far.local_addr().unwrap());
        clone.shutdown(Shutdown::Write).unwrap();
        assert_eq!(far.read(&mut [0]).unwrap(), 0);
    }

    /// Where it would be refused by macOS.
    #[test]
    fn timeouts_can_be_set_when_the_other_end_has_gone() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let far = Peer::connect_to_reset(listener.local_addr().unwrap(), patience());
        let mut near = Peer::accept(&listener, patience());
        drop(far);
        let error = near.read(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        near.set_read_timeout(Timeout::After(SHORT));
        near.set_write_timeout(Timeout::After(SHORT));

        #[cfg(unix)]
        {
            let (near, far) = UnixStream::pair().unwrap();
            drop(far);
            let mut near = Peer::new(near, patience());
            near.set_read_timeout(Timeout::After(SHORT));
            assert_eq!(near.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn a_small_buffer_fills() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _near = Peer::connect_with_buffer(address, 1 << 16, patience());
        let mut far = Peer::accept(&listener, SHORT);
        let full = io::copy(&mut io::repeat(0), &mut far).unwrap_err();
        assert_eq!(full.kind(), ErrorKind::WouldBlock);
    }
}
