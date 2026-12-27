//! The other end of a connection.

use socket2::{Domain, Type};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    thread,
    time::{Duration, Instant},
};
use straumr_time::TimedSocket;

/// A connected socket for tests, whose timeouts can be set at any time.
///
/// macOS refuses every option of a socket that is shut in both directions, and whoever
/// has the other end can do that at any moment: by closing it if it is a Unix socket,
/// with a reset if it is TCP. A test that sets a timeout on the socket then fails now
/// and then. Here timeouts are kept beside the socket, and what really is an option is
/// set before there is a peer.
///
/// The socket below is non-blocking and so can only be had as a [`TimedSocket`]. For a call that goes past a
/// timeout, [`WouldBlock`](io::ErrorKind::WouldBlock) is the error on every system.
#[derive(Debug)]
pub struct Peer<S = TcpStream>(TimedSocket<S>);

mod family {
    use super::*;

    pub trait Family: straumr_time::Socket + Sized {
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
    pub fn new(socket: S, limit: impl Into<Option<Duration>>) -> Self {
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

    pub fn set_read_timeout(&mut self, limit: Option<Duration>) {
        self.0.set_read_timeout(limit);
    }

    pub fn set_write_timeout(&mut self, limit: Option<Duration>) {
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

/// Leaves the listener nonblocking and returns a blocking stream. A queued
/// connection gets one attempt even at an expired deadline.
pub fn accept_until(listener: &TcpListener, deadline: Instant) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "test peer did not connect",
                    ));
                }
                // real-time: the pause between two looks at the queue.
                thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(error) => return Err(error),
        }
    }
}

impl Peer {
    /// Bounds both acceptance and subsequent socket operations. Leaves the
    /// listener nonblocking.
    #[track_caller]
    pub fn accept_within(listener: &TcpListener, limit: Duration) -> Self {
        let deadline = Instant::now()
            .checked_add(limit)
            .expect("finite test deadline");
        Self::new(accept_until(listener, deadline).unwrap(), limit)
    }

    #[track_caller]
    pub fn connect(address: impl ToSocketAddrs, limit: impl Into<Option<Duration>>) -> Self {
        Self::new(TcpStream::connect(address).unwrap(), limit)
    }

    /// Waits for the next connection for as long as `listener` does.
    #[track_caller]
    pub fn accept(listener: &TcpListener, limit: impl Into<Option<Duration>>) -> Self {
        Self::new(listener.accept().unwrap().0, limit)
    }

    /// Connects with a receive buffer of that size. It stays so, where the system would
    /// let another one grow.
    #[track_caller]
    pub fn connect_with_buffer(
        address: SocketAddr,
        size: usize,
        limit: impl Into<Option<Duration>>,
    ) -> Self {
        Self::connect_as(address, limit, |socket| {
            #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
            socket.set_recv_buffer_size(size)
        })
    }

    /// Connects a client that ends with a reset when it is dropped, in place of a FIN. It
    /// must not be shut down before, and the last clone of it counts.
    #[track_caller]
    pub fn connect_to_reset(address: SocketAddr, limit: impl Into<Option<Duration>>) -> Self {
        Self::connect_as(address, limit, |socket| {
            #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
            socket.set_linger(Some(Duration::ZERO))
        })
    }

    #[track_caller]
    fn connect_as(
        address: SocketAddr,
        limit: impl Into<Option<Duration>>,
        set: impl FnOnce(&socket2::Socket) -> io::Result<()>,
    ) -> Self {
        let socket =
            socket2::Socket::new(Domain::for_address(address), Type::STREAM, None).unwrap();
        set(&socket).unwrap();
        socket.connect(&address.into()).unwrap();
        Self::new(socket.into(), limit)
    }

    /// Waits as long as a read does, and leaves there what it finds.
    pub fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        let limit = self.0.read_timeout().unwrap_or(Duration::MAX);
        let start = Instant::now();
        loop {
            match self.0.get_ref().peek(buf) {
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && start.elapsed() < limit =>
                {
                    // real-time: the pause between two looks.
                    thread::sleep(Duration::from_millis(1));
                }
                result => return result,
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

impl<S: straumr_time::Socket> Read for Peer<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl<S: straumr_time::Socket> Write for Peer<S> {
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

    #[test]
    fn acceptance_checks_the_queue_even_at_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let error = accept_until(&listener, Instant::now()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let peer = Peer::accept_within(&listener, crate::patience());
        assert_eq!(peer.peer_addr().unwrap(), client.local_addr().unwrap());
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
        let mut near = Peer::connect(listener.local_addr().unwrap(), crate::patience());
        let mut far = Peer::accept(&listener, crate::patience());
        near.set_read_timeout(Some(SHORT));
        let mut clone = near.try_clone().unwrap();
        near.set_read_timeout(None);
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
        let far = Peer::connect_to_reset(listener.local_addr().unwrap(), crate::patience());
        let mut near = Peer::accept(&listener, crate::patience());
        drop(far);
        let error = near.read(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        near.set_read_timeout(Some(SHORT));
        near.set_write_timeout(Some(SHORT));

        #[cfg(unix)]
        {
            let (near, far) = UnixStream::pair().unwrap();
            drop(far);
            let mut near = Peer::new(near, crate::patience());
            near.set_read_timeout(Some(SHORT));
            assert_eq!(near.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn a_small_buffer_fills() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _near = Peer::connect_with_buffer(address, 1 << 16, crate::patience());
        let mut far = Peer::accept(&listener, SHORT);
        let full = io::copy(&mut io::repeat(0), &mut far).unwrap_err();
        assert_eq!(full.kind(), ErrorKind::WouldBlock);
    }
}
