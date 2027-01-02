//! Sockets without room.
//!
//! All that a TCP stack promises is that it takes no more at some time from whoever writes to a
//! peer that reads nothing. Whether it has room again a moment later is its own affair: it hands on
//! what it has, asks the peer again, and lets its buffers grow. How long it has refused before says
//! nothing about that. So a test may write until there is no room, but over TCP it may not claim
//! that the next byte finds none either. For that there is [`Connection::held`].

use std::{
    io::{ErrorKind, Write},
    net::{TcpListener, TcpStream},
    time::Instant,
};
use straumr_test_wait::patience;
use straumr_test_wait::{look_until, until};

/// The two ends of a connection, for a test of what happens without room. Both are blocking.
#[derive(Debug)]
pub struct Connection {
    pub near: TcpStream,
    pub far: TcpStream,
    pub room: Room,
}

/// When an end that has refused a byte takes one again.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Room {
    /// At any time, and a test has to accept that.
    MayReturn,
    /// Not before the other end reads.
    UntilRead,
}

impl Connection {
    /// Over loopback.
    pub fn tcp() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        Self {
            near,
            far: listener.accept().unwrap().0,
            room: Room::MayReturn,
        }
    }

    /// A pair of Unix sockets in the type of TCP sockets, for code that takes nothing else. There
    /// is no network in between that could take anything: on Linux and macOS what was written
    /// counts against its writer until the other end reads it, so whoever finds no room finds none
    /// until then. A test here shows it for the system it runs on.
    ///
    /// They have no addresses and no options of TCP. The code under test takes them for TCP, and so
    /// it does not look now and then for an end that Linux tells nobody of who waits for room in a
    /// Unix socket. A test of that needs a real one.
    #[cfg(unix)]
    pub fn held() -> Self {
        let (near, far) = std::os::unix::net::UnixStream::pair().unwrap();
        let [near, far] = [near, far].map(|end| std::os::fd::OwnedFd::from(end).into());
        Self {
            near,
            far,
            room: Room::UntilRead,
        }
    }

    /// One of each kind that this system has.
    pub fn each() -> impl Iterator<Item = Self> {
        let kinds = [
            Self::tcp,
            #[cfg(unix)]
            Self::held,
        ];
        kinds.into_iter().map(|connect| connect())
    }
}

/// Set non-blocking mode and fill a socket whose peer reads nothing, until its system refuses even
/// one byte: macOS refuses a large write while there is still room for a small one.
///
/// Returns the number of bytes to drain.
/// Only on a [held](Connection::held) connection does that say anything about the next write.
#[track_caller]
pub fn fill(mut socket: &TcpStream) -> usize {
    let mut sent = 0;
    socket.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < patience(), "it never fills");
        let written = match socket.write(&[0; 1 << 16]) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => socket.write(&[0]),
            result => result,
        };
        match written {
            Err(error) if error.kind() == ErrorKind::WouldBlock => return sent,
            result => {
                let n = result.unwrap();
                assert!(n > 0);
                sent += n;
            }
        }
    }
}

/// Set non-blocking mode and wait until what a socket has to read is `all` that is meant to come,
/// and leave it there.
///
/// However much that is, as long as the socket holds it: what does not fit into its receive buffer
/// waits at the sender for somebody to read.
#[track_caller]
pub fn arrived(what: &str, socket: &TcpStream, all: impl Fn(&[u8]) -> bool) {
    socket.set_nonblocking(true).unwrap();
    let mut data = vec![0; 1 << 10];
    let mut most = 0;
    let found = look_until(until(patience()), || {
        loop {
            match socket.peek(&mut data) {
                Ok(0) => panic!("the end in place of {what}"),
                // There can be more.
                Ok(n) if n == data.len() => data.resize(n * 2, 0),
                Ok(n) => {
                    most = most.max(n);
                    return all(&data[..n]).then_some(());
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => return None,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return None,
                Err(error) => panic!("{error} in place of {what}"),
            }
        }
    });
    assert!(
        found.is_some(),
        "waited {:?} for {what}, and saw {most} bytes at most",
        patience()
    );
}

#[cfg(test)]
mod tests;
