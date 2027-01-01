//! Addresses for tests.

use std::net::SocketAddr;

/// A loopback address where a connection is refused for as long as this
/// lives. The port stays taken, so no server of another test gets it. Keep it
/// in a variable: an address taken from a temporary one is free again.
#[must_use = "the port is free again once this is dropped"]
pub struct ClosedPort {
    address: SocketAddr,
    _held: Held,
}

/// Bound, and not listening. Linux and Windows refuse a connection to it. A
/// connected socket would not do on Linux, which can choose its port once more
/// for a connection to it, and that is then connected to itself.
#[cfg(not(target_vendor = "apple"))]
type Held = socket2::Socket;
/// macOS drops what comes for a socket that is bound and not listening, and
/// the connection times out. It refuses what comes for the local port of a
/// connection, and gives that port to nobody who asks for any port.
#[cfg(target_vendor = "apple")]
type Held = [std::net::TcpStream; 2];

#[expect(clippy::new_without_default, reason = "It takes a port of the system")]
impl ClosedPort {
    pub fn new() -> Self {
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        #[cfg(not(target_vendor = "apple"))]
        let (address, held) = {
            let (domain, kind) = (socket2::Domain::IPV4, socket2::Type::STREAM);
            let held = socket2::Socket::new(domain, kind, None).unwrap();
            held.bind(&any.into()).unwrap();
            let address = held.local_addr().unwrap().as_socket().unwrap();
            (address, held)
        };
        #[cfg(target_vendor = "apple")]
        let (address, held) = {
            let listener = std::net::TcpListener::bind(any).unwrap();
            let near = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let far = listener.accept().unwrap().0;
            (near.local_addr().unwrap(), [near, far])
        };
        Self {
            address,
            _held: held,
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::ErrorKind,
        net::{TcpListener, TcpStream},
        time::{Duration, Instant},
    };

    #[test]
    fn a_closed_port_refuses_and_is_not_given_away() {
        let closed = ClosedPort::new();
        let start = Instant::now();
        for _ in 0..3 {
            let error = TcpStream::connect(closed.address()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
        }
        // Windows asks again for some two seconds each time.
        assert!(start.elapsed() < Duration::from_secs(9));
        let others: Vec<_> = (0..200)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        for other in others {
            assert_ne!(other.local_addr().unwrap(), closed.address());
        }
    }
}
