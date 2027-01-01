//! These peers require loopback addresses and an exact connection count. The proxy suite instead scripts faults and records a relay.
//! Bounded loopback peers shared by the success and failure tests.

use std::sync::Arc;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    thread,
};
use straumr_dial::{Connector, Direct, TlsPolicy};
use straumr_proxy::{HttpConnector, Proxy, ProxyConnector, Resolver, Route};
use straumr_test_host::Peer;
use straumr_test_wait::patience;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Way {
    Direct,
    Unproxied,
    Tunnel,
    Forward,
    Socks,
}

impl Way {
    pub const ALL: [Self; 5] = [
        Self::Direct,
        Self::Unproxied,
        Self::Tunnel,
        Self::Forward,
        Self::Socks,
    ];

    pub fn connector(self, tls: TlsPolicy, address: impl std::fmt::Display) -> Arc<dyn Connector> {
        let scheme = match self {
            Self::Direct => return Arc::new(Direct(tls)),
            Self::Unproxied => None,
            Self::Tunnel | Self::Forward => Some("http"),
            Self::Socks => Some("socks5"),
        };
        let route = scheme.map_or(Route::Direct, |scheme| {
            Route::Proxy(Proxy::parse(&format!("{scheme}://{address}")).unwrap())
        });
        let proxy = ProxyConnector::new(Resolver::routes(vec![route])).with_origin_tls(tls);
        let connector = HttpConnector::new(proxy);
        if self == Self::Forward {
            Arc::new(connector.forward_http())
        } else {
            Arc::new(connector)
        }
    }

    pub fn tunnel(self, origin: SocketAddr, count: usize) -> Option<(SocketAddr, Served)> {
        match self {
            Self::Direct | Self::Unproxied => None,
            Self::Tunnel | Self::Forward | Self::Socks => Some(tunnel(origin, count, self)),
        }
    }
}

impl std::fmt::Display for Way {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Only a CONNECT to a loopback address is a request for this peer.
pub fn socks(stream: &mut Peer) -> io::Result<u16> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting)?;
    assert_eq!(greeting[0], 5);
    let mut methods = vec![0; usize::from(greeting[1])];
    stream.read_exact(&mut methods)?;
    assert!(methods.contains(&0));
    stream.write_all(&[5, 0])?;
    let mut request = [0; 4];
    stream.read_exact(&mut request)?;
    assert_eq!(request[..3], [5, 1, 0]);
    match request[3] {
        1 => {
            let mut addr = [0; 4];
            stream.read_exact(&mut addr)?;
            assert_eq!(addr, std::net::Ipv4Addr::LOCALHOST.octets());
        }
        4 => {
            let mut addr = [0; 16];
            stream.read_exact(&mut addr)?;
            assert_eq!(addr, std::net::Ipv6Addr::LOCALHOST.octets());
        }
        other => panic!("expected a loopback IP, got address type {other}"),
    }
    let mut port = [0; 2];
    stream.read_exact(&mut port)?;
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    Ok(u16::from_be_bytes(port))
}

fn allow_disconnect(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if straumr_host::failure::departed(&error) => Ok(()),
        result => result,
    }
}

pub use straumr_test_host::Expecting as Served;

/// The clients make their attempts in order. Each gets its own bound.
pub fn serve(
    count: usize,
    handle: impl FnMut(Peer) -> io::Result<()> + Send + 'static,
) -> (SocketAddr, Served) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Served::new(listener, count.try_into().expect("no clients"), handle);
    (server.address(), server)
}

pub fn tunnel(origin: SocketAddr, count: usize, way: Way) -> (SocketAddr, Served) {
    serve(count, move |mut peer| {
        if way == Way::Socks {
            assert_eq!(socks(&mut peer)?, origin.port());
        } else {
            let head = straumr_test_host::receive_head(&mut peer).complete()?;
            let expected = format!("CONNECT localhost:{} HTTP/1.1\r\n", origin.port());
            if !head.starts_with(expected.as_bytes()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected CONNECT request line",
                ));
            }
        }
        let mut upstream = Peer::new(TcpStream::connect_timeout(&origin, patience())?, patience());
        if way != Way::Socks {
            peer.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        }
        let mut output = peer.try_clone()?;
        let mut input = upstream.try_clone()?;
        thread::scope(|scope| {
            let reply = scope.spawn(move || {
                let copied = io::copy(&mut input, &mut output).map(|_| ());
                let shutdown = output.shutdown(Shutdown::Write);
                allow_disconnect(copied).and(allow_disconnect(shutdown))
            });
            let copied = io::copy(&mut peer, &mut upstream).map(|_| ());
            let shutdown = upstream.shutdown(Shutdown::Write);
            let replied = reply.join().expect("CONNECT reply worker panicked");
            allow_disconnect(copied)
                .and(allow_disconnect(shutdown))
                .and(replied)
        })
    })
}
