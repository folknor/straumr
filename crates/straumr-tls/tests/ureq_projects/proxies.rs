use super::*;
use std::time::Instant;

/// The TLS of a proxy is under that of the origin, and the connector has judged it.
#[test]
fn ureq_tells_what_failed_below_the_tunnel() {
    for (origin, make) in [
        (false, agent as Make),
        (true, agent),
        (false, own_agent),
        (true, own_agent),
    ] {
        for forgery in [false, true] {
            let (url, roots, _, task) = peer(move |listener, cfg| {
                let mut proxy = secure(accept(listener), cfg).unwrap();
                assert!(read_head(&mut proxy).starts_with("CONNECT localhost:443 "));
                proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                if origin {
                    let mut tls = TlsStream::new(proxy, Connection::server(cfg)).unwrap();
                    read_head(&mut tls);
                    if forgery {
                        forge(tls.get_mut().get_mut());
                    }
                } else {
                    // All of the first hello, so that closing resets nothing.
                    let mut start = [0; 5];
                    proxy.read_exact(&mut start).unwrap();
                    let length = usize::from(u16::from_be_bytes([start[3], start[4]]));
                    proxy.read_exact(&mut vec![0; length]).unwrap();
                    if forgery {
                        forge(proxy.get_mut());
                    }
                }
            });
            let proxy = ureq::Proxy::new(&url).unwrap();
            let client = make(config().proxy(Some(proxy)).build(), trusting(roots));
            let error = client.get("https://localhost/").call().unwrap_err();
            task.join().unwrap();
            assert_eq!(forged(UreqFailure::of(&error)), forgery, "{error:?}");
            assert_eq!(was_cut(&error), !forgery, "{error:?}");
        }
    }
}

#[test]
fn ureq_projects_proxy_connect() {
    for (make, per_request) in [
        (agent as Make, false),
        (own_agent, false),
        (own_agent, true),
    ] {
        let (url, roots, _, task) = peer(|listener, cfg| {
            let mut socket = accept(listener);
            // The tunnel terminates at this same process. No direct TLS listener
            // exists at the requested authority.
            assert!(read_head(&mut socket).starts_with("CONNECT localhost:443 HTTP/1.1\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            serve_tunnel(secure(socket, cfg).unwrap());
        });
        let proxy = Some(proxy("http", &url));
        let (tls, seen) = observed(trusting(roots));
        let request = if per_request {
            let client = make(config().build(), tls);
            let request = client.get("https://localhost/tunnel");
            request.config().proxy(proxy).build()
        } else {
            make(config().proxy(proxy).build(), tls).get("https://localhost/tunnel")
        };
        assert_eq!(
            request.call().unwrap().body_mut().read_to_string().unwrap(),
            "ok"
        );
        task.join().unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [(
                "localhost".to_owned(),
                443,
                NamedGroup::X25519MlKem768,
                false
            )]
        );
    }
}

type Make = fn(ureq::config::Config, TlsConnector) -> Agent;

/// The agent that the connector makes itself.
fn own_agent(config: ureq::config::Config, tls: TlsConnector) -> Agent {
    tls.agent(config)
}

/// The proxy of this scheme at the address in `url`.
fn proxy(scheme: &str, url: &str) -> ureq::Proxy {
    let (_, authority) = url.split_once("://").unwrap();
    ureq::Proxy::new(&format!("{scheme}://{authority}")).unwrap()
}

fn serve_tunnel(mut tls: TlsStream<impl Read + Write>) {
    assert!(read_head(&mut tls).starts_with("GET /tunnel HTTP/1.1\r\n"));
    tls.write_all(OK).unwrap();
    tls.close().unwrap();
}

/// Two handshakes over one socket, and each is told of by its name and port.
#[test]
fn ureq_goes_through_a_proxy_over_tls() {
    use straumr_tls::{tls::SigningKey, x509::Certificate};
    let validity = crate::support::dates::validity();
    // The proxy is 127.0.0.1, which every loopback certificate names.
    let (cert, key) = Certificate::loopback_server(&validity, &[]).unwrap();
    let der = cert.to_der().to_vec();
    let own = Identity::new(vec![der.clone()], SigningKey::Ecdsa(key)).unwrap();
    let own = ServerConfig::builder(ServerPolicy::public(), own);
    let own = own.build().unwrap();
    let (url, mut roots, _, task) = peer(move |listener, cfg| {
        let mut proxy = secure(accept(listener), &own).unwrap();
        assert!(read_head(&mut proxy).starts_with("CONNECT localhost:443 "));
        proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        serve_tunnel(TlsStream::new(proxy, Connection::server(cfg)).unwrap());
    });
    roots.add_der(der).unwrap();
    let url = url.replace("localhost", "127.0.0.1");
    let (tls, seen) = observed(trusting(roots));
    let client = tls.agent(config().proxy(Some(proxy("https", &url))).build());
    let response = client.get("https://localhost/tunnel").call().unwrap();
    assert_eq!(response.status(), 200);
    task.join().unwrap();
    let port = url.rsplit_once(':').unwrap().1.parse().unwrap();
    let group = NamedGroup::X25519MlKem768;
    assert_eq!(
        *seen.lock().unwrap(),
        [
            ("127.0.0.1".to_owned(), port, group, false),
            ("localhost".to_owned(), 443, group, false)
        ]
    );
}

/// The request of a SOCKS5 client as far as its answer: the kind of the address, the address
/// and the port.
fn socks5_request(socket: &mut Peer) -> (u8, Vec<u8>, u16) {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).unwrap();
    let mut request = [0; 4];
    socket.read_exact(&mut request).unwrap();
    assert_eq!(request[..3], [5, 1, 0]);
    let length = match request[3] {
        1 => 4,
        3 => {
            let mut length = [0];
            socket.read_exact(&mut length).unwrap();
            usize::from(length[0])
        }
        4 => 16,
        other => panic!("address kind {other}"),
    };
    let mut address = vec![0; length];
    socket.read_exact(&mut address).unwrap();
    let mut port = [0; 2];
    socket.read_exact(&mut port).unwrap();
    (request[3], address, u16::from_be_bytes(port))
}

/// ureq looks up the host for some of them, and a chain that does not know SOCKS would go to
/// the server with that, past the proxy.
#[test]
fn ureq_goes_through_a_socks_proxy() {
    for scheme in ["socks5", "socks5h"] {
        let (url, roots, _, task) = peer(move |listener, cfg| {
            let mut socket = accept(listener);
            let (kind, address, port) = socks5_request(&mut socket);
            assert_eq!(port, 443);
            // A name only where the proxy is to look it up.
            assert_eq!(kind == 3, scheme == "socks5h");
            assert_eq!(address == b"localhost", scheme == "socks5h");
            socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            serve_tunnel(secure(socket, cfg).unwrap());
        });
        let client = trusting(roots).agent(config().proxy(Some(proxy(scheme, &url))).build());
        let response = client.get("https://localhost/tunnel").call().unwrap();
        assert_eq!(response.status(), 200);
        task.join().unwrap();
    }
}

/// A listener that nobody is to come to, and its address.
fn unvisited() -> (TcpListener, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}
#[track_caller]
fn assert_unvisited(listener: &TcpListener) {
    let error = listener.accept().expect_err("somebody came");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn ureq_goes_past_the_proxy_where_it_is_told_to() {
    use ureq::ProxyProtocol;
    for protocol in [
        ProxyProtocol::Http,
        ProxyProtocol::Https,
        ProxyProtocol::Socks5,
        ProxyProtocol::Socks5h,
    ] {
        let (unused, address) = unvisited();
        let proxy = ureq::Proxy::builder(protocol)
            .host("127.0.0.1")
            .port(address.port())
            .no_proxy("localhost")
            .build()
            .unwrap();
        let (url, roots, _, task) = peer(ok_peer);
        let client = trusting(roots).agent(config().proxy(Some(proxy)).build());
        assert_eq!(client.get(&url).call().unwrap().status(), 200);
        task.join().unwrap();
        assert_unvisited(&unused);
    }
}

/// The proxy would look it up, and be told whom this wants to reach.
#[test]
fn ureq_asks_no_proxy_for_a_host_that_cannot_be_verified() {
    for scheme in ["http", "https", "socks5", "socks5h"] {
        let (unused, address) = unvisited();
        let proxy = proxy(scheme, &format!("http://{address}"));
        let client = trusting_a_stranger().agent(config().proxy(Some(proxy)).build());
        for url in ["https://1.2.3/", "https://0x7f000001/"] {
            let error = client.get(url).call().unwrap_err();
            assert!(
                matches!(UreqFailure::of(&error), Some(UreqFailure::ServerName)),
                "{scheme} {url}: {error:?}"
            );
        }
        assert_unvisited(&unused);
    }
}

#[test]
fn ureq_tells_that_the_proxy_could_not_be_reached() {
    let closed = ClosedPort::new();
    let address = closed.address();
    for scheme in ["http", "https", "socks5", "socks5h"] {
        let proxy = proxy(scheme, &format!("http://{address}"));
        let client = trusting_a_stranger().agent(config().proxy(Some(proxy)).build());
        let error = client.get("https://localhost/").call().unwrap_err();
        assert!(
            matches!(UreqFailure::of(&error), Some(UreqFailure::Connection(e))
                if e.kind() == io::ErrorKind::ConnectionRefused && e.raw_os_error().is_some()),
            "{scheme}: {error:?}"
        );
    }
}

/// What the proxy says is not the connection's failure, and neither is its silence.
#[test]
fn ureq_tells_what_a_proxy_answers_from_a_failure_of_the_connection() {
    for answer in [
        &b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 200",
        b"",
        b"nonsense\r\n\r\n",
    ] {
        let (url, roots, _, task) = peer(move |listener, _| {
            let mut socket = accept(listener);
            read_head(&mut socket);
            socket.write_all(answer).unwrap();
        });
        let client = trusting(roots).agent(config().proxy(Some(proxy("http", &url))).build());
        let error = client.get("https://localhost/").call().unwrap_err();
        task.join().unwrap();
        assert!(UreqFailure::of(&error).is_none(), "{error:?}");
        assert_eq!(
            matches!(error, Error::ConnectProxyFailed(_)),
            !answer.starts_with(b"nonsense"),
            "{error:?}"
        );
    }
    for (answer, kind) in [
        (&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0][..], io::ErrorKind::Other),
        (&[5], io::ErrorKind::UnexpectedEof),
    ] {
        let (url, roots, _, task) = peer(move |listener, _| {
            let mut socket = accept(listener);
            socks5_request(&mut socket);
            socket.write_all(answer).unwrap();
        });
        let client = trusting(roots).agent(config().proxy(Some(proxy("socks5h", &url))).build());
        let error = client.get("https://localhost/").call().unwrap_err();
        task.join().unwrap();
        assert!(
            matches!(UreqFailure::of(&error), Some(UreqFailure::Io(e)) if e.kind() == kind),
            "{error:?}"
        );
    }
}

/// The handshake with the server has what the proxy left of the time to connect.
#[test]
fn ureq_has_one_limit_for_the_proxy_and_the_server_behind_it() {
    const CONNECT_TIME: Duration = Duration::from_millis(1600);
    const TAKEN: Duration = Duration::from_millis(800);
    let (url, roots, _, task) = peer(|listener, _| {
        let mut socket = accept(listener);
        read_head(&mut socket);
        // real-time: ureq goes by the system's clock, and this is a part of its limit.
        thread::sleep(TAKEN);
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        // Takes the hello and says nothing, until the client goes away.
        let mut hello = [0; 5];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello[..2], [22, 3]);
        while matches!(socket.read(&mut [0; 4096]), Ok(1..)) {}
    });
    let limited = config().timeout_connect(Some(CONNECT_TIME));
    let client = trusting(roots).agent(limited.proxy(Some(proxy("http", &url))).build());
    let start = Instant::now();
    let error = client.get("https://localhost/").call().unwrap_err();
    let took = start.elapsed();
    task.join().unwrap();
    assert!(
        matches!(error, Error::Timeout(Timeout::Connect)),
        "{error:?}"
    );
    // A limit that began anew would end this after both.
    assert!(took < CONNECT_TIME + TAKEN, "{took:?}");
}

#[test]
fn ureq_shutdown_ends_the_wait_for_a_proxy() {
    let (asked, waits) = mpsc::channel();
    let (url, roots, _, task) = peer(move |listener, _| {
        let mut socket = accept(listener);
        read_head(&mut socket);
        asked.send(()).unwrap();
        // However the system ends it, but not by the limit of this read.
        match socket.read(&mut [0; 1]) {
            Ok(read) => assert_eq!(read, 0),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
        }
    });
    let client = trusting(roots).agent(config().proxy(Some(proxy("http", &url))).build());
    let stopper = client.clone();
    let stop = thread::spawn(move || {
        waits.recv_timeout(patience()).unwrap();
        stopper.shutdown();
    });
    let error = client.get("https://localhost/").call().unwrap_err();
    stop.join().unwrap();
    task.join().unwrap();
    assert!(!matches!(error, Error::Timeout(_)), "{error:?}");
}
