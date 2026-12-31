use super::*;

/// The TLS of a proxy is under that of the origin, and the connector has judged it.
#[test]
fn ureq_tells_what_failed_below_the_tunnel() {
    for (origin, make) in [
        (false, custom as Make),
        (true, custom),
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
            let client = make(config().proxy(Some(proxy)), trusting(roots));
            let error = client.get("https://localhost/").call().unwrap_err();
            straumr_test_support::joined("the task", straumr_test_support::patience(), task);
            assert_eq!(forged(UreqFailure::of(&error)), forgery, "{error:?}");
            assert_eq!(was_cut(&error), !forgery, "{error:?}");
        }
    }
}

#[test]
fn ureq_projects_proxy_connect() {
    for (make, per_request) in [
        (custom as Make, false),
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
            let client = make(config(), tls);
            let request = client.get("https://localhost/tunnel");
            request.config().proxy(proxy).build()
        } else {
            make(config().proxy(proxy), tls).get("https://localhost/tunnel")
        };
        assert_eq!(
            request.call().unwrap().body_mut().read_to_string().unwrap(),
            "ok"
        );
        straumr_test_support::joined("the task", straumr_test_support::patience(), task);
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

type Builder = ConfigBuilder<ureq::typestate::AgentScope>;
type Make = fn(Builder, TlsConnector) -> Agent;

fn custom(config: Builder, tls: TlsConnector) -> Agent {
    connect_and_tcp(config.build(), tls)
}

fn own_agent(config: Builder, tls: TlsConnector) -> Agent {
    tls.agent(straumr_tls::UreqRouting::Builder, config)
        .unwrap()
}

/// The proxy of this scheme at the address in `url`.
pub(super) fn proxy(scheme: &str, url: &str) -> ureq::Proxy {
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
    use straumr_pki::x509::Certificate;
    use straumr_tls::tls::SigningKey;
    let validity = straumr_test_tls::validity();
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
    let client = tls
        .agent(
            straumr_tls::UreqRouting::Proxy(proxy("https", &url)),
            config(),
        )
        .unwrap();
    let response = client.get("https://localhost/tunnel").call().unwrap();
    assert_eq!(response.status(), 200);
    straumr_test_support::joined("the task", straumr_test_support::patience(), task);
    let group = NamedGroup::X25519MlKem768;
    assert_eq!(
        *seen.lock().unwrap(),
        [
            ("127.0.0.1".to_owned(), port(&url), group, false),
            ("localhost".to_owned(), 443, group, false)
        ]
    );
}

/// The TLS of a forwarded request is that with the proxy, and serves whatever server is next.
#[test]
fn ureq_forwards_plain_requests_over_the_tls_of_the_proxy() {
    for make in [custom as Make, own_agent] {
        let (url, roots, _, task) = peer(|listener, cfg| {
            let mut proxy = secure(accept(listener), cfg).unwrap();
            for (origin, body) in [("one.test", "one"), ("two.test:8080", "two")] {
                let head = read_head(&mut proxy);
                let line = format!("GET http://{origin}/{body} HTTP/1.1\r\n");
                assert!(head.starts_with(&line), "{head}");
                assert_eq!(header(&head, "host"), origin);
                write!(proxy, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{body}").unwrap();
            }
            proxy.close().unwrap();
        });
        let (tls, seen) = observed(trusting(roots));
        let client = make(config().proxy(Some(proxy("https", &url))), tls);
        for (url, body) in [
            ("http://one.test/one", "one"),
            ("http://two.test:8080/two", "two"),
        ] {
            let mut response = client.get(url).call().unwrap();
            assert_eq!(response.body_mut().read_to_string().unwrap(), body);
        }
        straumr_test_support::joined("the task", straumr_test_support::patience(), task);
        let group = NamedGroup::X25519MlKem768;
        assert_eq!(
            *seen.lock().unwrap(),
            [("localhost".to_owned(), port(&url), group, false)]
        );
    }
}

/// It could read the request and make up the answer.
#[test]
fn ureq_forwards_nothing_to_a_proxy_that_is_not_trusted() {
    let (url, _, _, task) = peer(reject_peer);
    let (tls, seen) = observed(trusting_a_stranger());
    let client = tls
        .agent(
            straumr_tls::UreqRouting::Proxy(proxy("https", &url)),
            config(),
        )
        .unwrap();
    let error = client.get("http://origin.test/").call().unwrap_err();
    straumr_test_support::joined("the task", straumr_test_support::patience(), task);
    let refusal = tls_error(&error).and_then(TlsError::certificate);
    assert_eq!(
        refusal.expect("a refusal").reason(),
        &straumr_pki::CertificateReason::SelfSigned
    );
    assert!(seen.lock().unwrap().is_empty());
}

/// There is no TLS with a server that speaks none, though that with the proxy is there.
#[test]
fn ureq_tunnels_a_plain_request_where_it_is_told_to() {
    let (url, roots, _, task) = peer(|listener, cfg| {
        let mut proxy = secure(accept(listener), cfg).unwrap();
        assert!(read_head(&mut proxy).starts_with("CONNECT origin.test:80 HTTP/1.1\r\n"));
        proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        serve_tunnel(proxy);
    });
    let proxy = ureq::Proxy::builder(ureq::ProxyProtocol::Https)
        .host("localhost")
        .port(port(&url))
        .force_tunnel(true)
        .build()
        .unwrap();
    let (tls, seen) = observed(trusting(roots));
    let client = tls
        .agent(straumr_tls::UreqRouting::Proxy(proxy), config())
        .unwrap();
    let mut response = client.get("http://origin.test/tunnel").call().unwrap();
    assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
    straumr_test_support::joined("the task", straumr_test_support::patience(), task);
    let group = NamedGroup::X25519MlKem768;
    assert_eq!(
        *seen.lock().unwrap(),
        [("localhost".to_owned(), port(&url), group, false)]
    );
}

/// The agent's resolver finds the address for it.
#[test]
fn ureq_names_the_address_to_a_proxy_that_is_to_look_up_nothing() {
    let (url, roots, _, task) = peer(|listener, _| {
        let mut socket = accept(listener);
        let head = read_head(&mut socket);
        assert!(head.starts_with("CONNECT 127.0.0.1:8443 HTTP/1.1\r\n"));
        assert_eq!(header(&head, "host"), "127.0.0.1:8443");
        socket.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
    });
    let proxy = ureq::Proxy::builder(ureq::ProxyProtocol::Http)
        .host("127.0.0.1")
        .port(port(&url))
        .resolve_target(true)
        .build()
        .unwrap();
    let family = config().ip_family(ureq::config::IpFamily::Ipv4Only);
    let client = trusting(roots)
        .agent(straumr_tls::UreqRouting::Proxy(proxy), family)
        .unwrap();
    let error = client.get("https://localhost:8443/").call().unwrap_err();
    straumr_test_support::joined("the task", straumr_test_support::patience(), task);
    assert!(matches!(error, Error::ConnectProxyFailed(_)), "{error:?}");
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
        let client = trusting(roots)
            .agent(
                straumr_tls::UreqRouting::Proxy(proxy(scheme, &url)),
                config(),
            )
            .unwrap();
        let response = client.get("https://localhost/tunnel").call().unwrap();
        assert_eq!(response.status(), 200);
        straumr_test_support::joined("the task", straumr_test_support::patience(), task);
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
        let client = trusting(roots)
            .agent(straumr_tls::UreqRouting::Proxy(proxy), config())
            .unwrap();
        assert_eq!(client.get(&url).call().unwrap().status(), 200);
        straumr_test_support::joined("the task", straumr_test_support::patience(), task);
        // And with the request as a server gets it, not a proxy.
        let (url, _, _, task) = peer(|listener, _| {
            let mut socket = accept(listener);
            assert!(read_head(&mut socket).starts_with("GET / HTTP/1.1\r\n"));
            socket.write_all(OK).unwrap();
        });
        let url = url.replace("https:", "http:");
        assert_eq!(client.get(&url).call().unwrap().status(), 200);
        straumr_test_support::joined("the task", straumr_test_support::patience(), task);
        assert_unvisited(&unused);
    }
}

/// The proxy would look it up, and be told whom this wants to reach.
#[test]
fn ureq_asks_no_proxy_for_a_host_that_cannot_be_verified() {
    for scheme in ["http", "https", "socks5", "socks5h"] {
        let (unused, address) = unvisited();
        let proxy = proxy(scheme, &format!("http://{address}"));
        let client = trusting_a_stranger()
            .agent(straumr_tls::UreqRouting::Proxy(proxy), config())
            .unwrap();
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
    // Who goes past the proxy has no refused connection.
    let (unused, target) = unvisited();
    for scheme in ["http", "https", "socks5", "socks5h"] {
        let proxy = proxy(scheme, &format!("http://{address}"));
        let client = trusting_a_stranger()
            .agent(straumr_tls::UreqRouting::Proxy(proxy), config())
            .unwrap();
        for url in [format!("https://{target}/"), format!("http://{target}/")] {
            let error = client.get(&url).call().unwrap_err();
            assert!(
                matches!(UreqFailure::of(&error), Some(UreqFailure::Connection(e))
                    if e.kind() == io::ErrorKind::ConnectionRefused && e.raw_os_error().is_some()),
                "{scheme} {url}: {error:?}"
            );
        }
    }
    assert_unvisited(&unused);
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
        let client = trusting(roots)
            .agent(
                straumr_tls::UreqRouting::Proxy(proxy("http", &url)),
                config(),
            )
            .unwrap();
        let error = client.get("https://localhost/").call().unwrap_err();
        straumr_test_support::joined("the task", straumr_test_support::patience(), task);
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
        let client = trusting(roots)
            .agent(
                straumr_tls::UreqRouting::Proxy(proxy("socks5h", &url)),
                config(),
            )
            .unwrap();
        let error = client.get("https://localhost/").call().unwrap_err();
        straumr_test_support::joined("the task", straumr_test_support::patience(), task);
        assert!(
            matches!(UreqFailure::of(&error), Some(UreqFailure::Io(e)) if e.kind() == kind),
            "{error:?}"
        );
    }
}

/// The proxy stands for the server then, so its refusal is a status and its silence no answer.
#[test]
fn ureq_tells_what_becomes_of_a_forwarded_request() {
    const REFUSAL: &[u8] =
        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n";
    let ask = |scheme, as_error, serve: fn(&TcpListener, &ServerConfig)| {
        let (url, roots, _, task) = peer(serve);
        let config = config().http_status_as_error(as_error);
        let client = trusting(roots)
            .agent(straumr_tls::UreqRouting::Proxy(proxy(scheme, &url)), config)
            .unwrap();
        let result = client.get("http://origin.test/").call();
        straumr_test_support::joined("the task", straumr_test_support::patience(), task);
        result
    };
    fn read_forwarded(stream: &mut impl Read) {
        let head = read_head(stream);
        assert!(head.starts_with("GET http://origin.test/ HTTP/1.1\r\n"));
    }
    let refuses = |listener: &TcpListener, _: &ServerConfig| {
        let mut socket = accept(listener);
        read_forwarded(&mut socket);
        socket.write_all(REFUSAL).unwrap();
    };
    assert_eq!(ask("http", false, refuses).unwrap().status(), 407);
    let error = ask("http", true, refuses).unwrap_err();
    assert!(matches!(error, Error::StatusCode(407)), "{error:?}");
    assert!(UreqFailure::of(&error).is_none());

    let error = ask("http", false, |listener, _| {
        read_forwarded(&mut accept(listener));
    });
    let closed = ask("https", false, |listener, cfg| {
        let mut proxy = secure(accept(listener), cfg).unwrap();
        read_forwarded(&mut proxy);
        proxy.close().unwrap();
    });
    for error in [error, closed].map(Result::unwrap_err) {
        assert!(
            matches!(UreqFailure::of(&error), Some(UreqFailure::Io(e))
                if e.kind() == io::ErrorKind::UnexpectedEof),
            "{error:?}"
        );
    }
    let cut = ask("https", false, |listener, cfg| {
        read_forwarded(&mut secure(accept(listener), cfg).unwrap());
    });
    let cut = cut.unwrap_err();
    assert!(was_cut(&cut), "{cut:?}");
}

/// The handshake with the server has what the proxy left of the time to connect.
#[test]
fn ureq_has_one_limit_for_the_proxy_and_the_server_behind_it() {
    measured_connect(true);
}

/// real-time: the agent owns this clock. Check which timeout it reports
/// when the tunnel opens but the origin never answers the ClientHello.
#[test]
fn ureq_connect_times_out_inside_the_tunnel() {
    let guard = DEADLINE + patience();
    let (url, roots, _, task) = peer(move |listener, _| {
        let mut socket = Peer::accept_within(listener, guard);
        read_head(&mut socket);
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        // Takes the hello and says nothing, until the client goes away.
        let mut hello = [0; 5];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello[..2], [22, 3]);
        while matches!(socket.read(&mut [0; 4096]), Ok(1..)) {}
    });
    // By its address: a name can have several, and ureq shares the time out among them. Windows
    // tries one that refuses for longer than there is.
    let url = url.replace("localhost", "127.0.0.1");
    let limited = config()
        .timeout_connect(Some(DEADLINE))
        .timeout_global(Some(guard));
    let client = trusting(roots)
        .agent(
            straumr_tls::UreqRouting::Proxy(proxy("http", &url)),
            limited,
        )
        .unwrap();
    let error = client.get("https://localhost/").call().unwrap_err();
    straumr_test_support::joined("the task", straumr_test_support::patience(), task);
    assert!(
        matches!(error, Error::Timeout(Timeout::Connect)),
        "{error:?}"
    );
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
    let client = trusting(roots)
        .agent(
            straumr_tls::UreqRouting::Proxy(proxy("http", &url)),
            config(),
        )
        .unwrap();
    let stopper = client.clone();
    let stop = thread::spawn(move || {
        waits.recv_timeout(patience()).unwrap();
        stopper.shutdown();
    });
    let error = client.get("https://localhost/").call().unwrap_err();
    straumr_test_support::joined("the stop", straumr_test_support::patience(), stop);
    straumr_test_support::joined("the task", straumr_test_support::patience(), task);
    assert!(!matches!(error, Error::Timeout(_)), "{error:?}");
}
