use std::{
    io::{self, BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener},
    sync::Arc,
    thread,
    time::Instant,
};
use straumr_http::{self as http, Body, Method, Protocol, Request, TlsPolicy};
use straumr_proxy::{HttpConnector, ProxyConfig, ProxyConnector, Resolver};
use straumr_server::{
    BodyLimit, Response,
    tls::{Acceptor, Identity},
    web::{self, App, Reply},
};
use straumr_test_support::{Peer, patience, woken_within};
use straumr_tls::{
    TlsConnector, TlsStream,
    tls::{self, Connection, RootCertStore},
};
use straumr_ws as ws;

mod common;
use common::{accept_until, tunnel};
static PAYLOAD: &[u8] = &[b'x'; 96 * 1024];

fn ureq_agent(roots: RootCertStore) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(patience()))
        .build();
    let tls = tls::ClientConfig::builder(
        tls::ClientPolicy::public(),
        tls::Trust::roots(roots).unwrap(),
    );
    let tls = TlsConnector::new(&tls.build().unwrap()).unwrap();
    tls.agent(config)
}

fn app() -> App {
    let mut app = App::default();
    app.route(
        straumr_http_core::Method::GET,
        "/",
        BodyLimit(0),
        |_| async { Response::text(straumr_http_core::FinalStatus::OK, "family") },
    );
    app.route(
        straumr_http_core::Method::POST,
        "/echo",
        BodyLimit(PAYLOAD.len() as u64),
        |request| async move {
            assert_eq!(request.head.view().content_length(), None);
            assert_eq!(
                request.head.view().header_str("transfer-encoding").unwrap(),
                Some("chunked")
            );
            let data = request
                .body
                .collect(BodyLimit(PAYLOAD.len() as u64))
                .await
                .unwrap();
            Reply::reader(
                Response::new(straumr_http_core::FinalStatus::OK),
                None,
                io::Cursor::new(data),
            )
        },
    );
    app.route(
        straumr_http_core::Method::GET,
        "/ws",
        BodyLimit(0),
        |req| async move {
            match ws::AcceptPolicy::new()
                .upgrade(&req.head.view(), core::num::NonZeroU64::new(req.info.id))
            {
                Ok(upgrade) => {
                    let (response, state) = upgrade.into_state();
                    Reply::upgrade(response, state)
                }
                Err(refused) => refused.response().into(),
            }
        },
    );
    app
}

fn identity() -> (Acceptor, RootCertStore) {
    let (acceptor, _, roots) = identities();
    (acceptor, roots)
}
/// For both versions of HTTP, for the first alone, and what a client trusts.
fn identities() -> (Acceptor, Acceptor, RootCertStore) {
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let http1 = tls::ServerConfig::builder(tls::ServerPolicy::public(), identity.clone())
        .alpn(vec![b"http/1.1".to_vec()])
        .build()
        .unwrap();
    (
        Acceptor::new(identity).unwrap(),
        Acceptor::with_config(&http1).unwrap(),
        roots,
    )
}

fn client_tls(roots: RootCertStore) -> tls::ClientConfig {
    tls::ClientConfig::builder(
        tls::ClientPolicy::public(),
        tls::Trust::roots(roots).unwrap(),
    )
    .server_name("localhost")
    .build()
    .unwrap()
}

fn server_config() -> web::Config {
    web::Config {
        exchange: straumr_server::ExchangeConfig {
            keep_alive: false,
            ..straumr_server::ExchangeConfig::streaming()
        },
        ..web::Config::default()
    }
}

fn blocking_origin() -> (SocketAddr, RootCertStore, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (acceptor, roots) = identity();
    let task = thread::spawn(move || {
        let socket = accept_until(&listener, Instant::now() + patience()).unwrap();
        let stream = acceptor.accept(socket, patience()).unwrap();
        if let Some((mut up, state)) = web::serve_connection(
            stream,
            &app(),
            server_config(),
            web::ContextInfo::default(),
            Default::default(),
        )
        .unwrap()
        {
            up.stream.set_read_timeout(patience());
            up.stream.set_write_timeout(patience());
            let mut socket = ws::blocking::WebSocket::from_upgraded(
                up.stream,
                &up.leftover,
                ws::Upgrade::recover(state).unwrap(),
            );
            let message = socket.read().unwrap();
            socket.send(&message).unwrap();
        }
    });
    (address, roots, task)
}

fn client_config(roots: RootCertStore, proxy: Option<SocketAddr>) -> http::Config {
    let policy = TlsPolicy::with_trust(tls::Trust::roots(roots).unwrap());
    let connector: Arc<dyn http::Connector> = if let Some(address) = proxy {
        let resolver = Resolver::explicit(&ProxyConfig {
            all: format!("http://{address}").into(),
            ..ProxyConfig::default()
        })
        .unwrap();
        Arc::new(HttpConnector::new(
            ProxyConnector::new(resolver).with_origin_tls(policy),
        ))
    } else {
        Arc::new(http::Direct(policy))
    };
    http::Config {
        connector,
        total_timeout: patience(),
        ..http::Config::default()
    }
}

/// The same for a client that would rather have HTTP/2.
fn newer(config: http::Config) -> http::Config {
    http::Config {
        protocol: http::ProtocolPolicy::NegotiateHttp2OverTls,
        ..config
    }
}

fn url(address: SocketAddr) -> String {
    format!("https://localhost:{}", address.port())
}

#[test]
fn family_blocking_http1_and_connect() {
    for through_proxy in [false, true] {
        let (address, roots, server) = blocking_origin();
        let proxy = through_proxy.then(|| tunnel(address, 1));
        let client =
            http::BlockingClient::try_new(client_config(roots, proxy.as_ref().map(|p| p.0)))
                .unwrap();
        let response = client.send(Request::get(&url(address)).unwrap()).unwrap();
        assert_eq!(response.protocol, Protocol::Http1);
        assert_eq!(response.status, 200);
        assert_eq!(response.text().unwrap(), "family");
        drop(client);
        server.join().unwrap();
        if let Some((_, task)) = proxy {
            task.join().unwrap().expect("CONNECT tunnel failed");
        }
    }
}

#[test]
fn family_blocking_streaming() {
    let (address, roots, server) = blocking_origin();
    let client = http::BlockingClient::try_new(client_config(roots, None)).unwrap();
    let request = Request::new(Method::POST, &format!("{}/echo", url(address)))
        .unwrap()
        .body(Body::reader(PAYLOAD, None));
    let mut response = client.send(request).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.headers["transfer-encoding"], "chunked");
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().unwrap() {
        data.extend(chunk);
    }
    assert!(response.upload_complete());
    assert_eq!(data, PAYLOAD);
    server.join().unwrap();
}

#[test]
fn family_blocking_websocket_tls() {
    let (address, roots, server) = blocking_origin();
    let socket = Peer::connect(address, patience()).into_timed();
    let stream = TlsStream::new(socket, Connection::client(&client_tls(roots)).unwrap()).unwrap();
    let mut ws =
        ws::blocking::connect(stream, &format!("localhost:{}", address.port()), "/ws").unwrap();
    ws.send_text("family").unwrap();
    assert_eq!(ws.read().unwrap().as_text(), Some("family"));
    server.join().unwrap();
}

#[test]
fn family_ureq_tls() {
    let (address, roots, server) = blocking_origin();
    let agent = ureq_agent(roots);
    let mut response = agent.get(url(address)).call().unwrap();
    assert_eq!(response.body_mut().read_to_string().unwrap(), "family");
    server.join().unwrap();
}

mod asynchronous {
    use super::*;
    use tokio::{
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };

    async fn origin(protocol: Protocol) -> (SocketAddr, RootCertStore, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (both, http1, roots) = identities();
        let acceptor = if protocol == Protocol::Http2 {
            both
        } else {
            http1
        };
        let task = tokio::spawn(async move {
            woken_within(patience(), async {
                let socket = listener.accept().await.unwrap().0;
                let (stream, tls) = acceptor.accept_http2(socket).await.unwrap();
                let info = web::ContextInfo {
                    tls: Some(tls),
                    ..web::ContextInfo::default()
                };
                if let Some((up, state)) = web::runtime::serve_connection(
                    stream,
                    &app(),
                    server_config(),
                    info,
                    Default::default(),
                )
                .await
                .unwrap()
                {
                    let mut socket = ws::tokio::WebSocket::from_upgraded(
                        up.stream,
                        &up.leftover,
                        ws::Upgrade::recover(state).unwrap(),
                    );
                    let message = socket.recv().await.unwrap().unwrap();
                    socket.send(message).await.unwrap();
                }
            })
            .await
            .unwrap();
        });
        (address, roots, task)
    }

    #[tokio::test]
    async fn family_versions_and_connect() {
        for (through_proxy, protocol) in [
            (false, Protocol::Http1),
            (true, Protocol::Http1),
            (false, Protocol::Http2),
            (true, Protocol::Http2),
        ] {
            let (address, roots, server) = origin(protocol).await;
            let proxy = through_proxy.then(|| tunnel(address, 1));
            let client =
                http::Client::try_tokio(newer(client_config(roots, proxy.as_ref().map(|p| p.0))))
                    .unwrap();
            let response = client
                .send(Request::get(&url(address)).unwrap())
                .await
                .unwrap();
            assert_eq!(response.protocol, protocol);
            assert_eq!(response.status, 200);
            assert_eq!(response.text().await.unwrap(), "family");
            drop(client);
            server.await.unwrap();
            if let Some((_, task)) = proxy {
                task.join().unwrap().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn family_streaming() {
        for protocol in [Protocol::Http1, Protocol::Http2] {
            let (address, roots, server) = origin(protocol).await;
            let client = http::Client::try_tokio(newer(client_config(roots, None))).unwrap();
            let request = Request::new(Method::POST, &format!("{}/echo", url(address)))
                .unwrap()
                .body(Body::tokio(PAYLOAD, None));
            let mut response = client.send(request).await.unwrap();
            assert_eq!(
                (response.status.as_u16(), response.protocol),
                (200, protocol)
            );
            let chunked = response.headers.contains_key("transfer-encoding");
            assert_eq!(chunked, protocol == Protocol::Http1);
            let mut data = Vec::new();
            while let Some(chunk) = response.chunk().await.unwrap() {
                data.extend(chunk);
            }
            assert!(response.upload_complete());
            assert_eq!(data, PAYLOAD);
            drop(client);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn family_websocket_tls() {
        let (address, roots, server) = origin(Protocol::Http1).await;
        woken_within(patience(), async {
            let socket = TcpStream::connect(address).await.unwrap();
            let stream =
                TlsStream::new_async(socket, Connection::client(&client_tls(roots)).unwrap())
                    .await
                    .unwrap();
            let mut ws =
                ws::tokio::connect(stream, &format!("localhost:{}", address.port()), "/ws")
                    .await
                    .unwrap();
            ws.send("family").await.unwrap();
            assert_eq!(ws.recv().await.unwrap().unwrap().as_text(), Some("family"));
        })
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn family_https_listener_with_websocket_route() {
        woken_within(patience(), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (acceptor, roots) = identity();
            let (shutdown, stopped) = tokio::sync::oneshot::channel();
            let mut app = app();
            let method = straumr_http_core::Method::GET;
            app.route(method, "/echo", BodyLimit(0), |req| async move {
                let accepted = ws::AcceptPolicy::new()
                    .upgrade(&req.head.view(), core::num::NonZeroU64::new(req.info.id));
                let (response, connection) = accepted.unwrap().into_parts();
                Reply::takeover_tokio(response, |up| async move {
                    let tls = up.info.tls.as_ref().expect("TLS upgrade metadata");
                    assert_eq!(tls.server_name.as_deref(), Some("localhost"));
                    let mut socket =
                        ws::tokio::WebSocket::from_upgraded(up.stream, &up.leftover, connection);
                    let message = socket.recv().await.unwrap().map_err(io::Error::other)?;
                    socket.send(message).await.map_err(io::Error::other)?;
                    socket.finish().await.map_err(io::Error::other)
                })
            });
            let mut server = web::runtime::Server::new(app);
            server.config = server_config();
            let stop = async { stopped.await.unwrap() };
            let task = tokio::spawn(server.tls(listener, acceptor, stop));

            let client =
                http::Client::try_tokio(newer(client_config(roots.clone(), None))).unwrap();
            let response = client
                .send(Request::get(&url(address)).unwrap())
                .await
                .unwrap();
            assert_eq!(
                (response.status.as_u16(), response.protocol),
                (200, Protocol::Http2)
            );
            assert_eq!(response.text().await.unwrap(), "family");

            let socket = TcpStream::connect(address).await.unwrap();
            let connection = Connection::client(&client_tls(roots)).unwrap();
            let stream = TlsStream::new_async(socket, connection).await.unwrap();
            let mut socket =
                ws::tokio::connect(stream, &format!("localhost:{}", address.port()), "/echo")
                    .await
                    .unwrap();
            socket.send("secure echo").await.unwrap();
            assert_eq!(
                socket.recv().await.unwrap().unwrap().as_text(),
                Some("secure echo")
            );
            socket.finish().await.unwrap();
            shutdown.send(()).unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn family_ureq_to_tokio_server() {
        let (address, roots, server) = origin(Protocol::Http1).await;
        tokio::task::spawn_blocking(move || {
            let agent = ureq_agent(roots);
            let mut response = agent.get(url(address)).call().unwrap();
            assert_eq!(response.body_mut().read_to_string().unwrap(), "family");
        })
        .await
        .unwrap();
        server.await.unwrap();
    }
}

#[test]
fn websocket_request_corpus_agrees_at_the_http_handoff() {
    use straumr_http_core::{
        FieldSpan, Limits, Parsed, ServerConn, ServerEvent, parse_request_head,
    };
    use ws::{AcceptPolicy, ServerHandshake};

    for (line, extra, valid_http, valid_ws) in [
        ("GET /a%20b?x=%2F HTTP/1.1", "", true, true),
        ("GET / HTTP/1.1", "Content-Length: 00\r\n", true, true),
        ("GET / HTTP/1.1", "Content-Length: 01\r\n", true, false),
        (
            "GET / HTTP/1.1",
            "Transfer-Encoding: chunked\r\n",
            true,
            false,
        ),
        (
            "GET / HTTP/1.1",
            "Content-Length: 0\r\nContent-Length: 00\r\n",
            false,
            false,
        ),
        (
            "GET / HTTP/1.1",
            "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
            false,
            false,
        ),
        ("GET / HTTP/1.1", "Host: x\r\n", false, false),
        ("GET / HTTP/1.1", "Host : x\r\n", false, false),
        ("GET / HTTP/1.1", "Sec-WebSocket-Key : x\r\n", false, false),
        ("GET / HTTP/1.1", "Sec-WebSocket-Key: x\r\n", true, false),
        ("GET /a%zz HTTP/1.1", "", false, false),
        ("GET /[x] HTTP/1.1", "", false, false),
        ("GET //other/x HTTP/1.1", "", true, false),
        ("GET http://other/x HTTP/1.1", "", true, false),
        ("GET / HTTP/1.0", "", true, false),
        ("GET / HTTP/1.2", "", true, false),
        ("\r\nGET / HTTP/1.1", "", true, true),
        ("\r\n\r\nGET / HTTP/1.1", "", true, true),
        ("\nGET / HTTP/1.1", "", false, false),
        ("\r\rGET / HTTP/1.1", "", false, false),
        ("\r\n GET / HTTP/1.1", "", false, false),
    ] {
        let text = format!(
            "{line}\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
        );
        let wire = text.as_bytes();
        let standalone = ServerHandshake::from_head(wire);
        assert_eq!(matches!(standalone, Ok(Some(_))), valid_ws, "{text:?}");
        let mut fields = [FieldSpan::default(); 8];
        let stateless = parse_request_head(wire, &Limits::new(), &mut fields);
        let mut server = ServerConn::new();
        assert_eq!(server.feed(wire), wire.len());
        let event = server.poll();
        match (stateless, event) {
            (Ok(Parsed::Complete { head, len }), Ok(ServerEvent::Request(request))) => {
                assert!(valid_http, "{text:?}");
                assert_eq!(len, wire.len());
                assert_eq!(head.view().framing(), request.framing());
                for view in [head.view(), request] {
                    assert_eq!(
                        AcceptPolicy::new().upgrade(&view, None).is_ok(),
                        valid_ws,
                        "{text:?}"
                    );
                    assert_eq!(
                        ServerHandshake::from_http(&view).map(|h| Some((h, len))),
                        standalone,
                        "{text:?}"
                    );
                }
            }
            (Err(a), Err(b)) => {
                assert!(!valid_http, "{text:?}");
                assert_eq!(a, straumr_http_core::ParseError::Peer(b));
                assert!(standalone.is_err());
            }
            other => panic!("{text:?} {other:?}"),
        }
    }
}

/// An empty line that a client sent after its last request is not part of the
/// opening that follows, however the bytes arrive.
#[test]
fn websocket_opens_behind_a_request_with_a_stray_empty_line() {
    use straumr_http_core::{FinalStatus, ServerConn, ServerEvent};

    let first = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nab\r\n";
    let opening = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let wire = [first, opening].concat();
    for cut in 0..=wire.len() {
        let mut server = ServerConn::new();
        let mut pieces = [&wire[..cut], &wire[cut..]].into_iter();
        let mut accepted = None;
        while accepted.is_none() {
            match server.poll().unwrap() {
                ServerEvent::NeedInput => {
                    let piece = pieces.next().expect("the opening is complete");
                    assert_eq!(server.feed(piece.as_bytes()), piece.len());
                }
                ServerEvent::Request(head) if head.path() == "/ws" => {
                    assert_eq!(head.raw().bytes(), opening.as_bytes());
                    accepted = Some(ws::AcceptPolicy::new().upgrade(&head, None).is_ok());
                }
                ServerEvent::RequestEnd => {
                    let answer = Response::new(FinalStatus::NO_CONTENT);
                    server.respond(&answer, &mut Vec::new()).unwrap();
                }
                ServerEvent::Request(_) | ServerEvent::Body(_) => {}
                other => panic!("cut {cut}: {other:?}"),
            }
        }
        assert_eq!(accepted, Some(true), "cut {cut}");
    }
}

#[test]
fn websocket_response_corpus_matches_http_client_heads() {
    use straumr_http_core::{
        ClientConn, ClientEvent, FieldSpan, Limits, Parsed, Request as HttpRequest,
        parse_response_head,
    };

    use straumr_proxy::{Error, Handshake, Proxy, ProxyViolation, Step, Target};

    let proxy = Proxy::parse("http://proxy.example:8080").unwrap();
    let target = Target::new("https", "example.com", 443).unwrap();
    let handshake = ws::ClientHandshake::with_nonce(*b"the sample nonce");
    for (line, extra, valid_http, valid_ws) in [
        ("HTTP/1.1 101", "", true, true),
        ("HTTP/1.1 101 Switch", "", true, true),
        (
            "HTTP/1.1 101",
            "Transfer-Encoding: chunked\r\n",
            false,
            false,
        ),
        ("HTTP/1.1 101", "Sec-WebSocket-Accept : x\r\n", false, false),
        ("HTTP/1.1 101", "Sec-WebSocket-Accept: x\r\n", true, false),
        ("HTTP/1.2 101", "", true, false),
        ("HTTP/1.0 101", "", true, false),
        ("HTTP/1.1 999 ", "", false, false),
        ("HTTP/1.1 099 ", "", false, false),
    ] {
        let text = format!(
            "{line}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n{extra}\r\n"
        );
        let wire = text.as_bytes();
        // A CONNECT client distinguishes a syntactically valid but
        // unsolicited 101 from a malformed response to the same request.
        let mut tunnel = Handshake::new(&proxy, &target).unwrap();
        let Step::Send(request) = tunnel.step() else {
            panic!()
        };
        let n = request.len();
        tunnel.sent(n);
        tunnel.flushed();
        let error = wire
            .iter()
            .try_for_each(|byte| tunnel.received(std::slice::from_ref(byte)))
            .unwrap_err();
        use std::error::Error as _;
        use straumr_http_core::PeerError;
        let expected = if valid_http {
            PeerError::UnexpectedUpgrade
        } else if extra.starts_with("Transfer-Encoding") {
            PeerError::InvalidTransferEncoding
        } else if extra.starts_with("Sec-WebSocket-Accept ") {
            PeerError::WhitespaceBeforeColon
        } else {
            PeerError::InvalidStatus
        };
        assert!(
            matches!(error,Error::Protocol(ProxyViolation::HttpResponse(why)) if why==expected),
            "{text:?}: {error:?}"
        );
        assert_eq!(
            error.source().unwrap().downcast_ref::<PeerError>(),
            Some(&expected)
        );
        let standalone = handshake.verify_head(wire);
        assert_eq!(
            matches!(
                standalone,
                Ok(Some((ws::OpeningResponse::Opened { .. }, _)))
            ),
            valid_ws,
            "{text:?}"
        );
        let mut fields = [FieldSpan::default(); 8];
        let result = parse_response_head(
            wire,
            &Limits::new(),
            straumr_http_core::Method::GET,
            &mut fields,
        );
        let mut client = ClientConn::new();
        let request = HttpRequest::get("/")
            .header("host", "x")
            .upgrade("websocket");
        client.send_request(&request, &mut Vec::new()).unwrap();
        assert_eq!(client.feed(wire), wire.len());
        match (result, client.poll()) {
            (Ok(Parsed::Complete { head, len }), Ok(ClientEvent::Response(response))) => {
                assert!(valid_http, "{text:?}");
                assert_eq!(len, wire.len());
                for view in [head.view(), response] {
                    assert_eq!(
                        handshake
                            .verify_http(&view)
                            .map(|answer| answer.map(|a| (a, len))),
                        standalone,
                        "{text:?}"
                    );
                }
            }
            (Err(a), Err(b)) => {
                assert!(!valid_http, "{text:?}");
                assert_eq!(a, straumr_http_core::ParseError::Peer(b));
                assert!(standalone.is_err());
            }
            other => panic!("{text:?} {other:?}"),
        }
    }
}

/// A single exchange on loopback. Give the fixture the actual request head
/// and close after its response, including for close-delimited streams.
fn reply_once(
    reply: impl FnOnce(&str) -> Vec<u8> + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let socket = accept_until(&listener, Instant::now() + patience()).unwrap();
        let mut socket = Peer::new(socket, patience());
        let mut input = BufReader::new(&mut socket);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            assert_ne!(input.read_line(&mut request).unwrap(), 0);
        }
        socket.write_all(&reply(&request)).unwrap();
    });
    (addr, peer)
}

#[test]
fn client_consumes_server_framing() {
    use straumr_http_core::{BodyPlan, FinalStatus, ServerConn, ServerEvent};

    for (method, legacy) in [
        (Method::GET, false),
        (Method::GET, true),
        (Method::HEAD, false),
    ] {
        let head = method == Method::HEAD;
        let (addr, peer) = reply_once(move |request| {
            // Model an intermediary speaking HTTP/1.0 upstream. The server
            // must choose close delimitation for a stream of unknown length.
            let request = if legacy {
                request.replacen("HTTP/1.1", "HTTP/1.0", 1)
            } else {
                request.to_owned()
            };
            let mut server = ServerConn::new();
            assert_eq!(server.feed(request.as_bytes()), request.len());
            assert!(matches!(server.poll().unwrap(), ServerEvent::Request(_)));
            assert!(matches!(server.poll().unwrap(), ServerEvent::RequestEnd));
            let mut bytes = Vec::new();
            let response = Response::new(FinalStatus::OK);
            if head {
                assert_eq!(
                    server.respond(&response.content_length(7), &mut bytes),
                    Ok(BodyPlan::None)
                );
            } else {
                let BodyPlan::Stream(token) =
                    server.respond(&response.chunked(), &mut bytes).unwrap()
                else {
                    panic!("stream expected")
                };
                server.send_body(token, b"payload", &mut bytes).unwrap();
                server
                    .end_body_with_trailers(token, &[("x-check", b"done")], &mut bytes)
                    .unwrap();
                assert_eq!(bytes.ends_with(b"0\r\nx-check: done\r\n\r\n"), !legacy);
            }
            bytes
        });
        let client = http::BlockingClient::try_new(http::Config {
            total_timeout: patience(),
            ..http::Config::default()
        })
        .unwrap();
        let response = client
            .send(Request::new(method, &format!("http://{addr}/")).unwrap())
            .unwrap();
        assert_eq!(response.status, http::StatusCode::OK);
        if head {
            assert_eq!(response.headers["content-length"], "7");
            assert!(response.bytes().unwrap().is_empty());
        } else {
            assert!(!response.headers.contains_key("content-length"));
            if legacy {
                assert_eq!(response.headers["connection"], "close");
                assert!(!response.headers.contains_key("transfer-encoding"));
            } else {
                assert_eq!(response.headers["transfer-encoding"], "chunked");
                assert!(!response.headers.contains_key("x-check"));
            }
            assert_eq!(response.bytes().unwrap(), b"payload");
        }
        peer.join().unwrap();
    }
}

#[test]
fn connect_refusals_reach_the_client_with_the_proxy_cause() {
    use http::{ErrorKind, StatusCode};
    use std::error::Error as _;
    for (status, kind) in [
        (407, ErrorKind::ProxyAuthenticationRequired),
        (403, ErrorKind::ProxyRefused(StatusCode::FORBIDDEN)),
    ] {
        let (addr, peer) = reply_once(move |request| {
            assert!(request.starts_with("CONNECT example.invalid:443 HTTP/1.1\r\n"));
            format!("HTTP/1.1 {status} Refused\r\nProxy-Authenticate: Basic realm=test\r\nContent-Length: 0\r\n\r\n").into_bytes()
        });
        let client =
            http::BlockingClient::try_new(client_config(identity().1, Some(addr))).unwrap();
        let error = client
            .send(Request::get("https://example.invalid/").unwrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), kind);
        let source = error
            .source()
            .unwrap()
            .downcast_ref::<straumr_proxy::ConnectError>()
            .unwrap();
        match source.error() {
            straumr_proxy::Error::AuthenticationRequired => assert_eq!(status, 407),
            straumr_proxy::Error::Refused { status: code } => assert_eq!(code.as_u16(), status),
            other => panic!("unexpected proxy cause {other:?}"),
        }
        peer.join().unwrap();
    }
}

/// Many at once over the one connection that a pool needs, on the server
/// without a runtime. It stops while the client is still there to answer it.
#[test]
fn family_http2_without_a_runtime() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (acceptor, roots) = identity();
    let server = web::blocking::Server::new(app()).tls(listener, acceptor);
    let stop = server.shutdown_handle();
    let task = thread::spawn(move || server.serve().unwrap());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let client = http::Client::try_tokio(newer(client_config(roots, None))).unwrap();
        let asked = (0..20).map(|n| {
            let (client, url) = (client.clone(), url(address));
            tokio::spawn(async move {
                let request = if n % 2 == 0 {
                    Request::get(&url).unwrap()
                } else {
                    Request::new(Method::POST, &format!("{url}/echo"))
                        .unwrap()
                        .body(Body::tokio(PAYLOAD, None))
                };
                let response = client.send(request).await.unwrap();
                assert_eq!(response.protocol, Protocol::Http2);
                let want = if n % 2 == 0 { b"family" } else { PAYLOAD };
                assert_eq!(response.bytes().await.unwrap(), want);
            })
        });
        for asked in asked.collect::<Vec<_>>() {
            asked.await.unwrap();
        }
        // A client that nobody polls would keep the server until its `write_timeout`.
        stop.shutdown();
        let left = tokio::task::spawn_blocking(move || task.join().unwrap());
        assert_eq!(left.await.unwrap(), 0);
        drop(client);
    });
}
