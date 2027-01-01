use std::{
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    thread,
    time::Instant,
};
use straumr_dial::{HttpProtocol, TlsPolicy};
use straumr_http::{self as http, Body, Method, Request};
use straumr_pki::RootCertStore;
use straumr_server::{
    BodyLimit, Response,
    tls::Acceptor,
    web::{self, App, Reply},
};
use straumr_test_host::Peer;
use straumr_test_wait::{patience, woken_within};
use straumr_tls::{TlsConnector, TlsStream, tls, tls::Connection};
use straumr_ws as ws;

mod dialling;
mod errors;
mod routes;
mod ws_proxy;
use routes::Way;
use straumr_test_host::accept_until;
static PAYLOAD: &[u8] = &[b'x'; 96 * 1024];

fn ureq_connector(roots: RootCertStore) -> TlsConnector {
    let tls = tls::ClientConfig::builder(
        tls::ClientPolicy::public(),
        tls::Trust::roots(roots).unwrap(),
    );
    TlsConnector::new(&tls.build().unwrap()).unwrap()
}

fn ureq_agent(roots: RootCertStore) -> ureq::Agent {
    let config = ureq::Agent::config_builder().timeout_global(Some(patience()));
    ureq_connector(roots)
        .agent(straumr_tls::UreqRouting::Direct, config)
        .unwrap()
}

fn app() -> App {
    let mut app = App::default();
    app.routes.add(
        straumr_http_core::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Response::text(straumr_http_core::FinalStatus::OK, "family")
        }),
    );
    app.routes.add(
        straumr_http_core::Method::POST,
        "/echo",
        BodyLimit(PAYLOAD.len() as u64),
        straumr_server::web::Handler::future(|request| async move {
            assert_eq!(request.head().content_length(), None);
            assert_eq!(
                request.head().body_size(),
                straumr_http_core::BodySize::Unmeasured
            );
            let http1 = request.stream_id().is_none();
            assert_eq!(request.http1().is_some(), http1);
            assert_eq!(
                request.head().header_str("transfer-encoding").unwrap(),
                http1.then_some("chunked")
            );
            let data = request
                .body()
                .collect(BodyLimit(PAYLOAD.len() as u64))
                .await
                .unwrap();
            Reply::reader(
                straumr_http_core::FinalStatus::OK,
                None,
                io::Cursor::new(data),
            )
        }),
    );
    app.routes.add(
        straumr_http_core::Method::POST,
        "/form",
        BodyLimit(PAYLOAD.len() as u64),
        straumr_server::web::Handler::future(|mut request| async move {
            let mut form = request.multipart(Default::default()).unwrap();
            let mut names = Vec::new();
            while let Some(part) = form.next().await.unwrap() {
                names.push((part.name.clone(), part.filename.clone()));
            }
            Response::text(straumr_http_core::FinalStatus::OK, &format!("{names:?}"))
        }),
    );
    app.routes.add(
        straumr_http_core::Method::GET,
        "/ws",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            match ws::AcceptPolicy::new().upgrade(&req.http1().unwrap(), req.info().connection.id) {
                Ok(upgrade) => {
                    let (response, state) = upgrade.into_state();
                    Reply::upgrade(response, state)
                }
                Err(refused) => refused.response().into(),
            }
        }),
    );
    app
}

struct OriginTls {
    both: Acceptor,
    http1: Acceptor,
    roots: RootCertStore,
}

fn identities() -> OriginTls {
    let identity = straumr_test_tls::server_identity!(&["localhost"]);
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let http1 = tls::ServerConfig::builder(tls::ServerPolicy::public(), identity.clone())
        .alpn(vec![b"http/1.1".to_vec()])
        .build()
        .unwrap();
    OriginTls {
        both: Acceptor::new(identity).unwrap(),
        http1: Acceptor::with_config(&http1).unwrap(),
        roots,
    }
}

fn verified_client(roots: RootCertStore) -> tls::ClientTarget {
    straumr_test_tls::localhost_client(tls::Trust::roots(roots).unwrap())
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
    let OriginTls {
        both: acceptor,
        roots,
        ..
    } = identities();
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
            up.stream
                .set_read_timeout(straumr_base::time::Timeout::After(patience()));
            up.stream
                .set_write_timeout(straumr_base::time::Timeout::After(patience()));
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

fn client_config(roots: RootCertStore, route: Option<(Way, SocketAddr)>) -> http::Config {
    let policy = TlsPolicy::with_trust(tls::Trust::roots(roots).unwrap());
    let connector = match route {
        Some((way, address)) => way.connector(policy, address),
        None => Way::Direct.connector(policy, ""),
    };
    http::Config {
        connector: straumr_base::Shared::new(connector),
        total_timeout: straumr_base::time::Timeout::After(patience()),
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
    for way in Way::ALL {
        let (address, roots, server) = blocking_origin();
        let proxy = way.tunnel(address, 1);
        let client = http::BlockingClient::try_new(client_config(
            roots,
            Some((way, proxy.as_ref().map_or(address, |p| p.0))),
        ))
        .unwrap();
        let response = client
            .send(Request::get(&url(address)).build().unwrap())
            .unwrap();
        assert_eq!(response.protocol, HttpProtocol::Http1);
        assert_eq!(response.status, 200);
        assert_eq!(response.text().unwrap(), "family");
        drop(client);
        straumr_test_wait::joined("server", patience(), server);
        if let Some((_, task)) = proxy {
            task.finish().expect("CONNECT tunnel failed");
        }
    }
}

#[test]
fn family_blocking_streaming() {
    let (address, roots, server) = blocking_origin();
    let client = http::BlockingClient::try_new(client_config(roots, None)).unwrap();
    let request = Request::builder(Method::POST, &format!("{}/echo", url(address)))
        .body(Body::reader(PAYLOAD, None))
        .build()
        .unwrap();
    let mut response = client.send(request).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.headers["transfer-encoding"], "chunked");
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().unwrap() {
        data.extend(chunk);
    }
    assert!(response.upload_complete());
    assert_eq!(data, PAYLOAD);
    straumr_test_wait::joined("server", patience(), server);
}

/// The server gives the names as they were sent, by the rules of HTML, and none of them is more
/// than a name.
#[test]
fn family_form_names() {
    let (address, roots, server) = blocking_origin();
    let client = http::BlockingClient::try_new(client_config(roots, None)).unwrap();
    let form = http::Multipart::new()
        .text("a\"; filename=\"b", "1")
        .part("a\\", Some("C:\\b\\"), "text/plain", Body::bytes("2"))
        .part("a\nb", Some("%22\r\n"), "text/plain", Body::bytes("3"));
    let request = Request::builder(Method::POST, &format!("{}/form", url(address)))
        .build()
        .unwrap();
    let response = client
        .send(request.into_builder().multipart(form).build().unwrap())
        .unwrap();
    let names = [
        ("a%22; filename=%22b", None),
        ("a\\", Some("C:\\b\\")),
        ("a%0D%0Ab", Some("%22%0D%0A")),
    ];
    assert_eq!(response.text().unwrap(), format!("{names:?}"));
    straumr_test_wait::joined("server", patience(), server);
}

#[test]
fn family_blocking_websocket_tls() {
    let (address, roots, server) = blocking_origin();
    let socket = Peer::connect(address, patience()).into_timed();
    let stream =
        TlsStream::new(socket, Connection::client(&verified_client(roots)).unwrap()).unwrap();
    let mut ws = ws::blocking::connect(
        stream,
        straumr_ws::Destination::new(&format!("localhost:{}", address.port()), "/ws").unwrap(),
    )
    .unwrap();
    ws.send_text("family").unwrap();
    assert_eq!(ws.read().unwrap().as_text(), Some("family"));
    straumr_test_wait::joined("server", patience(), server);
}

#[test]
fn family_ureq_tls() {
    let (address, roots, server) = blocking_origin();
    let agent = ureq_agent(roots);
    let mut response = agent.get(url(address)).call().unwrap();
    assert_eq!(response.body_mut().read_to_string().unwrap(), "family");
    straumr_test_wait::joined("server", patience(), server);
}

/// The resolver sends the connection to an ephemeral listener. The TLS observer
/// must still see the HTTPS origin port that HTTP uses for a URL without one.
#[test]
fn https_default_port_matches_tls_handshake() {
    use std::sync::{Arc, OnceLock};
    use ureq::unversioned::{
        resolver::{ResolvedSocketAddrs, Resolver},
        transport::{Connector, NextTimeout, TcpConnector},
    };

    #[derive(Debug)]
    struct Local(SocketAddr);
    impl Resolver for Local {
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            _: &ureq::config::Config,
            _: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            assert_eq!(uri.host(), Some("localhost"));
            assert_eq!(uri.port_u16(), None);
            let mut addresses = self.empty();
            addresses.push(self.0);
            Ok(addresses)
        }
    }

    let (address, roots, server) = blocking_origin();
    let port = Arc::new(OnceLock::new());
    let observed = Arc::clone(&port);
    let tls = ureq_connector(roots).on_handshake(move |secured| {
        observed.set(secured.port).unwrap();
    });
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(patience()))
        .build();
    let agent = ureq::Agent::with_parts(
        config,
        ().chain(TcpConnector::default()).chain(tls),
        Local(address),
    );
    let mut response = agent.get("https://localhost/").call().unwrap();
    assert_eq!(response.body_mut().read_to_string().unwrap(), "family");
    straumr_test_wait::joined("server", patience(), server);
    let expected = straumr_http_core::Scheme::Https.transport().default_port();
    assert_eq!(expected, 443);
    assert_eq!(port.get(), Some(&expected));
}

mod asynchronous {
    use super::*;
    use tokio::{
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };

    async fn origin(protocol: HttpProtocol) -> (SocketAddr, RootCertStore, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let OriginTls { both, http1, roots } = identities();
        let acceptor = if protocol == HttpProtocol::Http2 {
            both
        } else {
            http1
        };
        let task = tokio::spawn(async move {
            woken_within(patience(), async {
                let socket = listener.accept().await.unwrap().0;
                let opening = web::runtime::Opening::new(server_config());
                let opened = opening.accept_tls(&acceptor, socket).await.unwrap();
                if let Some((up, state)) = web::runtime::serve_connection(
                    opened,
                    &app(),
                    web::ContextInfo::default(),
                    Default::default(),
                )
                .await
                .unwrap()
                {
                    let mut socket = ws::tokio::WebSocket::from_upgraded(
                        up.stream,
                        &up.leftover,
                        ws::Upgrade::recover(state).unwrap(),
                    )
                    .unwrap();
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
        for (way, protocol) in Way::ALL.into_iter().flat_map(|way| {
            [HttpProtocol::Http1, HttpProtocol::Http2].map(|protocol| (way, protocol))
        }) {
            let (address, roots, server) = origin(protocol).await;
            let proxy = way.tunnel(address, 1);
            let client = http::Client::try_tokio(newer(client_config(
                roots,
                Some((way, proxy.as_ref().map_or(address, |p| p.0))),
            )))
            .unwrap();
            let response = client
                .send(Request::get(&url(address)).build().unwrap())
                .await
                .unwrap();
            assert_eq!(response.protocol, protocol);
            assert_eq!(response.status, 200);
            assert_eq!(response.text().await.unwrap(), "family");
            drop(client);
            server.await.unwrap();
            if let Some((_, task)) = proxy {
                task.finish().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn family_streaming() {
        for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
            let (address, roots, server) = origin(protocol).await;
            let client = http::Client::try_tokio(newer(client_config(roots, None))).unwrap();
            let request = Request::builder(Method::POST, &format!("{}/echo", url(address)))
                .body(Body::tokio(PAYLOAD, None))
                .build()
                .unwrap();
            let mut response = client.send(request).await.unwrap();
            assert_eq!(
                (response.status.as_u16(), response.protocol),
                (200, protocol)
            );
            let chunked = response.headers.contains_key("transfer-encoding");
            assert_eq!(chunked, protocol == HttpProtocol::Http1);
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
        let (address, roots, server) = origin(HttpProtocol::Http1).await;
        woken_within(patience(), async {
            let socket = TcpStream::connect(address).await.unwrap();
            let stream =
                TlsStream::new_async(socket, Connection::client(&verified_client(roots)).unwrap())
                    .await
                    .unwrap();
            let mut ws = ws::tokio::connect(
                stream,
                straumr_ws::Destination::new(&format!("localhost:{}", address.port()), "/ws")
                    .unwrap(),
            )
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
            let OriginTls {
                both: acceptor,
                roots,
                ..
            } = identities();
            let (shutdown, stopped) = tokio::sync::oneshot::channel();
            let mut app = app();
            let method = straumr_http_core::Method::GET;
            app.routes.add(
                method,
                "/echo",
                BodyLimit(0),
                straumr_server::web::Handler::future(|req| async move {
                    let accepted = ws::AcceptPolicy::new()
                        .upgrade(&req.http1().unwrap(), req.info().connection.id);
                    let (response, connection) = accepted.unwrap().into_parts();
                    Reply::takeover_tokio(response, |up| async move {
                        let tls = up.info.tls.as_ref().expect("TLS upgrade metadata");
                        assert_eq!(tls.server_name.as_deref(), Some("localhost"));
                        let mut socket = ws::tokio::WebSocket::from_upgraded(
                            up.stream,
                            &up.leftover,
                            connection,
                        )
                        .unwrap();
                        let message = socket.recv().await.unwrap().map_err(io::Error::other)?;
                        socket.send(message).await.map_err(io::Error::other)?;
                        socket.finish().await.map_err(io::Error::other)
                    })
                }),
            );
            let mut server = web::runtime::Server::new(app);
            server.config = server_config();
            let stop = async { stopped.await.unwrap() };
            let task = tokio::spawn(server.tls(listener, acceptor, stop));

            let client =
                http::Client::try_tokio(newer(client_config(roots.clone(), None))).unwrap();
            let response = client
                .send(Request::get(&url(address)).build().unwrap())
                .await
                .unwrap();
            assert_eq!(
                (response.status.as_u16(), response.protocol),
                (200, HttpProtocol::Http2)
            );
            assert_eq!(response.text().await.unwrap(), "family");

            let socket = TcpStream::connect(address).await.unwrap();
            let connection = Connection::client(&verified_client(roots)).unwrap();
            let stream = TlsStream::new_async(socket, connection).await.unwrap();
            let mut socket = ws::tokio::connect(
                stream,
                straumr_ws::Destination::new(&format!("localhost:{}", address.port()), "/echo")
                    .unwrap(),
            )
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
        let (address, roots, server) = origin(HttpProtocol::Http1).await;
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
        let request = straumr_test_host::read_head(&mut socket);
        socket.write_all(&reply(&request)).unwrap();
    });
    (addr, peer)
}

#[test]
fn client_consumes_server_framing() {
    use straumr_http_core::{
        FinalStatus,
        h1::{BodyPlan, ServerConn, ServerEvent},
    };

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
            let response = straumr_http_core::Head::new(FinalStatus::OK);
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
            total_timeout: straumr_base::time::Timeout::After(patience()),
            ..http::Config::default()
        })
        .unwrap();
        let response = client
            .send(
                Request::builder(method, &format!("http://{addr}/"))
                    .build()
                    .unwrap(),
            )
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
        straumr_test_wait::joined("peer", patience(), peer);
    }
}

/// Many at once over the one connection that a pool needs, on the server
/// without a runtime. It stops while the client is still there to answer it.
#[test]
fn family_http2_without_a_runtime() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let OriginTls {
        both: acceptor,
        roots,
        ..
    } = identities();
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
                    Request::get(&url).build().unwrap()
                } else {
                    Request::builder(Method::POST, &format!("{url}/echo"))
                        .body(Body::tokio(PAYLOAD, None))
                        .build()
                        .unwrap()
                };
                let response = client.send(request).await.unwrap();
                assert_eq!(response.protocol, HttpProtocol::Http2);
                let want = if n % 2 == 0 { b"family" } else { PAYLOAD };
                assert_eq!(response.bytes().await.unwrap(), want);
            })
        });
        for asked in asked.collect::<Vec<_>>() {
            asked.await.unwrap();
        }
        // A client that nobody polls would keep the server until its `write_timeout`.
        stop.shutdown();
        let left = tokio::task::spawn_blocking(move || {
            straumr_test_wait::joined("task", patience(), task)
        });
        assert_eq!(left.await.unwrap().survivors(), 0);
        drop(client);
    });
}
