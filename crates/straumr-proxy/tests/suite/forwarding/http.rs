#![cfg(feature = "http-connector")]
use crate::http::*;

#[test]
fn forward_absolute_form_and_redirect_isolation() {
    use std::io::Write;
    let (origin, seen) = http_origin();
    let origin = origin.address();
    let log = Log::default();
    let requests = std::sync::Arc::<_>::clone(&log);
    let proxy = serve(move |mut s| {
        requests.lock().unwrap().push(head_so_far(&mut s));
        write!(
            s,
            "HTTP/1.1 302 Found\r\nLocation: http://{origin}/target\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
    });
    let proxy = proxy.address();
    let resolver = Resolver::explicit(&ProxyConfig {
        all: format!("http://u:p@{proxy}").into(),
        no_proxy: "127.0.0.1".into(),
        ..Default::default()
    })
    .unwrap();
    let c = forward(ProxyConnector::new(resolver));
    let req = Request::get("http://example.invalid:81/path?q=one#fragment")
        .bearer("secret")
        .redirects(straumr_http::Redirect::Follow(
            std::num::NonZeroUsize::new(1).unwrap(),
        ))
        .build()
        .unwrap();
    assert_eq!(c.send(req).unwrap().text().unwrap(), "origin");
    assert!(contains(
        &log,
        "GET http://example.invalid:81/path?q=one HTTP/1.1\r\n"
    ));
    assert!(contains(&log, "host: example.invalid:81\r\n"));
    assert!(contains(&log, "proxy-authorization: Basic dTpw\r\n"));
    assert!(!contains(&log, "connection: "));
    assert!(contains(&seen, "GET /target "));
    assert!(!contains(&seen, "authorization"));
}

/// Forwarding is for HTTP/1.1, which plain `http` stays unless HTTP/2 is known to be
/// spoken there.
#[test]
fn only_prior_knowledge_keeps_plain_http_in_a_tunnel() {
    use std::io::Write;
    use straumr_dial::HttpProtocol;
    use straumr_http::ProtocolPolicy;
    let forwarded = &["GET http://o.test/a HTTP/1.1"][..];
    // In the tunnel, HTTP/2 begins with what looks like a head.
    let tunnelled = &["CONNECT o.test:80 HTTP/1.1", "PRI * HTTP/2.0"][..];
    for (policy, expected) in [
        (ProtocolPolicy::Http1, forwarded),
        (ProtocolPolicy::NegotiateHttp2OverTls, forwarded),
        (ProtocolPolicy::Http2PriorKnowledgeOnHttp, tunnelled),
    ] {
        let log = Log::default();
        let heads = Arc::clone(&log);
        let addr = serve(move |mut s| {
            let first = head_so_far(&mut s);
            let tunnel = first.starts_with(b"CONNECT ");
            heads.lock().unwrap().push(first);
            if tunnel {
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                // And no more, so the request fails.
                heads.lock().unwrap().push(head_so_far(&mut s));
            } else {
                s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            }
        });
        let addr = addr.address();
        let routes = ProxyConnector::new(explicit(&format!("http://{addr}")));
        let c = BlockingClient::try_new(Config {
            protocol: policy,
            connector: straumr_base::Shared::new(Arc::new(
                HttpConnector::new(routes).forward_http(),
            )),
            ..Config::default()
        })
        .unwrap();
        let response = c.send(Request::get("http://o.test/a").build().unwrap());
        if policy == ProtocolPolicy::Http2PriorKnowledgeOnHttp {
            assert!(response.is_err());
        } else {
            assert_eq!(response.unwrap().protocol, HttpProtocol::Http1);
        }
        let heads = log.lock().unwrap();
        let lines = heads
            .iter()
            .map(|head| std::str::from_utf8(head).unwrap().lines().next().unwrap());
        assert!(lines.eq(expected.iter().copied()), "{policy:?} {heads:?}");
    }
}

#[test]
fn forward_health_tracks_establishing_the_proxy_connection() {
    use std::io::Write;
    use straumr_proxy::{Proxy, Route};
    let (server, policy) = identity(&[]);
    // With TLS, so that one that hangs up at once was never reached.
    let rules = Rules {
        tls: Some(server),
        ..Rules::default()
    };
    let door = Arc::clone(&rules.door);
    door.shut.store(true, SeqCst);
    let (first, _) = proxy(rules);
    let second = serve(|mut socket| {
        head_so_far(&mut socket);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let second = second.address();
    let routes = [
        format!("https://localhost:{}", first.port()),
        format!("http://{second}"),
    ]
    .map(|url| Route::Proxy(Proxy::parse(&url).unwrap()));
    let connector = ProxyConnector::new(Resolver::routes(routes.to_vec()));
    let client = forward(connector.with_proxy_tls(policy));
    let request = || Request::get("http://origin.invalid/").build().unwrap();
    assert_eq!(client.send(request()).unwrap().text().unwrap(), "ok");
    assert_eq!(door.knocks.load(SeqCst), 1);
    // Back up, and it has to wait behind the proxy that works.
    door.shut.store(false, SeqCst);
    assert_eq!(client.send(request()).unwrap().text().unwrap(), "ok");
    assert_eq!(door.knocks.load(SeqCst), 1);
}

#[test]
fn redirect_distinguishes_connect_and_forward_challenges() {
    use std::io::Write;
    use straumr_http::{ConnectStage, ErrorKind, Redirect};

    for scheme in ["http", "https"] {
        let proxy = serve(move |mut s| {
            let request = head_so_far(&mut s);
            if request.starts_with(b"GET http://first.invalid/ ") {
                write!(s, "HTTP/1.1 303 See Other\r\nLocation: {scheme}://second.invalid/private?token\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
            } else {
                s.write_all(
                    b"HTTP/1.1 407 Login\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
            }
        });
        let proxy = proxy.address();
        let client = forward(ProxyConnector::new(explicit(&format!("http://{proxy}"))));
        let request = Request::get("http://first.invalid/")
            .redirects(Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()))
            .build()
            .unwrap();
        let error = client.send(request).err().unwrap();
        let origin = url::Url::parse(&format!("{scheme}://second.invalid"))
            .unwrap()
            .origin();
        assert_eq!(error.origin(), Some(&origin));
        assert_eq!(error.stream(), None);
        let stage = (scheme == "https").then_some(ConnectStage::Connector);
        assert_eq!(error.connect_stage(), stage);
        assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
        assert_eq!(error.dispatch(), Some(straumr_dial::Dispatch::Sent));
        assert!(error.redirected() && !error.unprocessed());
        assert!(matches!(
            own(&error),
            Some(straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRequired
            ))
        ));
    }
}

/// Both paths see the same sequence of heads. CONNECT answers 407s on
/// the same socket, while forwarding leaves every retry to the caller. A tunnel can ask for a
/// challenge first as long as none has worked. It gets one, and that is not in the sequence.
fn scripted_login(
    user: &str,
    replies: &'static [(u16, bool)],
) -> (ProxyConnector, Log, straumr_test_host::Server) {
    use std::io::Write;
    let log = Log::default();
    let requests = Arc::clone(&log);
    let address = serve(move |mut socket| {
        loop {
            let request = head_so_far(&mut socket);
            if request.is_empty() {
                return;
            }
            let has_login = String::from_utf8_lossy(&request)
                .to_ascii_lowercase()
                .contains("proxy-authorization:");
            let index = {
                let mut requests = requests.lock().unwrap();
                if !has_login && !requests.is_empty() {
                    let n = requests.len();
                    write!(
                        socket,
                        "HTTP/1.1 407 Reply\r\nProxy-Authenticate: Digest realm=r, nonce=own{n}, qop=auth\r\n\
                         Content-Length: 0\r\n\r\n"
                    )
                    .unwrap();
                    continue;
                }
                requests.push(request);
                requests.len() - 1
            };
            let Some(&(status, stale)) = replies.get(index) else {
                return;
            };
            let challenge = if status == 407 {
                let flag = if stale { ", stale=true" } else { "" };
                format!("Proxy-Authenticate: Digest realm=r, nonce=n{index}, qop=auth{flag}\r\n")
            } else {
                "Connection: close\r\n".to_owned()
            };
            write!(
                socket,
                "HTTP/1.1 {status} Reply\r\n{challenge}Content-Length: 0\r\n\r\n"
            )
            .unwrap();
            if status != 407 {
                return;
            }
        }
    });
    (
        ProxyConnector::new(explicit(&format!("http://{user}:p@{}", address.address()))),
        log,
        address,
    )
}

#[test]
fn only_success_proves_digest_and_only_one_stale_retry_is_allowed() {
    use straumr_http::{ErrorKind, StatusCode};
    const ERRORS: &[(u16, bool)] = &[(407, false), (403, false), (502, false), (407, false)];
    const STALE: &[(u16, bool)] = &[(407, false), (407, true), (407, true)];
    for replies in [ERRORS, STALE] {
        for forwarded in [false, true] {
            let (routes, log, _server) = scripted_login("u", replies);
            let c = if forwarded {
                forward(routes)
            } else {
                client(routes)
            };
            let send = || {
                c.send(Request::get("http://example.invalid/").build().unwrap())
                    .map(|r| r.status)
                    .map_err(|e| e.kind())
            };
            for &(status, _) in &replies[..replies.len() - 1] {
                let status = StatusCode::from_u16(status).unwrap();
                if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                    if forwarded {
                        assert_eq!(send(), Err(ErrorKind::ProxyAuthenticationRequired));
                    }
                } else if forwarded {
                    assert_eq!(send(), Ok(status));
                } else {
                    assert_eq!(send(), Err(ErrorKind::ProxyRefused(status)));
                }
            }
            for _ in 0..2 {
                assert_eq!(
                    send(),
                    Err(if replies == STALE {
                        ErrorKind::ProxyDigestRenewalExhausted
                    } else {
                        ErrorKind::ProxyAuthenticationRejected
                    })
                );
            }
            assert_eq!(log.lock().unwrap().len(), replies.len());
            assert!(contains(&log, "proxy-authorization: Digest "));
        }
    }
}

#[test]
fn forward_waits_for_digest_if_basic_cannot_carry_the_user() {
    use straumr_http::ErrorKind;
    let (routes, log, _server) = scripted_login("a%3Ab", &[(407, false), (200, false)]);
    let c = forward(routes);
    let send = || c.send(Request::get("http://example.invalid/").build().unwrap());
    assert_eq!(
        send().err().map(|e| e.kind()),
        Some(ErrorKind::ProxyAuthenticationRequired)
    );
    assert!(!contains(&log, "proxy-authorization:"));
    assert_eq!(send().unwrap().status, 200);
    assert!(contains(&log, "proxy-authorization: Digest "));
}

/// A request that cannot have its login is not sent without one either.
#[test]
fn a_forwarded_request_without_random_numbers_is_not_sent() {
    use straumr_base::entropy::{EntropyError, EntropySource};
    use straumr_dial::Dispatch;
    use straumr_http::{ErrorKind, LocalKind};
    let (addr, heads) = until_gone(|head| {
        if head.contains("proxy-authorization: Digest ") {
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned()
        } else {
            asks("Digest realm=r, nonce=n, qop=auth")
        }
    });
    let addr = addr.address();
    let source = Arc::new(Halting::default());
    let c = forward(
        ProxyConnector::new(explicit(&format!("http://u:p@{addr}"))).with_entropy(
            straumr_base::entropy::SharedEntropy::from_arc(
                Arc::clone(&source) as Arc<dyn EntropySource>
            ),
        ),
    );
    let send = || c.send(Request::get("http://example.invalid/").build().unwrap());
    // That the proxy wants Digest is learned first.
    let error = send().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
    assert_eq!(
        heads
            .recv_timeout(straumr_test_wait::patience())
            .unwrap()
            .len(),
        1
    );

    let error = send().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Local(LocalKind::Random));
    assert!(matches!(
        own(&error),
        Some(straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::Entropy(EntropyError::Os(5))
        ))
    ));
    assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
    assert!(error.unprocessed());
    assert_eq!(error.connect_stage(), None);
    assert_eq!(error.connection_reused(), None);

    // Its connection has heard nothing, and the next request goes out there.
    source.0.store(true, SeqCst);
    assert_eq!(send().unwrap().status, 200);
    drop(c);
    let answer = heads.recv_timeout(straumr_test_wait::patience()).unwrap();
    assert_eq!(answer.len(), 1, "{answer:?}");
    assert!(answer[0].contains("nonce=\"n\", nc=00000001"));
}

#[test]
fn success_restores_the_digest_renewal_allowance() {
    use straumr_http::{ErrorKind, StatusCode};
    let (routes, log, _server) = scripted_login(
        "u",
        &[
            (407, false),
            (407, true),
            (200, false),
            (407, true),
            (200, false),
        ],
    );
    let c = forward(routes);
    let send = || {
        c.send(Request::get("http://example.invalid/").build().unwrap())
            .map(|r| r.status)
            .map_err(|e| e.kind())
    };
    let required = Err(ErrorKind::ProxyAuthenticationRequired);
    assert_eq!(send(), required);
    assert_eq!(send(), required);
    assert_eq!(send(), Ok(StatusCode::OK));
    assert_eq!(send(), required);
    assert_eq!(send(), Ok(StatusCode::OK));
    assert_eq!(log.lock().unwrap().len(), 5);
}

#[test]
fn forward_407_is_terminal_and_remembered() {
    use std::io::Write;
    use straumr_http::ErrorKind;
    for (login, error) in [
        ("", ErrorKind::ProxyAuthenticationRequired),
        ("u:p@", ErrorKind::ProxyAuthenticationRejected),
    ] {
        let log = Log::default();
        let requests = std::sync::Arc::<_>::clone(&log);
        let proxy = serve(move |mut s| {
            requests.lock().unwrap().push(head_so_far(&mut s));
            s.write_all(b"HTTP/1.1 407 Login\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let proxy = proxy.address();
        let route = ProxyConnector::new(explicit(&format!("http://{login}{proxy}")));
        let c = forward(route.clone());
        let send = || {
            c.send(
                Request::builder(straumr_http::Method::POST, "http://example.invalid/")
                    .build()
                    .unwrap(),
            )
            .err()
        };
        let challenged = send().unwrap();
        assert_eq!(challenged.kind(), error);
        assert_eq!(challenged.connect_stage(), None);
        let cause = own(&challenged);
        assert!(match login {
            "" => matches!(
                cause,
                Some(straumr_proxy::RouteError::Handshake(
                    straumr_proxy::HandshakeError::AuthenticationRequired
                ))
            ),
            _ => matches!(
                cause,
                Some(straumr_proxy::RouteError::Handshake(
                    straumr_proxy::HandshakeError::AuthenticationRejected { remembered: false }
                ))
            ),
        });
        if !login.is_empty() {
            let again = send().unwrap();
            assert_eq!(again.kind(), error);
            assert!(matches!(
                own(&again),
                Some(straumr_proxy::RouteError::Handshake(
                    straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
                ))
            ));
            assert_eq!(log.lock().unwrap().len(), 1);
            route.clear_refusals();
            assert_eq!(send().unwrap().kind(), error);
            assert_eq!(log.lock().unwrap().len(), 2);
        } else {
            assert!(!contains(&log, "proxy-authorization"));
            assert_eq!(log.lock().unwrap().len(), 1);
        }
    }
}

#[test]
fn direct_tls_and_tunnel_refusals_keep_their_meaning() {
    use std::io::Write;
    use straumr_http::ErrorKind;
    let proxy = serve(|mut s| {
        head_so_far(&mut s);
        s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
    });
    let proxy = proxy.address();
    let c = forward(ProxyConnector::new(explicit(&format!("http://{proxy}"))));
    let error = c
        .send(Request::get("https://example.invalid/").build().unwrap())
        .err()
        .unwrap();
    assert_eq!(
        error.kind(),
        ErrorKind::ProxyRefused(straumr_http::StatusCode::FORBIDDEN)
    );
    assert_eq!(
        error.origin(),
        Some(&url::Url::parse("https://example.invalid").unwrap().origin())
    );
    assert!(matches!(
        own(&error),
        Some(straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::Refused {
                status: straumr_http_core::status::FORBIDDEN
            }
        ))
    ));
}

/// A 407 to a forwarded request can be had as it came. The login is judged as
/// without that, once.
#[test]
fn a_forwarded_407_can_be_the_response() {
    use std::io::Write;
    let count = |log: &Log| log.lock().unwrap().len();
    for login in ["", "u:p@", "a%3Ab:p@"] {
        let heads = Log::default();
        let log = Arc::clone(&heads);
        let proxy = serve(move |mut s| {
            log.lock().unwrap().push(head_so_far(&mut s));
            s.write_all(b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=p\r\nX-Why: this\r\nConnection: close\r\nContent-Length: 4\r\n\r\npage")
                .unwrap();
        });
        let proxy = proxy.address();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&seen);
        let routes = ProxyConnector::new(explicit(&format!("http://{login}{proxy}"))).on_failure(
            move |_, e| {
                told.lock()
                    .unwrap()
                    .push(format!("{:?}", e.route_error().unwrap()));
            },
        );
        let connector = HttpConnector::new(routes).forward_http();
        let c = BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(Arc::new(connector.refusals_as_responses())),
            ..Config::default()
        })
        .unwrap();
        let response = c
            .send(Request::get("http://o.test/").build().unwrap())
            .unwrap();
        assert_eq!(response.status, 407);
        assert_eq!(response.headers["x-why"], "this");
        assert_eq!(response.text().unwrap(), "page");
        assert_eq!((count(&heads), seen.lock().unwrap().len()), (1, 1));
        let again = c.send(Request::get("http://o.test/").build().unwrap());
        if login == "u:p@" {
            // Refused, so it does not go out again, and there is no response.
            let error = again.err().unwrap();
            let remembered = matches!(
                own(&error),
                Some(straumr_proxy::RouteError::Handshake(
                    straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
                ))
            );
            assert!(remembered, "{error:?}");
            assert_eq!(count(&heads), 1);
        } else {
            assert_eq!(again.unwrap().status, 407);
            assert_eq!(count(&heads), 2);
        }
    }
}

/// Requests to one origin go out on one connection to the proxy, each with a login of its own,
/// and a refusal that is given to the caller does not end it. Another origin has another
/// connection, as with a tunnel.
#[test]
fn forwarded_requests_use_their_connection_again() {
    let (addr, heads) = until_gone(|head| {
        if head.contains("proxy-authorization: Digest ") {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()
        } else {
            asks("Digest realm=r, nonce=n, qop=auth")
        }
    });
    let addr = addr.address();
    let routes = ProxyConnector::new(explicit(&format!("http://u:p@{addr}")));
    let connector = HttpConnector::new(routes).forward_http();
    let c = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(connector.refusals_as_responses())),
        ..Config::default()
    })
    .unwrap();
    let send = |url: &str| {
        let response = c.send(Request::get(url).build().unwrap()).unwrap();
        let status = response.status.as_u16();
        response.bytes().unwrap();
        status
    };
    assert_eq!(send("http://one.test/a"), 407);
    for path in ["b", "c?d"] {
        assert_eq!(send(&format!("http://one.test/{path}")), 200);
    }
    assert_eq!(send("http://other.test/"), 200);
    drop(c);
    let mut seen = [(); 2].map(|()| heads.recv_timeout(straumr_test_wait::patience()).unwrap());
    seen.sort_by_key(|heads| std::cmp::Reverse(heads.len()));
    let [one, other] = seen;
    let lines = |heads: &[String]| -> Vec<String> {
        let first = heads.iter().map(|head| head.lines().next().unwrap());
        first.map(str::to_owned).collect()
    };
    assert_eq!(
        lines(&one),
        ["a", "b", "c?d"].map(|path| format!("GET http://one.test/{path} HTTP/1.1"))
    );
    assert_eq!(lines(&other), ["GET http://other.test/ HTTP/1.1"]);
    for (head, count) in one[1..].iter().chain(&other).zip(1..) {
        assert!(head.contains(&format!("nc=0000000{count}")), "{head}");
    }
}
