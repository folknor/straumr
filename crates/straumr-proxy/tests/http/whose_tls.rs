use super::*;
use std::io::{self, Read, Write};
use straumr_dial::TlsPeer;
use straumr_http::ErrorKind;
use straumr_proxy::{
    Exchange, LoginError, LoginProvider, LoginScheme, Proxy, ProxyTlsFault, RouteError as Error,
};
use straumr_tls::{
    TlsStream,
    tls::{Connection, Error as TlsError, ServerConfig},
    transport_error,
};

/// What the proxy does once it has read the head it breaks off at.
#[derive(Clone, Copy, PartialEq)]
enum End {
    /// A record that nobody has the keys for.
    Garbage,
    /// It hangs up without a `close_notify`.
    Cut,
}
fn break_off(socket: &mut straumr_test_support::Peer, end: End) {
    if end == End::Garbage {
        let record = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
        drop(socket.write_all(&record));
        drop(io::copy(socket, &mut io::sink()));
    }
}
fn say(stream: &mut (impl Read + Write), reply: &[u8]) {
    head_so_far(stream);
    stream.write_all(reply).unwrap();
    stream.flush().unwrap();
}
const OPEN: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
const PART: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npart";

/// `replies` are given by the proxy in turn, and `origin` is the TLS that is
/// spoken inside the tunnel after the first of them.
fn breaking(replies: &'static [&'static [u8]], origin: Option<ServerConfig>, end: End) -> Route {
    let (server, policy) = identity(&[b"http/1.1"]);
    let addr = serve(move |socket| {
        let session = Connection::server(&server);
        let mut outer = TlsStream::new(socket, session).unwrap();
        let Some(origin) = &origin else {
            for reply in replies {
                say(&mut outer, reply);
            }
            head_so_far(&mut outer);
            return break_off(outer.get_mut(), end);
        };
        say(&mut outer, OPEN);
        let mut inner = TlsStream::new(outer, Connection::server(origin)).unwrap();
        say(&mut inner, PART);
        break_off(inner.get_mut().get_mut(), end);
    });
    let url = format!("https://localhost:{}", addr.address().port());
    Route {
        url,
        policy,
        _server: addr,
    }
}
struct Route {
    _server: straumr_test_support::Server,
    url: String,
    policy: TlsPolicy,
}
fn fails(route: &Route, forward: bool, origin: TlsPolicy, url: &str) -> straumr_http::Error {
    let routes = ProxyConnector::new(explicit(&route.url))
        .with_proxy_tls(route.policy.clone())
        .with_origin_tls(origin);
    let connector = HttpConnector::new(routes);
    let client = BlockingClient::try_new(Config {
        connector: Arc::new(if forward {
            connector.forward_http()
        } else {
            connector
        }),
        ..Config::default()
    })
    .unwrap();
    client
        .send(Request::get(url).unwrap())
        .and_then(straumr_http::BlockingResponse::bytes)
        .unwrap_err()
}

#[test]
fn the_proxys_tls_is_the_proxys_whatever_it_carries() {
    let anyone = || {
        TlsPolicy::with_trust(straumr_tls::tls::Trust::dangerously_accept_invalid_certificates())
    };
    let url = "http://origin.test/";
    // Asked for a tunnel, behind one, and with the request itself.
    for (replies, forward) in [(&[][..], false), (&[OPEN], false), (&[], true)] {
        let route = breaking(replies, None, End::Garbage);
        let error = fails(&route, forward, anyone(), url);
        assert_eq!(error.kind(), ErrorKind::ProxyTls, "{error:?}");
        let expected = Some((TlsPeer::Proxy, &TlsError::BadRecordMac));
        assert_eq!(error.tls(), expected);
        if let Some(own) = own(&error) {
            assert!(matches!(
                own,
                Error::ProxyTls {
                    fault: ProxyTlsFault::Handshake,
                    ..
                }
            ));
            assert_eq!(own.tls(), expected);
        }
    }
    // An end that is not announced is the end of the answer, as without TLS.
    let route = breaking(&[OPEN], None, End::Cut);
    let error = fails(&route, false, anyone(), url);
    assert_eq!(error.kind(), ErrorKind::Truncated);
    assert_eq!(error.tls(), Some((TlsPeer::Proxy, &TlsError::Truncated)));
}

#[test]
fn the_proxys_tls_under_the_origins_is_not_the_origins() {
    for (end, kind) in [
        (End::Garbage, ErrorKind::Transport),
        (End::Cut, ErrorKind::Truncated),
    ] {
        let (origin, policy) = identity(&[b"http/1.1"]);
        let route = breaking(&[], Some(origin), end);
        let error = fails(&route, false, policy, "https://localhost/");
        assert_eq!(error.kind(), kind, "{error:?}");
        assert_eq!(error.tls(), None);
        // It is there for whoever asks for the stream below.
        let own = std::error::Error::source(&error).unwrap();
        let below = transport_error(own.downcast_ref::<io::Error>().unwrap()).unwrap();
        let expected = match end {
            End::Garbage => TlsError::BadRecordMac,
            End::Cut => TlsError::Truncated,
        };
        assert_eq!(TlsError::of(below), Some(&expected));
    }
}

/// Never accepted from while the client runs: a dial waits in the queue.
fn unasked() -> (std::net::TcpListener, std::net::SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}
fn nobody_asked(listener: &std::net::TcpListener) {
    let asked = listener.accept().map(|(_, from)| from);
    assert_eq!(asked.unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn an_origin_policy_that_cannot_be_used_reaches_no_proxy() {
    let (listener, addr) = unasked();
    let unusable = TlsPolicy::custom(|_, _| Err(io::Error::other("hunter2")));
    let c =
        client(ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(unusable));
    let request = Request::get("https://localhost/").unwrap();
    let error = c.send(request).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TlsSetup);
    assert_eq!(error.tls(), None);
    assert!(!format!("{error:?}").contains("hunter2"));
    nobody_asked(&listener);
}

/// It logs in with what it gets through another proxy, and passes on what goes
/// wrong there.
struct Elsewhere;
impl Elsewhere {
    fn failure(proxy: &Proxy) -> Error {
        if proxy.host() == "localhost" {
            return straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRejected { remembered: false },
            );
        }
        Error::ProxyTls {
            source: io::Error::other(TlsError::BadRecordMac),
            fault: ProxyTlsFault::Handshake,
        }
    }
}
impl LoginProvider for Elsewhere {
    fn select(&self, proxy: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
        Some(
            straumr_proxy::LoginIdentity::configured(proxy)
                .unwrap_or(straumr_proxy::LoginIdentity::INDEPENDENT),
        )
    }

    fn start(&self, _: LoginScheme, proxy: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
        Err(Self::failure(proxy))?
    }
}

#[test]
fn what_a_login_provider_meets_elsewhere_is_not_about_this_proxy() {
    let addr = serve(|mut s| {
        let refusal = b"HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n";
        say(&mut s, refusal);
    });
    let addr = addr.address();
    for host in ["localhost", "127.0.0.1"] {
        let route = format!("http://u:p@{host}:{}", addr.port());
        let c = client(ProxyConnector::new(explicit(&route)).with_login(Arc::new(Elsewhere)));
        // Nor is it remembered as a refusal of this login.
        for _ in 0..2 {
            let error = c
                .send(Request::get("http://o.test/").unwrap())
                .err()
                .unwrap();
            let ours = ErrorKind::Local(straumr_http::LocalKind::LoginProvider);
            assert_eq!(error.kind(), ours, "{error:?}");
            assert_eq!(error.tls(), None);
            let own = own(&error).unwrap();
            let straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::LoginProvider(
                cause,
            )) = own
            else {
                panic!("{own:?}")
            };
            assert!(cause.is::<Error>());
            assert_eq!(own.tls(), None);
        }
    }
}
