//! What the diagnostics hear of TLS with a proxy that is set up.
#![cfg(feature = "http-connector")]
use crate::support;

use futures_lite::{AsyncRead, AsyncWrite, future::block_on};
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    net::SocketAddr,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll},
    time::Duration,
};
use straumr_diagnostics::{EventSubject, Level};
use straumr_dial::TlsPolicy;
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::model::{ProxyRoute, ProxyRouteFailure, ProxyScheme};
use straumr_proxy::telemetry::Event;
use straumr_proxy::{
    Dial, Dialling, Found, HttpConnector, Looking, Lookup, Network, NetworkStream, Proxy,
    ProxyConnector, Resolver, Route, RouteError as Error, RouteStep, Target,
    straumr_tls::{
        TlsStream,
        tls::{ClientAuth, ClientPolicy, Connection, ProtocolVersion, ServerConfig},
    },
};
use straumr_test_support::{HandClock, Peer, observe, observed, patience};
use straumr_tls::tls::Negotiated;
use support::*;

const CONNECT_TIME: Duration = Duration::from_secs(10);

fn through(route: &str, trust: &TlsPolicy) -> ProxyConnector {
    let routes = vec![Route::Proxy(Proxy::parse(route).unwrap())];
    ProxyConnector::new(Resolver::routes(routes)).with_proxy_tls(trust.clone())
}
fn at(addr: SocketAddr) -> Target {
    Target::new("smtp", "localhost", addr.port()).unwrap()
}
/// A client for this version alone.
fn only(version: ProtocolVersion, trust: &TlsPolicy) -> TlsPolicy {
    let policy = ClientPolicy::public().versions(&[version]);
    trust.clone().with_client_policy(policy).unwrap()
}
/// Those with a handshake, all of which are about TLS with the proxy.
fn with_proxy(events: &[straumr_diagnostics::Event]) -> Vec<(ProxyRoute, Negotiated)> {
    let told = events
        .iter()
        .filter(|event| event.fact::<Negotiated>().is_some());
    told.map(|event| {
        let Some(Event::ProxyTlsEstablished { route, handshake }) = event.get() else {
            panic!("{event:?}")
        };
        let subject = EventSubject::Connection(route.connection.id);
        assert_eq!(event.subject(), Some(subject));
        assert_eq!(event.level(), Level::Debug);
        (route, handshake)
    })
    .collect()
}

#[test]
fn each_version_is_told_and_nothing_of_a_proxy_without_tls() {
    let origin = greeter();
    let origin = origin.address();
    let (server, trust) = identity(&[]);
    let (plain, _) = proxy(Rules::default());
    let (secure, _) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    let secure = format!("https://localhost:{}", secure.port());
    for (version, number) in [
        (ProtocolVersion::TLSv1_2, 0x0303),
        (ProtocolVersion::TLSv1_3, 0x0304),
    ] {
        let connector = through(&secure, &only(version, &trust));
        let (tunnel, told) = observed(|| connector.connect_blocking(&at(origin)));
        drop(tunnel.unwrap());
        let [(route, handshake)] = with_proxy(&told)[..] else {
            panic!("{told:?}")
        };
        assert_eq!(handshake.version().as_u16(), number);
        assert_eq!((route.position.index(), route.position.count()), (0, 1));
        assert_eq!(route.proxy, Some(ProxyScheme::Https));
    }
    let connector = through(&format!("http://{plain}"), &trust);
    let (tunnel, told) = observed(|| connector.connect_blocking(&at(origin)));
    drop(tunnel.unwrap());
    assert_eq!(with_proxy(&told), []);
}

/// Asks for a login, and takes the next request, on the same connection or on a new one.
fn asks_once(server: ServerConfig, hangs_up: bool) -> straumr_test_support::Server {
    let asked = AtomicUsize::new(0);
    serve(move |socket| {
        let mut tls = TlsStream::new(socket, Connection::server(&server)).unwrap();
        while !head_so_far(&mut tls).is_empty() {
            if asked.fetch_add(1, SeqCst) > 0 {
                tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                return;
            }
            let end = if hangs_up {
                "Connection: close\r\n"
            } else {
                ""
            };
            let challenge = "Proxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\n";
            let reply = format!("HTTP/1.1 407 No\r\n{challenge}{end}Content-Length: 0\r\n\r\n");
            tls.write_all(reply.as_bytes()).unwrap();
            if hangs_up {
                tls.close().unwrap();
                return;
            }
        }
    })
}

#[test]
fn a_login_that_needs_another_connection_tells_another_time() {
    for hangs_up in [false, true] {
        let (server, trust) = identity(&[]);
        let proxy = asks_once(server, hangs_up);
        let proxy = proxy.address();
        let connector = through(&format!("https://u:p@localhost:{}", proxy.port()), &trust);
        let target = Target::new("x", "o.test", 1).unwrap();
        let (tunnel, told) = observed(|| connector.connect_blocking(&target));
        drop(tunnel.unwrap());
        let told = with_proxy(&told);
        assert_eq!(told.len(), if hangs_up { 2 } else { 1 });
        // It is one route of one dial.
        assert!(told.iter().all(|(route, _)| *route == told[0].0));
    }
}

/// What the proxy does after its handshake is another matter, and one without a handshake has
/// nothing to tell.
#[test]
fn a_route_that_fails_has_told_of_a_handshake_that_did_not() {
    let (server, trust) = identity(&[]);
    let (_, stranger) = identity(&[]);
    let refusing = {
        let server = server.clone();
        serve(move |socket| {
            if let Ok(mut tls) = TlsStream::new(socket, Connection::server(&server)) {
                head_so_far(&mut tls);
                drop(tls.write_all(b"HTTP/1.1 403 No\r\n\r\n"));
            }
        })
    };
    let refusing = refusing.address();
    // It wants a certificate, which this client has not. With TLS 1.3 the client has done its
    // part before it can hear of that.
    let roots = straumr_test_tls::ServerCertificate::localhost().roots();
    let wants = ClientAuth::new(roots, straumr_tls::tls::ClientAuthMode::Required).unwrap();
    let wants = server.to_builder().client_auth(wants).build().unwrap();
    let wanting = serve(move |socket| {
        assert!(TlsStream::new(socket, Connection::server(&wants)).is_err());
    });
    let wanting = wanting.address();
    let (old, new) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    for (proxy, trust, versions) in [
        (refusing, only(new, &trust), &[0x0304][..]),
        (refusing, only(new, &stranger), &[]),
        (wanting, only(old, &trust), &[]),
        (wanting, only(new, &trust), &[0x0304]),
    ] {
        let connector = through(&format!("https://localhost:{}", proxy.port()), &trust);
        let target = Target::new("x", "o.test", 1).unwrap();
        let (tunnel, told) = observed(|| connector.connect_blocking(&target));
        assert!(tunnel.is_err());
        let settled: Vec<_> = with_proxy(&told)
            .iter()
            .map(|(_, h)| h.version().as_u16())
            .collect();
        assert_eq!(settled, versions, "{told:?}");
        let failed = |event: &straumr_diagnostics::Event| {
            matches!(event.get(), Some(Event::ProxyRouteFailed { .. }))
        };
        assert!(told.iter().any(failed), "{told:?}");
    }
}

/// The two handshakes of one connection are not taken for each other.
#[test]
fn the_proxy_and_the_origin_are_told_apart() {
    let (origin, _, origin_trust) = https_origin();
    let origin = origin.address();
    let (plain, _) = http_origin();
    let plain = plain.address();
    let (server, trust) = identity(&[]);
    let (outer, _) = proxy(Rules {
        tls: Some(server.clone()),
        ..Rules::default()
    });
    // A request that is forwarded goes to the proxy itself.
    let (forwarding, _) = https_origin_as(server);
    let forwarding = forwarding.address();
    let run = |proxy: SocketAddr, url: String| {
        let route = format!("https://localhost:{}", proxy.port());
        let connector = through(&route, &only(ProtocolVersion::TLSv1_2, &trust))
            .with_origin_tls(only(ProtocolVersion::TLSv1_3, &origin_trust));
        let client = BlockingClient::try_new(Config {
            connector: Arc::new(HttpConnector::new(connector).forward_http()),
            ..Config::default()
        })
        .unwrap();
        let (response, mut told) = observed(|| client.send(Request::get(&url).unwrap()));
        assert_eq!(response.unwrap().text().unwrap(), "origin");
        told.retain(|event| event.fact::<Negotiated>().is_some());
        told
    };
    let told = run(
        outer.address(),
        format!("https://localhost:{}/", origin.port()),
    );
    assert_eq!(told.len(), 2);
    let (
        Some(Event::ProxyTlsEstablished { route, handshake }),
        Some(straumr_dial::telemetry::Event::DialTlsEstablished {
            connection,
            handshake: inner,
        }),
    ) = (told[0].get(), told[1].get())
    else {
        panic!("{told:?}")
    };
    assert_eq!(route.connection, connection);
    assert_eq!(
        (handshake.version().as_u16(), inner.version().as_u16()),
        (0x0303, 0x0304)
    );

    let told = run(forwarding, format!("http://localhost:{}/", plain.port()));
    let [(_, handshake)] = with_proxy(&told)[..] else {
        panic!("{told:?}")
    };
    assert_eq!(handshake.version().as_u16(), 0x0303);
}

/// A socket whose calls wait, so that the attempt is polled once and nothing comes between.
struct Waiting {
    peer: Peer,
    /// The time is over once the proxy answers to the second flight of the client.
    ends: Option<Arc<HandClock>>,
    flight: u8,
}
impl AsyncRead for Waiting {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let read = this.peer.read(buf);
        match this.flight {
            1 => this.flight = 2,
            3 => {
                if let Some(clock) = this.ends.take() {
                    clock.advance(CONNECT_TIME);
                }
            }
            _ => {}
        }
        Poll::Ready(read)
    }
}
impl AsyncWrite for Waiting {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // The first, or the one after an answer to that.
        if matches!(this.flight, 0 | 2) {
            this.flight += 1;
        }
        Poll::Ready(this.peer.write(buf))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().peer.flush())
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.peer.shutdown(std::net::Shutdown::Write))
    }
}
struct Net {
    proxy: SocketAddr,
    ends: Option<Arc<HandClock>>,
}
impl Network for Net {
    fn lookup(&self, _: Lookup) -> Looking {
        Looking::local(async { Ok(Found::ByName) })
    }
    fn connect(&self, ask: Dial) -> Dialling {
        let stream = Waiting {
            peer: Peer::connect(self.proxy, patience()),
            ends: self.ends.clone(),
            flight: 0,
        };
        ask.clone()
            .trying(straumr_dial::socket::Coverage::All, async move {
                Ok(NetworkStream::new(stream))
            })
    }
}

/// The proxy has shown what TLS it has, also if that was the last thing there was time for. The
/// time is over just before that is told, or while it is.
#[test]
fn a_handshake_is_told_if_the_time_ends_with_it() {
    let (server, trust) = identity(&[]);
    let proxy = serve(move |socket| {
        if let Ok(mut tls) = TlsStream::new(socket, Connection::server(&server)) {
            head_so_far(&mut tls);
        }
    });
    let proxy = proxy.address();
    for observer_is_slow in [false, true] {
        let clock = HandClock::new();
        let net = Net {
            proxy,
            ends: (!observer_is_slow).then(|| Arc::clone(&clock)),
        };
        // The last flight of TLS 1.2 is that of the server, and nothing is written after it.
        let trust = only(ProtocolVersion::TLSv1_2, &trust);
        let routes = vec![Route::Proxy(Proxy::parse("https://localhost:1").unwrap())];
        let connector = ProxyConnector::new_with_clock(Resolver::routes(routes), clock.handle())
            .with_network(Arc::new(net))
            .with_proxy_tls(trust)
            .with_timeout(straumr_base::time::Timeout::After(CONNECT_TIME));
        let told = Rc::new(RefCell::new(Vec::new()));
        let heard = Rc::clone(&told);
        let observer = move |event: straumr_diagnostics::Event| {
            heard.borrow_mut().push(event.clone());
            if observer_is_slow && matches!(event.get(), Some(Event::ProxyTlsEstablished { .. })) {
                clock.advance(CONNECT_TIME);
            }
        };
        let target = Target::new("x", "o.test", 1).unwrap();
        let opened = observe(observer, || block_on(connector.connect(&target)));
        let error = opened.err().unwrap();
        let error = error.route_error().unwrap();
        assert!(
            matches!(
                error,
                Error::Timeout {
                    step: RouteStep::ProxyTls,
                    ..
                }
            ),
            "{error:?}"
        );
        // It is not taken for a proxy that is silent.
        let told = told.take();
        let [(route, _)] = with_proxy(&told)[..] else {
            panic!("{told:?}")
        };
        let cause = ProxyRouteFailure::Timeout(straumr_proxy::TimeLimit::Connector);
        assert_eq!(told[1..], [Event::ProxyRouteFailed { route, cause }]);
    }
}
