//! This peer records WebSocket tunnel requests for the family suite. It does not negotiate the proxy suite's fault scripts.
//! WebSocket upgrades and TLS shutdown across CONNECT tunnels.
#[path = "../../../straumr-ws/tests/dial/closing.rs"]
mod closing;
#[path = "../../../straumr-ws/tests/dial/shared.rs"]
mod shared;
use shared::*;
use std::{
    io::{self, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
};
use straumr_dial::{TlsPeer, TlsPolicy};
use straumr_proxy::{HttpConnector, Proxy, ProxyConfig, ProxyConnector, Resolver, Route};
use straumr_test_host::{ClosedPort, Peer, Server, read_head};
use straumr_test_support::HandClock;
use straumr_test_wait::patience;
use straumr_tls::{
    TlsStream,
    tls::{Connection, ProtocolVersion},
};
use straumr_ws::{ClientHandshake, DialError, Dialer, Stage, blocking, tokio as ws};

/// A CONNECT proxy that keeps the request heads.
fn proxy() -> (Server, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = std::sync::Arc::<_>::clone(&log);
    let addr = serve(move |mut client| {
        client.set_read_timeout(straumr_base::time::Timeout::Off);
        let head = read_head(&mut client);
        let place = head.split(' ').nth(1).unwrap_or_default().to_owned();
        let connect = head.starts_with("CONNECT ");
        seen.lock().unwrap().push(head);
        let up = match TcpStream::connect(place.replace("localhost", "127.0.0.1")) {
            Ok(up) if connect => Peer::new(up, straumr_base::time::Timeout::Off),
            _ => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .unwrap();
                return;
            }
        };
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let copy = |mut from: Peer, mut to: Peer| {
            let copied = io::copy(&mut from, &mut to);
            until_disconnect(to.shutdown(Shutdown::Write));
            until_disconnect(copied);
        };
        let pair = (client.try_clone().unwrap(), up.try_clone().unwrap());
        thread::scope(|scope| {
            scope.spawn(move || copy(pair.0, pair.1));
            copy(up, client);
        });
    });
    (addr, log)
}

fn through(proxy: SocketAddr, origin: TlsPolicy) -> Dialer {
    let resolver = Resolver::explicit(&ProxyConfig {
        all: format!("http://{proxy}").into(),
        ..Default::default()
    })
    .unwrap();
    let routes = ProxyConnector::new(resolver).with_origin_tls(origin);
    // Forwarding is on: an upgrade has to get a tunnel all the same.
    Dialer::new().with_connector(Arc::new(HttpConnector::new(routes).forward_http()))
}

#[test]
fn test_ws_and_wss_through_a_connect_proxy() {
    let (proxy, log) = proxy();
    let plain = serve(echo);
    let (secure, policy) = secure_echo();
    let dialer = through(proxy.address(), policy);
    for (scheme, port) in [
        ("ws", plain.address().port()),
        ("wss", secure.address().port()),
    ] {
        log.lock().unwrap().clear();
        let url = format!("{scheme}://localhost:{port}/ws?v=1");
        works_blocking(&url, &dialer);
        assert_eq!(log.lock().unwrap().len(), 2);
        works_tokio(&url, &dialer);
        let log = log.lock().unwrap();
        assert_eq!(log.len(), 3);
        for head in log.iter() {
            assert!(head.starts_with(&format!("CONNECT localhost:{port} ")));
            assert!(!head.contains("t0k3n") && !head.contains("/ws"));
        }
    }
    // A proxy that will not.
    let gone = ClosedPort::new();
    let url = format!("ws://{}/", gone.address());
    fails(&url, &request(), &dialer, |e| {
        let refused = straumr_dial::ErrorKind::ProxyRefused(straumr_dial::StatusCode::BAD_GATEWAY);
        assert!(
            matches!(e, DialError::Connector(e) if e.kind() == refused),
            "{e:?}"
        );
    });
}

#[test]
fn a_proxy_that_is_down_fails_at_dial() {
    let gone = ClosedPort::new();
    let dialer = through(gone.address(), TlsPolicy::default());
    fails("ws://a.test/", &request(), &dialer, |e| {
        assert!(
            matches!(e, DialError::Connect(error) if error.stage()==straumr_dial::ConnectorStage::Dial),
            "{e:?}"
        );
    });
}

#[test]
fn an_untrusted_origin_is_refused() {
    let (server, _) = secure_echo();
    let (_, other) = identity(&[]);
    let named = format!("wss://localhost:{}/", server.address().port());
    let (proxy, _) = proxy();
    fails(&named, &request(), &through(proxy.address(), other), |e| {
        // The same refusal as without the proxy.
        assert!(
            matches!(e, DialError::Certificate(error) if error.stage()==straumr_dial::ConnectorStage::Tls),
            "{e:?}"
        );
        assert!(matches!(e.tls(), Some((TlsPeer::Origin, _))), "{e:?}");
    });
}

#[test]
fn a_missing_client_certificate_is_a_failure_of_tls() {
    let (proxy, _) = proxy();
    missing_certificate(|policy| through(proxy.address(), policy));
}

#[test]
fn test_a_tls_policy_that_cannot_be_used_is_named_the_same_through_a_proxy() {
    let (proxy, log) = proxy();
    unusable_policy(|policy| through(proxy.address(), policy));
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn deadline_at_each_stage_of_a_tunnel() {
    let clock = HandClock::new();
    let silent = silent_while(&clock);
    let (proxy, _) = proxy();
    let (_, policy) = identity(&[]);
    let local = format!("ws://{silent}/");
    let secure = format!("wss://{silent}/");
    for (url, dialer, stage) in [
        // The proxy never answers the CONNECT.
        (
            &local,
            through(silent.address(), policy.clone()),
            Stage::Transport(straumr_dial::ConnectorStage::Connector),
        ),
        // The tunnel is there and the server behind it says nothing.
        (
            &secure,
            through(proxy.address(), policy.clone()),
            Stage::Transport(straumr_dial::ConnectorStage::Tls),
        ),
        (&local, through(proxy.address(), policy), Stage::Upgrade),
    ] {
        deadline(&clock, url, dialer, stage);
    }
}

/// The server and the proxy on the way to it, each with TLS of its own.
#[test]
fn both_ends_of_a_tunnel_hear_that_the_end_is_meant() {
    use closing::{REFUSAL, announced};
    let (server, policy) = closing::identity(ProtocolVersion::TLSv1_3);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let peer = thread::spawn(move || {
        [(); 2].map(|()| {
            let socket = Peer::accept(&listener, patience());
            let mut outer = TlsStream::new(socket, Connection::server(&server)).unwrap();
            read_head(&mut outer);
            outer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            let mut inner = TlsStream::new(&mut outer, Connection::server(&server)).unwrap();
            read_head(&mut inner);
            inner.write_all(REFUSAL).unwrap();
            let told = announced(&mut inner);
            (told, announced(&mut outer))
        })
    });
    let route = Route::Proxy(Proxy::parse(&proxy).unwrap());
    let routes = ProxyConnector::new(Resolver::routes(vec![route]))
        .with_proxy_tls(policy.clone())
        .with_origin_tls(policy);
    let dialer = Dialer::new().with_connector(Arc::new(HttpConnector::new(routes)));
    let (url, request) = ("wss://localhost:9/", ClientHandshake::template());
    let failure = blocking::dial(url, &request, &dialer).unwrap_err();
    assert!(
        matches!(failure.reason, DialError::Refused(_)),
        "{failure:?}"
    );
    let failure = runtime().block_on(ws::dial(url, &request, &dialer));
    let failure = failure.unwrap_err();
    assert!(
        matches!(failure.reason, DialError::Refused(_)),
        "{failure:?}"
    );
    assert_eq!(
        straumr_test_wait::joined("the peer", patience(), peer),
        [(true, true); 2]
    );
}
