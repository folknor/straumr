#![cfg(all(feature = "high-level-client", feature = "blocking"))]
//! What is told of TLS that is set up. The observer is one for the whole process, so this has a
//! test binary of its own.

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use straumr_diagnostics::{Event, EventSubject, HttpProtocol, Level};
use straumr_http::{BlockingClient, Config, Direct, ProtocolPolicy, Request, TlsPolicy, TlsStream};
use straumr_test_support::{Peer, patience};
use straumr_tls::{
    tls::{
        Connection, Identity, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    },
    x509::{Certificate, Time, Validity},
};

const LIMIT: Duration = Duration::from_secs(10);
static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());

fn told() -> Vec<Event> {
    std::mem::take(&mut *EVENTS.lock().unwrap())
}

fn secure(policy: ServerPolicy) -> (ServerConfig, RootCertStore) {
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let (cert, key) = Certificate::loopback_server(&validity, &["localhost"]).unwrap();
    let chain = vec![cert.to_der().to_vec()];
    let mut roots = RootCertStore::new();
    roots.add_der(chain[0].clone()).unwrap();
    let identity = Identity::new(chain, SigningKey::Ecdsa(key)).unwrap();
    let config = ServerConfig::builder(policy, identity).build().unwrap();
    (config, roots)
}

/// Makes two requests over one connection, or fails to if the client does not trust the server,
/// which does not choose HTTP/2 though it is offered.
fn two_requests(policy: ServerPolicy, trusted: bool) {
    let (server, roots) = secure(policy);
    let roots = if trusted {
        roots
    } else {
        secure(ServerPolicy::public()).1
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let socket = Peer::accept(&listener, LIMIT);
        let stream = TlsStream::new(socket, Connection::server(&server));
        assert!(trusted || stream.is_err());
        let Ok(mut stream) = stream else { return };
        for _ in 0..2 {
            let (mut head, mut byte) = (Vec::new(), [0]);
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(reply).unwrap();
        }
    });
    let tls = TlsPolicy::with_trust(Trust::roots(roots).unwrap());
    let client = BlockingClient::new(Config {
        connector: Arc::new(Direct(tls)),
        protocol: ProtocolPolicy::NegotiateHttp2OverTls,
        addresses: [("localhost".into(), address)].into(),
        total_timeout: LIMIT,
        ..Config::default()
    });
    for _ in 0..2 {
        let response = client.send(Request::get("https://localhost/").unwrap());
        if !trusted {
            assert!(response.is_err());
            break;
        }
        assert!(response.unwrap().bytes().unwrap().is_empty());
    }
    peer.join().unwrap();
}

/// So whoever wants to know which servers still have TLS 1.2 only counts these.
#[test]
fn a_connection_tells_once_what_its_tls_has_settled() {
    straumr_diagnostics::set_observer(|event| EVENTS.lock().unwrap().push(event)).unwrap();
    let retry = || ServerPolicy::public().key_exchange_groups(&[NamedGroup::X25519]);
    let mut numbers = Vec::new();
    for (policy, version, retried) in [
        (
            ServerPolicy::public().versions(&[ProtocolVersion::TLSv1_2]),
            0x0303,
            false,
        ),
        (ServerPolicy::public().tls13_only(), 0x0304, false),
        (retry().tls13_only(), 0x0304, true),
    ] {
        two_requests(policy, true);
        let mut events = told();
        // The server has hung up, which the client finds in a thread of its own.
        let start = std::time::Instant::now();
        let retired = loop {
            let is_end = |event: &&Event| matches!(event, Event::HttpConnectionRetired { .. });
            if let Some(&end) = events.iter().find(is_end) {
                break end;
            }
            assert!(start.elapsed() < patience(), "{events:?}");
            thread::yield_now();
            events.extend(told());
        };
        let established: Vec<_> = events
            .iter()
            .copied()
            .filter(|event| event.handshake().is_some())
            .collect();
        let [
            event @ Event::HttpTlsEstablished {
                connection,
                handshake,
            },
        ] = established[..]
        else {
            panic!("{established:?}")
        };
        assert_eq!((handshake.version, handshake.retried), (version, retried));
        if retried {
            assert_eq!(handshake.group, NamedGroup::X25519.codepoint());
        }
        assert_eq!(event.subject(), Some(EventSubject::Connection(connection)));
        assert_eq!(event.level(), Level::Debug);
        // Who falls back to HTTP/1.1, and how often a connection was used again.
        let opened = Event::HttpConnectionOpened {
            connection,
            preferred: HttpProtocol::Http2,
            protocol: HttpProtocol::Http1,
        };
        let is_opening = |event: &&Event| matches!(event, Event::HttpConnectionOpened { .. });
        let openings: Vec<_> = events.iter().filter(is_opening).collect();
        assert_eq!(openings, [&opened]);
        assert!(
            matches!(
                retired,
                Event::HttpConnectionRetired {
                    connection: of,
                    protocol: HttpProtocol::Http1,
                    requests: 2,
                    ..
                } if of == connection
            ),
            "{retired:?}"
        );
        numbers.push(connection);
    }
    numbers.dedup();
    assert_eq!(numbers.len(), 3);

    two_requests(ServerPolicy::public(), false);
    let events = told();
    assert!(events.iter().all(|event| event.handshake().is_none()));
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::HttpDialFailed { .. }))
    );
}
