#![cfg(feature = "h2")]
#![cfg(feature = "blocking")]
//! What is told of TLS that is set up.

use std::{io::Write, net::TcpListener, sync::Arc, thread};
use straumr_diagnostics::{EventSubject, Level};
use straumr_dial::model::HttpProtocol;
use straumr_dial::{Direct, TlsPolicy, TlsStream};
use straumr_http::telemetry::Event;
use straumr_http::{BlockingClient, Config, ProtocolPolicy, Request};
use straumr_pki::RootCertStore;
use straumr_test_support::process_events;
use straumr_test_support::{Peer, patience, read_head};
use straumr_test_tls::ServerCertificate;
use straumr_tls::tls::{
    Connection, NamedGroup, ProtocolVersion, ServerConfig, ServerPolicy, Trust,
};

use straumr_dial::telemetry::Event as Dial;
fn told(dials: &mut Vec<Dial>) -> Vec<Event> {
    process_events::drain()
        .iter()
        // The untrusted handshake also reports its rejected TLS path.
        .filter(|e| {
            e.get::<straumr_tls::telemetry::Event>().is_none()
                && e.get::<straumr_pki::telemetry::Event>().is_none()
        })
        .filter(|e| {
            if let Some(event) = e.get::<Dial>() {
                dials.push(event);
                false
            } else {
                true
            }
        })
        .map(|e| e.get().unwrap_or_else(|| panic!("{e:?}")))
        .collect()
}

fn secure(policy: ServerPolicy) -> (ServerConfig, RootCertStore) {
    let own = ServerCertificate::loopback(&["localhost"]);
    let config = ServerConfig::builder(policy, own.identity());
    (config.build().unwrap(), own.roots())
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
        let socket = Peer::accept(&listener, patience());
        let stream = TlsStream::new(socket, Connection::server(&server));
        assert!(trusted || stream.is_err());
        let Ok(mut stream) = stream else { return };
        for _ in 0..2 {
            read_head(&mut stream);
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(reply).unwrap();
        }
    });
    let tls = TlsPolicy::with_trust(Trust::roots(roots).unwrap());
    let client = BlockingClient::try_new(Config {
        connector: Arc::new(Direct(tls)),
        protocol: ProtocolPolicy::NegotiateHttp2OverTls,
        addresses: [("localhost", address)].try_into().unwrap(),
        total_timeout: straumr_base::time::Timeout::After(patience()),
        ..Config::default()
    })
    .unwrap();
    for _ in 0..2 {
        let response = client.send(Request::get("https://localhost/").unwrap());
        if !trusted {
            assert!(response.is_err());
            break;
        }
        assert!(response.unwrap().bytes().unwrap().is_empty());
    }
    straumr_test_support::joined("the peer", patience(), peer);
}

// So whoever wants to know which servers still have TLS 1.2 only counts these.
straumr_test_support::isolated_test!(
    a_connection_tells_once_what_its_tls_has_settled,
    run_a_connection_tells_once_what_its_tls_has_settled
);

fn run_a_connection_tells_once_what_its_tls_has_settled() {
    let _capture = process_events::listen();
    let retry = || ServerPolicy::public().key_exchange_groups(&[NamedGroup::Secp384r1MlKem1024]);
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
        let mut dials = Vec::new();
        let mut events = told(&mut dials);
        // The server has hung up, which the client finds in a thread of its own.
        let start = std::time::Instant::now();
        let retired = loop {
            let is_end = |event: &&Event| matches!(event, Event::HttpConnectionRetired { .. });
            if let Some(&end) = events.iter().find(is_end) {
                break end;
            }
            assert!(start.elapsed() < patience(), "{events:?}");
            thread::yield_now();
            events.extend(told(&mut dials));
        };
        let established: Vec<_> = dials
            .iter()
            .copied()
            .filter(|event| matches!(event, Dial::DialTlsEstablished { .. }))
            .collect();
        let [
            event @ Dial::DialTlsEstablished {
                connection,
                handshake,
            },
        ] = established[..]
        else {
            panic!("{established:?}")
        };
        assert_eq!(
            (handshake.version().as_u16(), handshake.retried),
            (version, retried)
        );
        if retried {
            assert_eq!(
                handshake.group.codepoint(),
                NamedGroup::Secp384r1MlKem1024.codepoint()
            );
        }
        assert_eq!(
            event.subject(),
            Some(EventSubject::Connection(connection.id))
        );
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
                    protocol: straumr_http::model::HttpRetiredProtocol::Http1,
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
    let mut dials = Vec::new();
    let events = told(&mut dials);
    assert!(
        dials
            .iter()
            .all(|event| !matches!(event, Dial::DialTlsEstablished { .. }))
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::HttpDialFailed { .. }))
    );
}
