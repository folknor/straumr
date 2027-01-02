//! Whose client the diagnostics say that a connection is of: that of the application, or the one that
//! fetches a PAC script. The observer hears all threads, so the test runs in a child.
#![cfg(not(any(windows, target_os = "macos")))]

use std::{
    io::Write,
    sync::Arc,
    time::{Duration, Instant},
};
use straumr_base::ids::{ClientConnection, ClientPurpose};
use straumr_diagnostics::Event;
use straumr_diagnostics::EventSubject;
use straumr_dial::TlsPolicy;
use straumr_http::model::HttpFailure;
use straumr_http::telemetry::Event as Http;
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::{
    HttpConnector, ProxyConnector, Resolver, Route, SettingsSource, Target,
    straumr_tls::{
        TlsStream,
        tls::{ClientPolicy, Connection, ProtocolVersion, ServerConfig},
    },
};
use straumr_test_events::process_events;
use straumr_test_proxy::*;
use straumr_test_tls::head_so_far;
use straumr_test_wait::patience;

const SCRIPT: &str = "function FindProxyForURL() { return 'DIRECT'; }";

fn is_end(event: &Event) -> bool {
    matches!(event.get(), Some(Http::HttpConnectionRetired { .. }))
}
fn is_failure(event: &Event) -> bool {
    matches!(event.get(), Some(Http::HttpDialFailed { .. }))
}
/// All that is told until there are so many of the last kind that comes. The thread that tells of
/// a lookup or of an end need not be this one.
fn told(count: usize, last: fn(&Event) -> bool) -> Vec<Event> {
    let start = Instant::now();
    loop {
        {
            let events = process_events::snapshot();
            if events.iter().filter(|event| last(event)).count() >= count {
                return process_events::take();
            }
            assert!(start.elapsed() < patience(), "{events:?}");
        }
        std::thread::yield_now();
    }
}
fn client(connector: ProxyConnector) -> BlockingClient {
    BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(connector))),
        ..Config::default()
    })
    .unwrap()
}
fn only(version: ProtocolVersion, trust: &TlsPolicy) -> TlsPolicy {
    let policy = ClientPolicy::public().versions(&[version]);
    trust.clone().with_client_policy(policy).unwrap()
}
fn reply(body: &str) -> String {
    let length = body.len();
    format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}")
}
fn secure_script(config: ServerConfig) -> straumr_test_host::Server {
    serve(move |socket| {
        if let Ok(mut tls) = TlsStream::new(socket, Connection::server(&config)) {
            head_so_far(&mut tls);
            drop(tls.write_all(reply(SCRIPT).as_bytes()));
            drop(tls.close());
        }
    })
}
/// The connections with this purpose, by the field and not by the projection that is tested too.
fn numbered(connections: &[ClientConnection], purpose: ClientPurpose) {
    for (at, connection) in connections.iter().enumerate() {
        assert_eq!(connection.purpose, purpose);
        assert!(!connections[..at].iter().any(|one| one.id == connection.id));
    }
}
fn is_about(event: &Event, connection: ClientConnection) {
    assert_eq!(event.client_connection(), Some(connection), "{event:?}");
    let subject = EventSubject::Connection(connection.id);
    assert_eq!(event.subject(), Some(subject), "{event:?}");
}

straumr_test_wait::isolated_test!(
    the_server_of_a_script_is_told_from_the_origins_of_the_application,
    run_the_server_of_a_script_is_told_from_the_origins_of_the_application
);

fn run_the_server_of_a_script_is_told_from_the_origins_of_the_application() {
    let _capture = process_events::listen();
    each_handshake_says_whose_it_is();
    a_refused_server_of_a_script();
    a_script_that_nobody_serves();
    a_client_in_a_reader_of_settings();
}

/// The script comes after a redirect to a server with TLS 1.2, and the origin has TLS 1.3.
fn each_handshake_says_whose_it_is() {
    let (origin, _, origin_trust) = https_origin();
    let origin = origin.address();
    let (config, script_trust) = identity(&[b"http/1.1"]);
    let script = secure_script(config);
    let secure = format!("https://localhost:{}/", script.address().port());
    let first = serve(move |mut socket| {
        head_so_far(&mut socket);
        let moved = format!(
            "HTTP/1.1 302 Found\r\nLocation: {secure}\r\nConnection: close\r\n\
             Content-Length: 0\r\n\r\n"
        );
        drop(socket.write_all(moved.as_bytes()));
    });
    let first = first.address();
    let resolver = Resolver::pac_url(&format!("http://{first}/"))
        .with_pac_tls(only(ProtocolVersion::TLSv1_2, &script_trust));
    let connector = ProxyConnector::new(resolver)
        .with_origin_tls(only(ProtocolVersion::TLSv1_3, &origin_trust));
    let application = client(connector);
    let url = format!("https://localhost:{}/", origin.port());
    let response = application
        .send(Request::get(&url).build().unwrap())
        .unwrap();
    assert_eq!(response.text().unwrap(), "origin");
    drop(application);

    let events = told(3, is_end);
    let settled = |version| {
        let mut found = events.iter().filter_map(|event| {
            match event.get::<straumr_dial::telemetry::Event>()? {
                straumr_dial::telemetry::Event::DialTlsEstablished {
                    connection,
                    handshake,
                } if handshake.version().as_u16() == version => {
                    is_about(event, connection);
                    Some(connection)
                }
                _ => None,
            }
        });
        let one = found.next().unwrap();
        assert_eq!(found.next(), None);
        one
    };
    let (script, origin) = (settled(0x0303), settled(0x0304));
    let handshakes = events
        .iter()
        .filter(|event| event.fact::<straumr_tls::tls::Negotiated>().is_some());
    assert_eq!(handshakes.count(), 2, "{events:?}");
    let redirected = events.iter().find_map(|event| match event.get::<Http>()? {
        Http::HttpRedirect { connection, .. } => {
            is_about(event, connection);
            Some(connection)
        }
        _ => None,
    });
    let moved = redirected.unwrap();
    numbered(&[moved, script], ClientPurpose::PacScript);
    numbered(&[origin], ClientPurpose::Application);
    // Each of the three opened once and ended once.
    let (mut opened, mut retired) = (Vec::new(), Vec::new());
    for event in &events {
        let Some(http) = event.get::<Http>() else {
            continue;
        };
        match http {
            Http::HttpConnectionOpened { connection, .. } => {
                is_about(event, connection);
                opened.push(connection);
            }
            Http::HttpConnectionRetired { connection, .. } => {
                is_about(event, connection);
                retired.push(connection);
            }
            _ => {}
        }
    }
    for list in [opened, retired] {
        assert_eq!(list.len(), 3, "{list:?}");
        for connection in [moved, script, origin] {
            assert!(list.contains(&connection), "{list:?}");
        }
    }
}

/// One certificate is refused, and two dials fail for it: that to the server of the script, whose
/// origin that is, and that of the request, which needed the script.
fn a_refused_server_of_a_script() {
    let (config, _) = identity(&[b"http/1.1"]);
    let (_, stranger) = identity(&[]);
    let script = secure_script(config);
    let url = format!("https://localhost:{}/", script.address().port());
    let resolver = Resolver::pac_url(&url).with_pac_tls(stranger);
    let sent = client(ProxyConnector::new(resolver))
        .send(Request::get("https://o.test/").build().unwrap());
    let error = sent.err().unwrap();

    let events = told(2, is_failure);
    let dials: Vec<_> = events
        .iter()
        .filter_map(|event| match event.get::<Http>()? {
            Http::HttpDialFailed {
                connection, cause, ..
            } => {
                is_about(event, connection);
                Some((connection, cause, event.judgement().unwrap()))
            }
            _ => None,
        })
        .collect();
    let [
        (script, HttpFailure::OriginTls(origin), judgement),
        (request, HttpFailure::PacTls(pac), same),
    ] = dials[..]
    else {
        panic!("{events:?}")
    };
    assert_eq!(judgement, same);
    assert_ne!(script.id, request.id);
    numbered(&[script], ClientPurpose::PacScript);
    numbered(&[request], ClientPurpose::Application);
    // PAC uses the direct HTTP connector. Only the proxy connector reports routes.
    assert_eq!(origin, pac);
    assert!(!events.iter().any(|event| matches!(
        event.get(),
        Some(straumr_proxy::telemetry::Event::ProxyOriginTlsFailed { .. })
    )));
    assert!(
        events
            .iter()
            .all(|event| { event.fact::<straumr_tls::tls::Negotiated>().is_none() })
    );
    // Each of the two errors that the application gets says it too.
    assert_eq!(error.connection(), Some(request));
    let mut cause = std::error::Error::source(&error);
    let fetch = loop {
        let layer = cause.expect("the error of the fetch");
        if let Some(fetch) = layer.downcast_ref::<straumr_http::Error>() {
            break fetch;
        }
        cause = layer.source();
    };
    assert_eq!(fetch.connection(), Some(script));
}

/// A route fails before there is any TLS.
fn a_script_that_nobody_serves() {
    let closed = straumr_test_host::ClosedPort::new();
    let resolver = Resolver::pac_url(&format!("http://{}/", closed.address()));
    assert!(
        resolver
            .lookup(&Target::parse("https://o.test").unwrap())
            .is_err()
    );
    let events = told(1, is_failure);
    let failed = events.iter().find_map(|event| match event.get::<Http>()? {
        Http::HttpDialFailed {
            connection,
            cause:
                HttpFailure::Unreachable(straumr_base::IoCode {
                    kind: std::io::ErrorKind::ConnectionRefused,
                    raw: Some(_),
                }),
            ..
        } => {
            is_about(event, connection);
            Some(connection)
        }
        _ => None,
    });
    numbered(
        &[failed.unwrap_or_else(|| panic!("{events:?}"))],
        ClientPurpose::PacScript,
    );
    assert!(!events.iter().any(|event| matches!(
        event.get(),
        Some(straumr_proxy::telemetry::Event::ProxyRouteFailed { .. })
    )));
}

/// It works for a lookup, whose events are gathered as those of a fetch are, and is the
/// application's all the same.
fn a_client_in_a_reader_of_settings() {
    let (origin, _) = http_origin();
    let origin = origin.address();
    let resolver = Resolver::builder()
        .environment([("", ""); 0])
        .lookup_timeout(straumr_base::time::Timeout::After(Duration::from_secs(20)))
        .settings(SettingsSource::reader(move |_| {
            let asked = Request::get(&format!("http://{origin}/")).build().unwrap();
            let answer = BlockingClient::default().send(asked).unwrap();
            assert_eq!(answer.text().unwrap(), "origin");
            Ok(None)
        }))
        .build();
    let routes = resolver.lookup(&Target::parse("https://o.test").unwrap());
    assert_eq!(routes.unwrap(), [Route::Direct]);
    let events = told(1, is_end);
    let ended = events.iter().find_map(|event| match event.get::<Http>()? {
        Http::HttpConnectionRetired { connection, .. } => Some(connection),
        _ => None,
    });
    numbered(&[ended.unwrap()], ClientPurpose::Application);
}
