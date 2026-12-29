//! Check exactly what each operation tells.
use crate::common;

use std::time::Duration;
use straumr_diagnostics::{Event, EventSubject, Level, WsFailure};
use straumr_http_core::{ServerConn, ServerEvent};
use straumr_test_support::observed;
use straumr_ws::{
    AcceptPolicy, CloseCode, Connection, Keepalive, Limits, Millis, PolicyRefusal, RequestRefusal,
    Role, ServerHandshake, WsError, accept,
};

/// Runs `work`, and compares what it told with what `expected` makes of its outcome.
#[track_caller]
fn tells<T>(work: impl FnOnce() -> T, expected: impl FnOnce(&T) -> Vec<Event>) -> T {
    let (outcome, events) = observed(work);
    assert_eq!(events, expected(&outcome));
    for event in events {
        assert_eq!(event.level(), Level::Debug);
    }
    outcome
}

#[test]
fn each_refusal_of_a_policy_is_told_once() {
    use PolicyRefusal::{Host, Origin, ProtocolRequired};
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
        Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Origin: http://b\r\n\r\n";
    let (request, _) = ServerHandshake::from_head(wire).unwrap().unwrap();
    for (bytes, reports) in [(wire.as_slice(), 1), (b"BAD\r\n\r\n".as_slice(), 0)] {
        let mut acceptor = straumr_ws::Acceptor::new();
        let ((), events) = observed(|| {
            let error = acceptor.accept(bytes).unwrap_err();
            assert_eq!(acceptor.accept(bytes).unwrap_err(), error);
        });
        assert_eq!(events.len(), reports);
    }
    let strict = AcceptPolicy::new()
        .with_required_protocols(&["chat"])
        .unwrap();
    let hosts = strict.clone().with_hosts(&["other"]).unwrap();
    for _ in 0..2 {
        let checked = tells(
            || hosts.check(&request),
            |_| {
                vec![Event::WsRefused {
                    connection: straumr_diagnostics::ConnectionId::inherited(request.connection())
                        .unwrap(),
                    cause: Host,
                }]
            },
        );
        assert_eq!(checked.unwrap_err(), RequestRefusal::Policy(Host));
    }
    let ((), events) = observed(|| {
        let refused = accept(wire).unwrap_err();
        assert_eq!(refused, RequestRefusal::Policy(Origin));
        refused.write_response(&mut Vec::new());
        assert_eq!(refused.response().status(), 403);
    });
    let Some(EventSubject::Connection(connection)) = events[0].subject() else {
        panic!("{events:?}")
    };
    assert_ne!(connection.get(), request.connection());
    let cause = Origin;
    assert_eq!(events, [Event::WsRefused { connection, cause }]);

    let mut http = ServerConn::new();
    assert_eq!(http.feed(wire), wire.len());
    let ServerEvent::Request(head) = http.poll().unwrap() else {
        panic!("missing head")
    };
    // The HTTP server's own.
    let connection = straumr_diagnostics::ConnectionId::inherited(77).unwrap();
    let refused = tells(
        || {
            strict
                .upgrade(&head, core::num::NonZeroU64::new(connection.get()))
                .unwrap_err()
        },
        |_| vec![Event::WsRefused { connection, cause }],
    );
    assert_eq!(refused, RequestRefusal::Policy(Origin));

    let local = String::from_utf8(wire.to_vec())
        .unwrap()
        .replace("http://b", "http://a");
    let mut acceptor = straumr_ws::Acceptor::new();
    let mut accepted = acceptor.accept(local.as_bytes()).unwrap().unwrap();
    assert_eq!(accepted.connection.id(), accepted.handshake.connection());
    assert_eq!(
        acceptor.accept(local.as_bytes()).unwrap_err(),
        straumr_ws::HeadReadError::Accepted
    );
    accepted.connection.feed_all(&[0x81, 0]);
    tells(
        || accepted.connection.poll().unwrap_err(),
        |_| {
            vec![Event::WsFailed {
                connection: straumr_diagnostics::ConnectionId::inherited(
                    accepted.handshake.connection(),
                )
                .unwrap(),
                role: Role::Server,
                cause: WsFailure::Protocol,
            }]
        },
    );
    let (request, _) = ServerHandshake::from_head(local.as_bytes())
        .unwrap()
        .unwrap();
    let refused = tells(
        || {
            let refused = strict.check(&request).unwrap_err();
            assert!(AcceptPolicy::new().check(&request).is_ok());
            assert!(accept(local.replace("Host: a", "Host: [").as_bytes()).is_err());
            refused
        },
        |_| {
            vec![Event::WsRefused {
                connection: straumr_diagnostics::ConnectionId::inherited(request.connection())
                    .unwrap(),
                cause: ProtocolRequired,
            }]
        },
    );
    assert_eq!(refused, RequestRefusal::Policy(ProtocolRequired));
}

/// The one event of a connection that has failed.
fn failed(connection: &Connection, role: Role, cause: WsFailure) -> Vec<Event> {
    let connection = straumr_diagnostics::ConnectionId::inherited(connection.id()).unwrap();
    vec![Event::WsFailed {
        connection,
        role,
        cause,
    }]
}

#[test]
fn a_connection_that_fails_tells_why_and_once() {
    let mut server = tells(
        || {
            let mut server = Connection::server();
            server.close(CloseCode::NORMAL, "").unwrap();
            assert!(server.send_text("late").is_err());
            server
        },
        |_| vec![],
    );
    tells(
        || {
            server.feed_all(&[0x81, 0]);
            assert_eq!(server.poll().unwrap_err(), WsError::UnmaskedFrame);
            assert!(matches!(server.poll(), Ok(straumr_ws::Event::Closed)));
            server.wipe();
            server
        },
        |server| failed(server, Role::Server, WsFailure::Protocol),
    );

    let limits = Limits::new()
        .try_with_max_frame(125)
        .unwrap()
        .with_max_message(1);
    for (wire, error, cause) in [
        (
            &[0x81, 1, 0xff][..],
            WsError::InvalidUtf8,
            WsFailure::InvalidUtf8,
        ),
        (
            &[0x82, 126, 0, 126],
            WsError::FrameTooLarge,
            WsFailure::FrameTooLarge,
        ),
        (
            &[0x82, 2],
            WsError::MessageTooLarge,
            WsFailure::MessageTooLarge,
        ),
        (&[], WsError::UnexpectedEof, WsFailure::UnexpectedEof),
    ] {
        tells(
            || {
                let mut client = Connection::try_client().unwrap().with_limits(limits);
                client.feed_all(wire);
                client.feed_eof();
                assert_eq!(client.poll().unwrap_err(), error);
                client
            },
            |client| failed(client, Role::Client, cause),
        );
    }
}

#[test]
fn a_time_that_runs_out_is_told_by_its_name() {
    let mut conn = tells(
        || {
            let mut conn = Connection::server()
                .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(1)));
            conn.on_time(Millis(0)).unwrap();
            assert_eq!(conn.on_time(Millis(1000)), Err(WsError::IdleTimeout));
            conn
        },
        |conn| failed(conn, Role::Server, WsFailure::IdleTimeout),
    );
    let connection = straumr_diagnostics::ConnectionId::inherited(conn.id()).unwrap();
    tells(
        || conn.on_time(Millis(6000)).unwrap(),
        |_| vec![Event::WsCloseTimeout { connection }],
    );

    tells(
        || {
            let mut conn = Connection::server();
            conn.feed_all(&common::client_frame(2, false, b"partial"));
            assert!(matches!(conn.poll(), Ok(straumr_ws::Event::NeedInput)));
            conn.on_time(Millis(0)).unwrap();
            assert_eq!(conn.on_time(Millis(60_000)), Err(WsError::MessageTimeout));
            conn
        },
        |conn| failed(conn, Role::Server, WsFailure::MessageTimeout),
    );
}
