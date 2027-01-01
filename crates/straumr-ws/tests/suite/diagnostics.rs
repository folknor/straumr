//! Check exactly what each operation tells.
use crate::common;

use std::time::Duration;
use straumr_diagnostics::{EventSubject, Level};
use straumr_http_core::h1::{ServerConn, ServerEvent};
use straumr_test_support::observed;
use straumr_ws::model::WsFailure;
use straumr_ws::telemetry::Event;
use straumr_ws::{
    AcceptPolicy, CloseCode, Connection, ConnectionOptions, Keepalive, Limits, Moment,
    PolicyRefusal, RequestRefusal, Role, ServerHandshake, WsError,
};

fn accept(wire: &[u8]) -> Result<Option<straumr_ws::Accepted<'_>>, RequestRefusal> {
    common::accept(&AcceptPolicy::new(), wire)
}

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
        let ((), events) = observed(|| assert!(accept(bytes).is_err()));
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
                    connection: request.connection(),
                    cause: Host,
                }]
            },
        );
        assert_eq!(checked.unwrap_err(), RequestRefusal::Policy(Host));
    }
    let ((), events) = observed(|| {
        let refused = accept(wire).unwrap_err();
        assert_eq!(refused, RequestRefusal::Policy(Origin));
        assert!(refused.head().as_slice().starts_with(b"HTTP/1.1 403"));
        assert_eq!(refused.response().status(), 403);
    });
    let Some(EventSubject::Connection(connection)) = events[0].subject() else {
        panic!("{events:?}")
    };
    assert_ne!(connection, request.connection());
    let cause = Origin;
    assert_eq!(events, [Event::WsRefused { connection, cause }]);

    let mut http = ServerConn::new();
    assert_eq!(http.feed(wire), wire.len());
    let ServerEvent::Request(head) = http.poll().unwrap() else {
        panic!("missing head")
    };
    // The HTTP server's own.
    let connection = straumr_base::ids::ConnectionId::next();
    let refused = tells(
        || strict.upgrade(&head, Some(connection)).unwrap_err(),
        |_| vec![Event::WsRefused { connection, cause }],
    );
    assert_eq!(refused, RequestRefusal::Policy(Origin));

    let local = String::from_utf8(wire.to_vec())
        .unwrap()
        .replace("http://b", "http://a");
    let mut accepted = accept(local.as_bytes()).unwrap().unwrap();
    assert_eq!(accepted.connection.id(), accepted.handshake.connection());
    accepted.connection.feed_all(&[0x81, 0]);
    tells(
        || accepted.connection.poll().unwrap_err(),
        |_| {
            vec![Event::WsFailed {
                connection: accepted.handshake.connection(),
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
                connection: request.connection(),
                cause: ProtocolRequired,
            }]
        },
    );
    assert_eq!(refused, RequestRefusal::Policy(ProtocolRequired));
}

/// The one event of a connection that has failed.
fn failed(connection: &Connection, role: Role, cause: WsFailure) -> Vec<Event> {
    let connection = connection.id();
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
            server.close(CloseCode::NORMAL).unwrap();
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
                let mut client = ConnectionOptions::new()
                    .with_limits(limits)
                    .client()
                    .unwrap();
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
            let mut conn = ConnectionOptions::new()
                .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(1)))
                .server();
            conn.on_time(Moment::ZERO).unwrap();
            assert_eq!(
                conn.on_time(Moment::from_millis(1000)),
                Err(WsError::IdleTimeout)
            );
            conn
        },
        |conn| failed(conn, Role::Server, WsFailure::IdleTimeout),
    );
    let connection = conn.id();
    tells(
        || conn.on_time(Moment::from_millis(6000)).unwrap(),
        |_| vec![Event::WsCloseTimeout { connection }],
    );

    tells(
        || {
            let mut conn = Connection::server();
            conn.feed_all(&common::client_frame(2, false, b"partial"));
            assert!(matches!(conn.poll(), Ok(straumr_ws::Event::NeedInput)));
            conn.on_time(Moment::ZERO).unwrap();
            assert_eq!(
                conn.on_time(Moment::from_millis(60_000)),
                Err(WsError::MessageTimeout)
            );
            conn
        },
        |conn| failed(conn, Role::Server, WsFailure::MessageTimeout),
    );
}

/// A policy that goes by the target. However the request is cut, its refusal is told once, under the
/// number that the opening had from the start.
#[test]
fn an_opening_by_the_target_tells_its_refusal_once() {
    use straumr_ws::{Fed, ServerOpening};
    let request = |target: &str| {
        let pad = "x".repeat(20_000);
        format!(
            "GET {target} HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX: {pad}\r\n\r\n"
        )
    };
    for (target, step) in [("/chat", 700), ("/chat", 1), ("/open", 700), ("/open", 1)] {
        let connection = straumr_ws::ConnectionId::next();
        let wire = request(target);
        let (accepted, events) = observed(|| {
            // More than the default.
            let mut opening = ServerOpening::try_new(connection, wire.len()).unwrap();
            let mut pieces = wire.as_bytes().chunks(step);
            let requested = loop {
                match opening.feed(pieces.next().unwrap()).unwrap() {
                    Fed::More(more) => opening = more,
                    Fed::Done(requested) => break requested,
                }
            };
            let policy = match requested.handshake().target() {
                "/chat" => AcceptPolicy::new()
                    .with_required_protocols(&["chat"])
                    .unwrap(),
                _ => AcceptPolicy::new(),
            };
            requested
                .accept(&policy)
                .map(|accepted| accepted.connection)
        });
        if target == "/open" {
            assert_eq!(accepted.unwrap().id(), connection);
            assert!(events.is_empty());
            continue;
        }
        let cause = PolicyRefusal::ProtocolRequired;
        assert_eq!(accepted.unwrap_err(), RequestRefusal::Policy(cause));
        assert_eq!(events, [Event::WsRefused { connection, cause }]);
    }
}

/// Before there is a connection a failure of the source has no number. Later it has, and is told of each
/// attempt.
#[test]
fn a_dry_source_is_told_with_the_connection_once_there_is_one() {
    use straumr_base::entropy::{EntropyError, entropy_source};
    use straumr_diagnostics::EntropyEvent;
    let failing_behind = |draws: usize| {
        let left = std::sync::atomic::AtomicUsize::new(draws);
        entropy_source(move |bytes| {
            use std::sync::atomic::Ordering::Relaxed;
            if left
                .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
                .is_err()
            {
                return Err(EntropyError::Unavailable);
            }
            bytes.fill(1);
            Ok(())
        })
    };
    let connection = straumr_ws::ConnectionId::next();
    let client =
        |draws| ConnectionOptions::new().client_numbered(connection, failing_behind(draws));
    let (made, events) = straumr_diagnostics::gather(|| client(0));
    assert_eq!(made.unwrap_err(), EntropyError::Unavailable);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0], EntropyEvent::EntropyUnavailable);

    let mut idle = client(1).unwrap();
    idle.release_memory();
    let (sent, events) = straumr_diagnostics::gather(|| idle.send_text("a"));
    assert_eq!(
        sent,
        Err(straumr_ws::SendRefusal::RandomUnavailable(
            EntropyError::Unavailable
        ))
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0], Event::WsEntropyUnavailable { connection });
    assert!(idle.is_open());

    idle.feed_all(&[0x89, 0]);
    let (failed, events) = straumr_diagnostics::gather(|| idle.poll().unwrap_err());
    assert_eq!(failed.close_code(), None);
    let cause = WsFailure::ReplyMaskUnavailable;
    let role = Role::Client;
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0], Event::WsEntropyUnavailable { connection });
    let failed = Event::WsFailed {
        connection,
        role,
        cause,
    };
    assert_eq!(events[1], failed);
}
