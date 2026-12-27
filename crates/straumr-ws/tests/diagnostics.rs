//! One observer for the whole binary. Check exactly what each operation added.
mod common;

use std::{cell::RefCell, time::Duration};
use straumr_diagnostics::{Event, EventSubject, Level, WsFailure, set_observer};
use straumr_http_core::{ServerConn, ServerEvent};
use straumr_ws::{
    AcceptPolicy, CloseCode, Connection, Keepalive, Limits, Millis, PolicyRefusal, RequestRefusal,
    Role, ServerHandshake, WsError, accept,
};

thread_local! {
    static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
}

fn expect(events: &[Event]) {
    assert_eq!(EVENTS.take(), events);
    for event in events {
        assert_eq!(event.level(), Level::Debug);
    }
}

/// The number of the connection that the only event is about.
fn number() -> u64 {
    match EVENTS.with_borrow(|events| events[0].subject()) {
        Some(EventSubject::Connection(number)) => number,
        subject => panic!("{subject:?}"),
    }
}

#[test]
fn decisions_and_failures_are_counted_at_the_source() {
    set_observer(|event| EVENTS.with_borrow_mut(|events| events.push(event))).unwrap();
    policy();
    failures();
    timers();
}

fn policy() {
    use PolicyRefusal::{Host, Origin, ProtocolRequired};
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
        Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Origin: http://b\r\n\r\n";
    let (request, _) = ServerHandshake::from_head(wire).unwrap().unwrap();
    let strict = AcceptPolicy::new()
        .with_required_protocols(&["chat"])
        .unwrap();
    let hosts = strict.clone().with_hosts(&["other"]).unwrap();
    for _ in 0..2 {
        assert_eq!(
            hosts.check(&request).unwrap_err(),
            RequestRefusal::Policy(Host)
        );
        expect(&[Event::WsRefused {
            connection: request.connection(),
            cause: Host,
        }]);
    }
    let refused = accept(wire).unwrap_err();
    assert_eq!(refused, RequestRefusal::Policy(Origin));
    refused.write_response(&mut Vec::new());
    assert_eq!(refused.response().status(), 403);
    let connection = number();
    assert_ne!(connection, request.connection());
    expect(&[Event::WsRefused {
        connection,
        cause: Origin,
    }]);

    let mut http = ServerConn::new();
    assert_eq!(http.feed(wire), wire.len());
    let ServerEvent::Request(head) = http.poll().unwrap() else {
        panic!("missing head")
    };
    assert_eq!(
        strict.upgrade(&head, 77).unwrap_err(),
        RequestRefusal::Policy(Origin)
    );
    // The HTTP server's own.
    expect(&[Event::WsRefused {
        connection: 77,
        cause: Origin,
    }]);

    let local = String::from_utf8(wire.to_vec())
        .unwrap()
        .replace("http://b", "http://a");
    let (request, _) = ServerHandshake::from_head(local.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(
        strict.check(&request).unwrap_err(),
        RequestRefusal::Policy(ProtocolRequired)
    );
    assert!(AcceptPolicy::new().check(&request).is_ok());
    assert!(accept(local.replace("Host: a", "Host: [").as_bytes()).is_err());
    expect(&[Event::WsRefused {
        connection: request.connection(),
        cause: ProtocolRequired,
    }]);
}

fn failures() {
    let mut server = Connection::server();
    server.close(CloseCode::NORMAL, "").unwrap();
    assert!(server.send_text("late").is_err());
    expect(&[]);
    server.feed_all(&[0x81, 0]);
    assert_eq!(server.poll().unwrap_err(), WsError::UnmaskedFrame);
    assert!(matches!(server.poll(), Ok(straumr_ws::Event::Closed)));
    server.wipe();
    expect(&[Event::WsFailed {
        connection: server.id(),
        role: Role::Server,
        cause: WsFailure::Protocol,
    }]);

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
        let mut client = Connection::try_client().unwrap().with_limits(limits);
        client.feed_all(wire);
        client.feed_eof();
        assert_eq!(client.poll().unwrap_err(), error);
        expect(&[Event::WsFailed {
            connection: client.id(),
            role: Role::Client,
            cause,
        }]);
    }
}

fn timers() {
    let mut conn = Connection::server()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(1)));
    conn.on_time(Millis(0)).unwrap();
    assert_eq!(conn.on_time(Millis(1000)), Err(WsError::IdleTimeout));
    expect(&[Event::WsFailed {
        connection: conn.id(),
        role: Role::Server,
        cause: WsFailure::IdleTimeout,
    }]);
    conn.on_time(Millis(6000)).unwrap();
    expect(&[Event::WsCloseTimeout {
        connection: conn.id(),
    }]);

    let mut conn = Connection::server();
    conn.feed_all(&common::client_frame(2, false, b"partial"));
    assert!(matches!(conn.poll(), Ok(straumr_ws::Event::NeedInput)));
    conn.on_time(Millis(0)).unwrap();
    assert_eq!(conn.on_time(Millis(60_000)), Err(WsError::MessageTimeout));
    expect(&[Event::WsFailed {
        connection: conn.id(),
        role: Role::Server,
        cause: WsFailure::MessageTimeout,
    }]);
}
