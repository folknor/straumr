//! The blocking adapter over real localhost sockets: accept and connect,
//! echo, Ping and Pong, the closing handshake, a policy refusal, and a
//! keepalive idle timeout driven by the socket's read timeout.

use std::{
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

use straumr_ws::frame::ControlPayload;
use straumr_ws::{
    AcceptPolicy, ClientHandshake, CloseCode, Connection, ConnectionOptions, Error, Keepalive,
    Message, OriginPolicy, OwnedCloseFrame, RequestRefusal, WsError,
    blocking::{self, TimedSocket},
};

fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    (l, addr)
}

#[test]
fn test_blocking_echo_round_trip_and_close() {
    let (l, addr) = listener();
    let server = thread::spawn(move || {
        let (stream, _) = l.accept().unwrap();
        let mut ws = blocking::accept(TimedSocket::new(stream).unwrap()).unwrap();
        let mut seen = Vec::new();
        loop {
            match ws.read() {
                Ok(m) if m.is_data() => ws.send(&m).unwrap(),
                Ok(m) => seen.push(m),
                Err(Error::Closed) => break,
                Err(e) => panic!("{e}"),
            }
        }
        seen
    });
    let stream = TimedSocket::new(TcpStream::connect(&addr).unwrap()).unwrap();
    let hs = ClientHandshake::template()
        .with_origin(&format!("http://{addr}"))
        .unwrap();
    let (mut ws, protocol) = blocking::connect_with(
        stream,
        straumr_ws::Destination::new(&addr, "/echo").unwrap(),
        &hs,
    )
    .unwrap();
    assert_eq!(protocol, None);
    ws.send_text("hello").unwrap();
    assert_eq!(ws.read().unwrap(), Message::from("hello"));
    ws.send_binary(&[1, 2, 3]).unwrap();
    assert_eq!(ws.read().unwrap(), Message::from(vec![1, 2, 3]));
    ws.ping(b"p").unwrap();
    assert_eq!(
        ws.read().unwrap(),
        Message::Pong(ControlPayload::new(b"p").unwrap())
    );
    let big = "x".repeat(300_000);
    ws.send_text(&big).unwrap();
    assert_eq!(ws.read().unwrap(), Message::Text(big));
    ws.close(straumr_ws::CloseFrame::new(CloseCode::NORMAL, "done").unwrap())
        .unwrap();
    assert_eq!(
        ws.read().unwrap(),
        Message::Close(Some(OwnedCloseFrame::new(CloseCode::NORMAL, "").unwrap()))
    );
    assert!(matches!(ws.read(), Err(Error::Closed)));
    let seen = straumr_test_support::joined("the server", straumr_test_support::patience(), server);
    assert!(seen.contains(&Message::Ping(ControlPayload::new(b"p").unwrap())));
    assert!(seen.contains(&Message::Close(Some(
        OwnedCloseFrame::new(CloseCode::NORMAL, "done").unwrap()
    ))));
}

#[test]
fn test_blocking_foreign_origin_refused_403() {
    let (l, addr) = listener();
    let server = thread::spawn(move || {
        let (stream, _) = l.accept().unwrap();
        blocking::accept(TimedSocket::new(stream).unwrap()).map(|_| ())
    });
    let stream = TimedSocket::new(TcpStream::connect(&addr).unwrap()).unwrap();
    let hs = ClientHandshake::template()
        .with_origin("https://evil.example")
        .unwrap();
    let e = blocking::connect_with(
        stream,
        straumr_ws::Destination::new(&addr, "/").unwrap(),
        &hs,
    )
    .unwrap_err();
    assert!(
        matches!(e, Error::Refused(ref reply) if reply.status() == 403),
        "{e}"
    );
    assert!(matches!(
        straumr_test_support::joined("the server", straumr_test_support::patience(), server),
        Err(Error::Request(RequestRefusal::Policy(
            straumr_ws::PolicyRefusal::Origin
        )))
    ));
}

#[test]
fn test_blocking_policy_selects_protocol() {
    let (l, addr) = listener();
    let server = thread::spawn(move || {
        let (stream, _) = l.accept().unwrap();
        let policy = AcceptPolicy::new()
            .with_origins(OriginPolicy::any_origin())
            .with_protocols(&["rpc.v2", "rpc.v1"])
            .unwrap();
        let stream = TimedSocket::new(stream).unwrap();
        let (_ws, request) = blocking::accept_with(stream, &policy).unwrap();
        request.target().to_string()
    });
    let stream = TimedSocket::new(TcpStream::connect(&addr).unwrap()).unwrap();
    let hs = ClientHandshake::template()
        .with_protocols(&["rpc.v1", "rpc.v2"])
        .unwrap()
        .with_header("authorization", b"Bearer t")
        .unwrap();
    let (_ws, protocol) = blocking::connect_with(
        stream,
        straumr_ws::Destination::new(&addr, "/rpc?x=1").unwrap(),
        &hs,
    )
    .unwrap();
    assert_eq!(protocol.as_deref(), Some("rpc.v2"));
    assert_eq!(
        straumr_test_support::joined("the server", straumr_test_support::patience(), server),
        "/rpc?x=1"
    );
}

#[test]
fn test_blocking_idle_timeout_through_read_timeout() {
    let (l, addr) = listener();
    let server = thread::spawn(move || {
        let stream = TimedSocket::new(l.accept().unwrap().0).unwrap();
        let policy =
            AcceptPolicy::new()
                .with_connection(ConnectionOptions::new().with_keepalive(
                    Keepalive::new().with_idle_timeout(Duration::from_millis(150)),
                ));
        let (mut ws, _) = blocking::accept_with(stream, &policy).unwrap();
        // Not before the client's request has come, however long that takes.
        ws.get_mut()
            .set_read_timeout(straumr_base::time::Timeout::After(Duration::from_millis(
                20,
            )));
        loop {
            match ws.read() {
                Err(e) if e.is_timeout() => {}
                result => return result,
            }
        }
    });
    let stream = TimedSocket::new(TcpStream::connect(&addr).unwrap()).unwrap();
    let mut ws =
        blocking::connect(stream, straumr_ws::Destination::new(&addr, "/").unwrap()).unwrap();
    // Say nothing; the server gives up and sends 1001.
    let got = straumr_test_support::joined("the server", straumr_test_support::patience(), server);
    assert!(
        matches!(got, Err(Error::Protocol(WsError::IdleTimeout))),
        "{got:?}"
    );
    assert_eq!(
        ws.read().unwrap(),
        Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::GOING_AWAY, "").unwrap()
        ))
    );
}

#[test]
fn test_blocking_from_upgraded_large_leftover_taken_in_pieces() {
    // More leftover than one input buffer holds.
    let mut client = straumr_test_ws::client([5; 32]);
    for i in 0..200u32 {
        client.send_binary(&vec![(i % 251) as u8; 1000]).unwrap();
    }
    let leftover = client.output().to_vec();
    assert!(leftover.len() > 64 * 1024);
    let mut ws = blocking::WebSocket::from_upgraded(
        blocking::Untimed(std::io::Cursor::new(Vec::new())),
        &leftover,
        Connection::server(),
    );
    for i in 0..200u32 {
        assert_eq!(
            ws.read().unwrap(),
            Message::Binary(vec![(i % 251) as u8; 1000])
        );
    }
}

#[test]
fn quiet_read_releases_idle_buffers() {
    let (listener, address) = listener();
    let _peer = TcpStream::connect(address).unwrap();
    let mut socket =
        straumr_test_support::Peer::accept_within(&listener, straumr_test_support::patience());
    socket.set_read_timeout(straumr_base::time::Timeout::After(Duration::from_millis(
        10,
    )));
    let mut ws = blocking::WebSocket::from_upgraded(socket.into_timed(), &[], Connection::server());
    assert!(ws.read().unwrap_err().is_timeout());
    assert_eq!(ws.connection().memory_in_use(), 0);
}
