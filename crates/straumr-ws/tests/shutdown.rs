//! `blocking::WebSocket::shutdown`: the peer gets every frame, the Close and the end of
//! the stream, over TLS with its goodbye. A clone of each socket is held, so that only a
//! real shutdown ends it, and not the drop of the WebSocket.

mod common;

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

use common::{client_frame, close_payload, server_frame};
use straumr_test_support::{Peer, patience};
use straumr_tls::{
    TlsStream,
    tls::{
        ClientConfig, ClientPolicy, Connection as Tls, Identity, ServerConfig, ServerPolicy,
        SigningKey,
    },
    x509::{Certificate, Time, Validity},
};
use straumr_ws::{
    ClientHandshake, Connection, Error, Keepalive, Message, WsError,
    blocking::{Punctual, TimedSocket, WebSocket},
};

const SHORT: Duration = Duration::from_millis(200);

/// This end, its peer, and a clone of this end's socket.
fn sockets() -> (TimedSocket, TimedSocket, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = Peer::connect(listener.local_addr().unwrap(), patience()).into_timed();
    let held = near.get_ref().try_clone().unwrap();
    let far = Peer::accept(&listener, patience()).into_timed();
    (near, far, held)
}

fn secured(
    near: TimedSocket,
    far: TimedSocket,
) -> (TlsStream<TimedSocket>, TlsStream<TimedSocket>) {
    let valid = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2045, 1, 1, 0, 0, 0),
    );
    let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
    let client = ClientConfig::builder(ClientPolicy::public())
        .server_name("localhost")
        .dangerously_accept_invalid_certificates()
        .build()
        .unwrap();
    let identity = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
    let server = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    let far = thread::spawn(move || TlsStream::new(far, Tls::server(&server)).unwrap());
    let near = TlsStream::new(near, Tls::client(&client).unwrap()).unwrap();
    (near, far.join().unwrap())
}

fn server() -> Connection {
    Connection::server()
}

fn client() -> Connection {
    ClientHandshake::try_new().unwrap().connection().unwrap()
}

fn close() -> Vec<u8> {
    client_frame(8, true, &close_payload(1000, ""))
}

/// A server ends first and then waits for the client, which `end` has end its stream.
fn serves<S, P>(near: S, mut far: P, end: impl FnOnce(&mut P))
where
    S: Punctual + Send + 'static,
    P: Read + Write,
{
    // Much is unread when the server ends its output, also behind the Close.
    let input = [client_frame(2, true, &[1; 9000]), close(), vec![7; 9000]];
    far.write_all(&input.concat()).unwrap();
    let ending = thread::spawn(move || {
        let mut ws = WebSocket::from_upgraded(near, &[], server());
        ws.send_text("last words").unwrap();
        ws.shutdown()
    });
    let mut heard = Vec::new();
    // Over TLS a missing goodbye would be an error, and so would a reset.
    far.read_to_end(&mut heard).unwrap();
    let expected = [
        server_frame(1, true, b"last words"),
        server_frame(8, true, &close_payload(1000, "")),
    ];
    assert_eq!(heard, expected.concat());
    thread::sleep(SHORT);
    assert!(!ending.is_finished(), "it does not wait for the client");
    far.write_all(b"more that nobody wants").unwrap();
    end(&mut far);
    ending.join().unwrap().unwrap();
}

#[test]
fn a_server_ends_its_stream_in_front_of_unread_input() {
    let (near, far, _held) = sockets();
    serves(near, far, |far| far.shutdown(Shutdown::Write).unwrap());
    let (near, far, _held) = sockets();
    let (near, far) = secured(near, far);
    serves(near, far, |far| far.close().unwrap());
}

/// A client waits for the server's end, and says its own after that.
#[test]
fn a_client_ends_its_stream_behind_the_server() {
    let (near, far, _held) = sockets();
    let (near, mut far) = secured(near, far);
    let peer = thread::spawn(move || {
        let mut ws = WebSocket::from_upgraded(&mut far, &[], server());
        assert_eq!(ws.read().unwrap(), Message::text("last words"));
        assert!(ws.read().unwrap().is_close());
        // The Close is answered, and the client is still there.
        far.get_mut().set_read_timeout(Some(SHORT));
        let quiet = far.read(&mut [0]).unwrap_err();
        assert_eq!(quiet.kind(), io::ErrorKind::WouldBlock);
        far.get_mut().set_read_timeout(Some(patience()));
        far.close().unwrap();
        // Its close_notify, and the end of its socket.
        assert_eq!(far.read(&mut [0]).unwrap(), 0);
        assert_eq!(far.get_mut().read(&mut [0]).unwrap(), 0);
    });
    let mut ws = WebSocket::from_upgraded(near, &[], client());
    ws.send_text("last words").unwrap();
    // What went before it does not matter.
    ws.finish().unwrap();
    ws.shutdown().unwrap();
    ws.shutdown().unwrap();
    peer.join().unwrap();
}

/// The Close came through `read`, which has answered it.
#[test]
fn a_server_ends_its_stream_after_it_has_read_the_close() {
    let (near, far, _held) = sockets();
    let (near, mut far) = secured(near, far);
    far.write_all(&close()).unwrap();
    let mut ws = WebSocket::from_upgraded(near, &[], server());
    assert!(ws.read().unwrap().is_close());
    let peer = thread::spawn(move || {
        far.read_to_end(&mut Vec::new()).unwrap();
        far.close().unwrap();
        far
    });
    ws.shutdown().unwrap();
    peer.join().unwrap();
}

/// It keeps the stream open for ever, in either role.
#[test]
fn a_peer_that_never_ends_the_stream_is_let_go() {
    for (conn, answer) in [
        (server(), close()),
        (client(), server_frame(8, true, &close_payload(1000, ""))),
    ] {
        let (near, far, _held) = sockets();
        let (near, mut far) = secured(near, far);
        far.write_all(&answer).unwrap();
        let conn = conn.with_keepalive(Keepalive::new().with_close_timeout(SHORT));
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        let begun = Instant::now();
        ws.shutdown().unwrap();
        assert!(begun.elapsed() >= SHORT);
        // The goodbye is there all the same, also that of the client, which waited.
        far.read_to_end(&mut Vec::new()).unwrap();
        assert_eq!(far.get_mut().read(&mut [0]).unwrap(), 0);
    }
}

/// It does not even answer the Close.
#[test]
fn an_unanswered_close_still_ends_the_stream() {
    let (near, far, _held) = sockets();
    let (near, mut far) = secured(near, far);
    let conn = server().with_keepalive(Keepalive::new().with_close_timeout(SHORT));
    let mut ws = WebSocket::from_upgraded(near, &[], conn);
    assert!(matches!(
        ws.shutdown(),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    let mut heard = Vec::new();
    far.read_to_end(&mut heard).unwrap();
    assert_eq!(heard, server_frame(8, true, &close_payload(1000, "")));
}

/// Why this end has given up is not lost to a reset either, and the caller hears it once.
#[test]
fn a_violation_is_told_to_both_ends() {
    for read_first in [false, true] {
        let (near, far, _held) = sockets();
        let (near, mut far) = secured(near, far);
        // Not masked.
        far.write_all(&server_frame(1, true, b"no")).unwrap();
        far.write_all(&[7; 9000]).unwrap();
        let peer = thread::spawn(move || {
            let mut heard = Vec::new();
            far.read_to_end(&mut heard).unwrap();
            far.close().unwrap();
            (heard, far)
        });
        let mut ws = WebSocket::from_upgraded(near, &[], server());
        let told = if read_first {
            ws.read().map(drop)
        } else {
            ws.shutdown()
        };
        assert!(matches!(told, Err(Error::Protocol(WsError::UnmaskedFrame))));
        ws.shutdown().unwrap();
        // Without a read before it, the normal Close was out first.
        let code = if read_first { 1002 } else { 1000 };
        let (heard, _far) = peer.join().unwrap();
        assert_eq!(heard, server_frame(8, true, &close_payload(code, "")));
    }
}

/// A timeout of the stream ends a call and nothing else, in the closing handshake and in
/// the wait for the peer's end behind it.
#[test]
fn a_shutdown_goes_on_after_a_timeout_of_the_stream() {
    let (mut near, far, _held) = sockets();
    near.set_read_timeout(Some(SHORT / 10));
    let (near, mut far) = secured(near, far);
    let mut ws = WebSocket::from_upgraded(near, &[], server());
    assert!(ws.shutdown().unwrap_err().is_timeout());
    far.write_all(&close()).unwrap();
    // This call sends the end, and then finds that the peer has sent none.
    assert!(ws.shutdown().unwrap_err().is_timeout());
    far.read_to_end(&mut Vec::new()).unwrap();
    assert!(ws.shutdown().unwrap_err().is_timeout());
    far.close().unwrap();
    ws.shutdown().unwrap();
}
