//! A WebSocket echo over a real localhost socket: the opening handshake
//! from raw head bytes, text, binary, fragmented and large messages,
//! ping/pong, the closing handshake, protocol failures, and refusals, with
//! both ends driven by the engine.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    thread,
};

use straumr_test_host::Peer;
use straumr_test_support::patience;
use straumr_ws::{ClientHandshake, CloseCode, Connection, Event, ServerHandshake, WsError};

/// Reads until `parse` reports a complete head (`Ok(Some)`) or refuses it;
/// returns its result and the bytes that arrived after the head.
fn read_head<T, E>(
    stream: &mut Peer,
    parse: impl Fn(&[u8]) -> Result<Option<(T, usize)>, E>,
) -> Result<(T, Vec<u8>), E> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        assert!(n > 0, "connection closed during the head");
        buf.extend_from_slice(&chunk[..n]);
        if let Some((value, len)) = parse(&buf)? {
            return Ok((value, buf.split_off(len)));
        }
    }
}

#[derive(Debug, PartialEq)]
enum Got {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<u16>),
    Closed,
    Failed(WsError),
}

/// Polls until an event other than `NeedInput` arrives, reading as needed
/// and flushing the output after every poll, including after an error,
/// whose Close frame is in the output. Returns an owned copy.
fn next(conn: &mut Connection, stream: &mut Peer) -> Got {
    loop {
        let got = match conn.poll() {
            Ok(Event::Text(t)) => Some(Got::Text(t.to_string())),
            Ok(Event::Binary(b)) => Some(Got::Binary(b.to_vec())),
            Ok(Event::Ping(p)) => Some(Got::Ping(p.to_vec())),
            Ok(Event::Pong(p)) => Some(Got::Pong(p.to_vec())),
            Ok(Event::Close(f)) => Some(Got::Close(f.map(|f| f.code().as_u16()))),
            Ok(Event::Closed) => Some(Got::Closed),
            Ok(Event::NeedInput) => None,
            Ok(other) => panic!("unexpected {other:?}"),
            Err(e) => Some(Got::Failed(e)),
        };
        flush(conn, stream);
        match got {
            Some(g) => return g,
            None => {
                let n = stream.read(conn.read_buf()).unwrap_or(0);
                if n == 0 {
                    conn.feed_eof();
                } else {
                    conn.commit(n).unwrap();
                }
            }
        }
    }
}

fn flush(conn: &mut Connection, stream: &mut Peer) {
    let out = conn.output();
    if !out.is_empty() && stream.write_all(out).is_ok() {
        let n = out.len();
        conn.advance_output(n).unwrap();
    }
}

/// Serves one echo connection; returns how it ended (`None`: refused at
/// the handshake).
fn echo_server(mut stream: Peer) -> Option<Got> {
    let (handshake, rest) = match read_head(&mut stream, ServerHandshake::from_head) {
        Ok(found) => found,
        Err(e) => {
            let mut reply = Vec::new();
            e.write_response(&mut reply);
            drop(stream.write_all(&reply));
            return None;
        }
    };
    let policy = straumr_ws::AcceptPolicy::new()
        .with_origins(straumr_ws::OriginPolicy::allow(&["http://allowed.example"]).unwrap())
        .with_protocols(&["echo"])
        .unwrap();
    let mut response = Vec::new();
    let decision = match policy.check(&handshake) {
        Ok(decision) => decision,
        Err(refused) => {
            refused.write_response(&mut response);
            drop(stream.write_all(&response));
            return None;
        }
    };
    decision.write_response(&mut response);
    stream.write_all(&response).ok()?;

    let mut conn = Connection::server();
    assert_eq!(conn.feed(&rest), rest.len());
    loop {
        match next(&mut conn, &mut stream) {
            Got::Text(t) => conn.send_text(&t).ok()?,
            Got::Binary(b) => conn.send_binary(&b).ok()?,
            Got::Ping(_) | Got::Pong(_) => {}
            // The server closes the TCP connection first (RFC 6455
            // section 7.1.1): `stream` drops on return.
            ended => return Some(ended),
        }
        flush(&mut conn, &mut stream);
    }
}

fn spawn_server() -> (SocketAddr, thread::JoinHandle<Option<Got>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || echo_server(Peer::accept(&listener, patience())));
    (addr, server)
}

/// Connects and completes the handshake; returns the stream, the client
/// connection, and the subprotocol the server chose.
fn connect(addr: SocketAddr, handshake: &ClientHandshake) -> (Peer, Connection, Option<String>) {
    let mut stream = Peer::connect(addr, patience());
    let mut request = Vec::new();
    handshake
        .write_request(
            straumr_ws::Destination::new(&addr.to_string(), "/echo").unwrap(),
            &mut request,
        )
        .unwrap();
    stream.write_all(&request).unwrap();
    let (selected, rest) = read_head(&mut stream, |buf| {
        handshake.verify_head(buf).map(|result| {
            result.map(|(answer, n)| {
                let straumr_ws::OpeningResponse::Opened { protocol } = answer else {
                    panic!("refused")
                };
                (protocol.map(str::to_string), n)
            })
        })
    })
    .unwrap();
    let mut conn = Connection::try_client().unwrap();
    assert_eq!(conn.feed(&rest), rest.len());
    (stream, conn, selected)
}

#[test]
fn test_echo_localhost_socket_round_trip() {
    let (addr, server) = spawn_server();
    let handshake = ClientHandshake::try_new()
        .unwrap()
        .with_protocols(&["chat", "echo"])
        .unwrap()
        .with_origin("http://allowed.example")
        .unwrap();
    let (mut stream, mut conn, selected) = connect(addr, &handshake);
    assert_eq!(selected.as_deref(), Some("echo"));

    conn.send_text("hello").unwrap();
    flush(&mut conn, &mut stream);
    assert_eq!(next(&mut conn, &mut stream), Got::Text("hello".into()));

    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    conn.send_binary(&big).unwrap(); // three 1 MiB frames
    flush(&mut conn, &mut stream);
    assert_eq!(next(&mut conn, &mut stream), Got::Binary(big));

    conn.send_text_fragment("frag", straumr_ws::frame::Finality::More)
        .unwrap();
    conn.send_ping(b"between").unwrap();
    conn.send_text_fragment("mented \u{2713}", straumr_ws::frame::Finality::Last)
        .unwrap();
    flush(&mut conn, &mut stream);
    assert_eq!(next(&mut conn, &mut stream), Got::Pong(b"between".to_vec()));
    assert_eq!(
        next(&mut conn, &mut stream),
        Got::Text("fragmented \u{2713}".into())
    );

    conn.close(straumr_ws::CloseFrame::new(CloseCode::NORMAL, "bye").unwrap())
        .unwrap();
    flush(&mut conn, &mut stream);
    assert_eq!(next(&mut conn, &mut stream), Got::Close(Some(1000)));
    assert_eq!(next(&mut conn, &mut stream), Got::Closed);
    // After the closing handshake the server closes the transport.
    let mut tail = [0u8; 8];
    assert_eq!(stream.read(&mut tail).unwrap(), 0);
    assert_eq!(
        straumr_test_support::joined("the server", patience(), server),
        Some(Got::Close(Some(1000)))
    );
}

#[test]
fn test_echo_protocol_error_close_reaches_peer() {
    // A text frame that is not UTF-8: the server must fail the connection
    // with a Close frame carrying 1007, and the peer must receive it.
    let (addr, server) = spawn_server();
    let (mut stream, mut conn, _) = connect(addr, &ClientHandshake::try_new().unwrap());
    // A masked text frame with payload 0xFF (key 0), written past the
    // client connection, which would never send it.
    stream.write_all(&[0x81, 0x81, 0, 0, 0, 0, 0xFF]).unwrap();
    assert_eq!(next(&mut conn, &mut stream), Got::Close(Some(1007)));
    assert_eq!(
        straumr_test_support::joined("the server", patience(), server),
        Some(Got::Failed(WsError::InvalidUtf8))
    );
}

#[test]
fn test_echo_localhost_refusal_written() {
    let (addr, server) = spawn_server();
    let mut stream = Peer::connect(addr, patience());
    stream
        .write_all(
            b"GET /echo HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n",
        )
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 426 Upgrade Required\r\n"));
    assert!(reply.contains("sec-websocket-version: 13"));
    assert_eq!(
        straumr_test_support::joined("the server", patience(), server),
        None
    );
}

#[test]
fn test_echo_foreign_origin_refused_by_policy() {
    let (addr, server) = spawn_server();
    let mut stream = Peer::connect(addr, patience());
    let mut request = Vec::new();
    ClientHandshake::try_new()
        .unwrap()
        .with_origin("http://evil.example")
        .unwrap()
        .write_request(
            straumr_ws::Destination::new(&addr.to_string(), "/echo").unwrap(),
            &mut request,
        )
        .unwrap();
    stream.write_all(&request).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(
        straumr_test_support::joined("the server", patience(), server),
        None
    );
}
