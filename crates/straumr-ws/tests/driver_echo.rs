//! Exercise the live echo servers with a fixed RFC 6455 opening and masked frames.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
};
use straumr_test_host::{Peer, accept_until, read_head};
use straumr_test_wait::patience;
use straumr_test_ws::{echo, frames::client_frame};

// A server may fragment at any byte. Check each frame against the remaining
// message, including the continuation opcode and shortest length encoding.
fn exchange(peer: &mut Peer, opcode: u8, mut expected: &[u8]) {
    peer.write_all(&client_frame(opcode, true, expected))
        .unwrap();
    let mut next = opcode;
    loop {
        let mut header = [0; 2];
        peer.read_exact(&mut header).unwrap();
        let [first, length] = header;
        assert_eq!(first & 0x7f, next);
        assert_eq!(length & 0x80, 0);
        let len = match length {
            126 => {
                let mut bytes = [0; 2];
                peer.read_exact(&mut bytes).unwrap();
                let len = u16::from_be_bytes(bytes);
                assert!(len >= 126);
                usize::from(len)
            }
            127 => {
                let mut bytes = [0; 8];
                peer.read_exact(&mut bytes).unwrap();
                let len = u64::from_be_bytes(bytes);
                assert!(len >= 65536);
                usize::try_from(len).unwrap()
            }
            n => usize::from(n),
        };
        let (part, rest) = expected.split_at(len);
        let mut received = vec![0; len];
        peer.read_exact(&mut received).unwrap();
        assert!(received == part, "incorrect echo of opcode {opcode}");
        if first & 0x80 != 0 {
            assert!(rest.is_empty());
            return;
        }
        assert!(len > 0);
        expected = rest;
        next = 0;
    }
}

fn exercise(serve: fn(TcpStream)) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut peer = Peer::loopback(listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        serve(accept_until(&listener, std::time::Instant::now() + patience()).unwrap());
    });
    peer.write_all(b"GET /x HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
    assert_eq!(
        read_head(&mut peer),
        "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
    );
    for n in [0, 1, 125, 126, 65535, 65536, 2_000_000] {
        exchange(&mut peer, 1, "æ".repeat(n).as_bytes());
        exchange(&mut peer, 2, &vec![7; n]);
    }
    // The server acknowledges 3001 with just the code, omitting the reason.
    peer.write_all(&client_frame(8, true, b"\x0b\xb9bye"))
        .unwrap();
    let mut close = [0; 4];
    peer.read_exact(&mut close).unwrap();
    assert_eq!(close, [0x88, 2, 0x0b, 0xb9]);
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    drop(peer);
    server.join().unwrap();
}

#[test]
fn blocking_echo() {
    exercise(echo::blocking);
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_echo() {
    exercise(echo::on_tokio);
}
