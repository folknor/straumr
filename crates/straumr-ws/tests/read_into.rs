//! `read_into` allocates nothing per message: data messages, single-frame
//! and reassembled, text and binary, land in the caller's buffer, and the
//! connection keeps the old one. Counted by a per-thread counting allocator,
//! so allocations made by the harness on other threads are not counted.

use std::io::{self, Cursor, Read, Write};

use straumr_ws::{Connection, MessageKind, Received, blocking::WebSocket};

use straumr_test_base::{Counting, allocation_requests};

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Reads the peer's frames; what this end writes goes nowhere.
struct Wire(Cursor<Vec<u8>>);
impl straumr_host::stream::BoundedIo for Wire {
    fn bounded(&self) -> bool {
        false
    }
}
impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The four kinds of data message, as a client sends them (masked).
const KINDS: usize = 4;
fn frames(rounds: usize) -> Vec<u8> {
    let mut client = Connection::try_client().unwrap();
    let mut wire = Vec::new();
    let small = vec![b'a'; 1000];
    let half = vec![b'b'; 4096];
    for _ in 0..rounds {
        client.send_binary(&small).unwrap();
        client
            .send_text(std::str::from_utf8(&small).unwrap())
            .unwrap();
        client
            .send_binary_fragment(&half, straumr_ws::frame::Finality::More)
            .unwrap();
        client
            .send_binary_fragment(&half, straumr_ws::frame::Finality::Last)
            .unwrap();
        client
            .send_text_fragment("bbbb", straumr_ws::frame::Finality::More)
            .unwrap();
        client
            .send_text_fragment(
                std::str::from_utf8(&half).unwrap(),
                straumr_ws::frame::Finality::Last,
            )
            .unwrap();
        let n = client.output().len();
        wire.extend_from_slice(client.output());
        client.advance_output(n).unwrap();
    }
    wire
}

fn expect(ws: &mut WebSocket<Wire>, buf: &mut Vec<u8>, i: usize) {
    let got = ws.read_into(buf).unwrap();
    let (kind, len) = match i % KINDS {
        0 => (MessageKind::Binary, 1000),
        1 => (MessageKind::Text, 1000),
        2 => (MessageKind::Binary, 8192),
        _ => (MessageKind::Text, 4100),
    };
    assert!(got == Received::Data(kind), "message {i}: {got:?}");
    assert!(buf.len() == len, "message {i}: {} bytes", buf.len());
}

#[test]
fn test_read_into_reused_buffer_allocates_nothing() {
    // Three buffers take turns, and each grows once, when it first holds the
    // largest message. A single-frame message is reassembled only when a
    // read splits it, so with a large input window the last turn comes late.
    let (warm, measured) = (32, 500);
    let wire = Wire(Cursor::new(frames(warm + measured)));
    let mut ws = WebSocket::from_upgraded(wire, &[], Connection::server());
    let mut buf = Vec::new();
    for i in 0..warm * KINDS {
        expect(&mut ws, &mut buf, i);
    }
    let n = allocation_requests(|| {
        for i in 0..measured * KINDS {
            expect(&mut ws, &mut buf, i);
        }
    });
    assert_eq!(n, 0, "{} messages allocated {n} times", measured * KINDS);
}

#[test]
fn test_read_still_returns_owned_messages() {
    let wire = Wire(Cursor::new(frames(1)));
    let mut ws = WebSocket::from_upgraded(wire, &[], Connection::server());
    let n = allocation_requests(|| {
        for _ in 0..KINDS {
            assert!(!ws.read().unwrap().is_close());
        }
    });
    // The counter is live: owned messages allocate.
    assert!(n > 0);
}
