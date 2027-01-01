#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
//! A buffer that held message bytes went back to the
//! allocator with them still in it whenever it was freed or regrown in
//! normal operation (a message over `retain`, a large send once written,
//! a reassembly buffer doubling, `release_memory`), so [`wipe`] could not
//! reach those copies. Now every such buffer is zeroed first.
//!
//! `freed::search` looks at every block that is freed in the child process.
//!
//! [`wipe`]: straumr_ws::Connection::wipe

#[expect(
    dead_code,
    reason = "isolated binary uses part of the fixtures checked in suite"
)]
mod common;

use common::client_frame;
use straumr_test_support::freed::{Freed, search};
use straumr_ws::{Connection, Event};

const MARKER: &[u8] = b"SECRET-SESSION-TOKEN-7f3a";

#[global_allocator]
static ALLOCATOR: Freed = Freed;

/// `len` bytes of letters (compressible about twice, not more) with the
/// marker in the middle.
fn secret(len: usize) -> String {
    let mut x = 7u32;
    let mut text: Vec<u8> = (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            b'a' + ((x >> 16) % 26) as u8
        })
        .collect();
    let mid = len / 2;
    text[mid..mid + MARKER.len()].copy_from_slice(MARKER);
    String::from_utf8(text).unwrap()
}

/// Feeds `wire` in 4 KiB reads and returns the length of the one text
/// message it holds.
fn receive(conn: &mut Connection, wire: &[u8]) -> usize {
    let mut got = 0;
    for read in wire.chunks(4096) {
        let mut rest = read;
        while !rest.is_empty() {
            let n = conn.feed(rest);
            rest = &rest[n..];
            loop {
                match conn.poll().unwrap() {
                    Event::Text(t) => got = t.len(),
                    Event::NeedInput => break,
                    other => panic!("{other:?}"),
                }
            }
        }
    }
    got
}

straumr_test_support::isolated_test!(test_freed_buffers_hold_no_message_bytes, exercise);

fn exercise() {
    // Everything the test itself holds is built before the scan starts and
    // freed after it ends.
    let big = secret(100 * 1024);
    let small = secret(2 * 1024);
    let mut fragmented = Vec::new();
    for (i, piece) in big.as_bytes().chunks(40 * 1024).enumerate() {
        let opcode = if i == 0 { 0x1 } else { 0x0 };
        fragmented.extend(client_frame(opcode, i == 2, piece));
    }
    let single = client_frame(0x1, true, small.as_bytes());

    let target = format!("/{small}");
    // Whatever holds the cookie has to grow for what follows it.
    let fields = format!("Set-Cookie: {small}\r\nX-Long: {}\r\n", "x".repeat(9000));
    let switch = format!(
        "HTTP/1.1 101 Switching Protocols\r\n{fields}Upgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
    );
    let refusal = format!("HTTP/1.1 401 Unauthorized\r\n{fields}\r\n{small}");
    let malformed = format!("HTTP/1.1 401 Unauthorized\r\n{fields}no field\r\n\r\n");
    let found = search(vec![MARKER.to_vec()], || {
        {
            use straumr_ws::{ClientHandshake, ClientOpening, ServerHandshake};

            let handshake = ClientHandshake::with_nonce([0; 16])
                .with_header("authorization", small.as_bytes())
                .unwrap();
            let opening = ClientOpening::new(
                handshake,
                straumr_ws::Destination::new("example.org", &target).unwrap(),
            )
            .unwrap();
            let (parsed, _) = ServerHandshake::from_head(opening.request())
                .unwrap()
                .unwrap();
            drop(parsed.clone());
        }
        // The answer, byte by byte, up to its end or until the opening is given up.
        for (answer, len) in [
            (&switch, switch.len()),
            (&refusal, refusal.len()),
            (&malformed, malformed.len()),
            (&switch, switch.len() - 1),
        ] {
            use straumr_ws::{ClientHandshake, ClientOpening, Fed, NotOpened};

            let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
            let opening = ClientOpening::new(
                handshake,
                straumr_ws::Destination::new("example.org", "/").unwrap(),
            )
            .unwrap();
            let mut opening = Some(opening);
            let end = answer.as_bytes()[..len].chunks(1).find_map(|byte| {
                match opening.take().unwrap().feed(byte) {
                    Ok(Fed::More(more)) => {
                        opening = Some(more);
                        None
                    }
                    Ok(Fed::Done(opened)) => Some(Ok(opened)),
                    Err(error) => Some(Err(error)),
                }
            });
            match end {
                None => assert!(len < answer.len()),
                Some(Ok(_)) => assert_eq!(answer, &switch),
                Some(Err(NotOpened::Refused(refused))) => {
                    assert_eq!(answer, &refusal);
                    assert_eq!(refused.header("set-cookie"), Some(small.as_bytes()));
                    drop(refused.clone());
                }
                Some(Err(NotOpened::Response(_))) => assert_eq!(answer, &malformed),
            }
        }
        let mut conn = Connection::server();
        // A message over `retain` in three fragments: the reassembly buffer
        // doubles as it arrives, then is freed by the next poll.
        assert_eq!(receive(&mut conn, &fragmented), big.len());
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        // A send over `retain`: the output buffer doubles as the frame is
        // written, then is freed once the output is.
        conn.send_text(&big).unwrap();
        let n = conn.output().len();
        conn.advance_output(n).unwrap();
        // A small message kept for reuse, then `release_memory`.
        assert_eq!(receive(&mut conn, &single), small.len());
        conn.send_text(&small).unwrap();
        let n = conn.output().len();
        conn.advance_output(n).unwrap();
        conn.release_memory();
        // The current buffers, at the end.
        assert_eq!(receive(&mut conn, &single), small.len());
        conn.wipe();
        drop(conn);

        // Dropping a live connection also wipes the input, pending output,
        // and a reassembled message, even without an explicit wipe.
        let mut live = Connection::server();
        live.feed_all(&fragmented);
        assert!(matches!(live.poll(), Ok(Event::Text(text)) if text == big));
        live.send_text(&small).unwrap();
        drop(live);
        let mut live = Connection::server();
        live.feed_all(&single);
        assert!(matches!(live.poll(), Ok(Event::Text(_))));
        drop(live);
    });
    assert_eq!(found, None, "a block was freed with the marker");
}
