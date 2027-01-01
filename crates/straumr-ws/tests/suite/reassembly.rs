//! Frame budgets, input buffering and reassembly across read boundaries.

use crate::common;

use common::{Ev, client_frame, drive};
use straumr_ws::{
    Connection, ConnectionOptions, Event, Limits, WsError,
    frame::{FrameHeader, Opcode, apply_mask},
};

#[test]
fn test_apply_mask_any_offset_no_overflow() {
    // The offset is only meaningful modulo 4; a caller tracking a 64-bit
    // stream position must not hit an arithmetic overflow.
    let key = [1, 2, 3, 4];
    let mut a = [0u8; 13];
    apply_mask(&mut a, key, usize::MAX);
    let mut b = [0u8; 13];
    apply_mask(&mut b, key, usize::MAX % 4);
    assert_eq!(a, b);
}

#[test]
fn test_reserve_lifted_budgets_capped_at_one_mib() {
    // With the budgets lifted, a header announcing 1 TiB must not make the
    // connection reserve 1 TiB up front (an allocation failure aborts the
    // process). Memory follows the bytes that actually arrive.
    let limits = Limits::new()
        .try_with_max_frame(u64::MAX)
        .unwrap()
        .with_max_message(u64::MAX);
    let mut conn = ConnectionOptions::new().with_limits(limits).server();
    let mut header = vec![0x82, 0x80 | 127];
    header.extend_from_slice(&(1u64 << 40).to_be_bytes());
    header.extend_from_slice(&[0, 0, 0, 0]);
    header.extend_from_slice(b"some bytes");
    let _feed_result = conn.feed(&header);
    assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
}

#[test]
fn implicit_frame_budget_tracks_messages_in_both_directions() {
    let limits = Limits::new().with_max_message(126);
    assert_eq!(limits.max_frame(), 126);
    assert_eq!(limits.with_max_message(1 << 30).max_frame(), 1 << 30);
    let mut client = straumr_test_ws::client([4; 32]);
    client.set_limits(limits);
    let mut wire = vec![0x82, 126, 0, 126];
    wire.extend_from_slice(&[7; 126]);
    client.feed_all(&wire);
    assert!(matches!(client.poll(), Ok(Event::Binary(data)) if data == [7; 126]));

    let explicit = Limits::new()
        .try_with_max_frame(125)
        .unwrap()
        .with_max_message(126);
    assert_eq!(explicit, limits.try_with_max_frame(125).unwrap());
    let mut client = straumr_test_ws::client([4; 32]);
    client.set_limits(explicit);
    client.feed_all(&wire);
    assert_eq!(client.poll().unwrap_err(), WsError::FrameTooLarge);
}

#[test]
fn test_budget_maximum_length_header_fails_before_payload() {
    // 2^63 - 1 bytes announced: refused from the header alone.
    let mut wire = vec![0x82, 0x80 | 127];
    wire.extend_from_slice(&(i64::MAX as u64).to_be_bytes());
    wire.extend_from_slice(&[1, 2, 3, 4]);
    let (events, out) = drive(&mut Connection::server(), &[&wire], false);
    assert_eq!(events, vec![Ev::Err(WsError::FrameTooLarge)]);
    assert_eq!(out, [0x88, 0x02, 0x03, 0xF1]);
}

/// A masked binary frame header announcing `len` bytes, with no payload.
fn header_only(opcode: Opcode, fin: bool, len: u64) -> Vec<u8> {
    let mut out = Vec::new();
    FrameHeader::try_new(opcode, fin.into(), len)
        .unwrap()
        .with_mask([1, 2, 3, 4])
        .encode(&mut out);
    out
}

/// A header claiming a 1 MiB payload reserved 1 MiB before any of it
/// arrived, so 14 bytes per connection held a frame budget of memory.
/// Reassembly now grows only as payload bytes arrive.
#[test]
fn test_header_alone_reserves_nothing() {
    let mut held = 0;
    for _ in 0..64 {
        let mut conn = Connection::server();
        let h = header_only(Opcode::Binary, true, 1 << 20);
        assert_eq!(conn.feed(&h), h.len());
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        held += conn.memory_in_use();
    }
    // Only the input buffer's first allocation (4 KiB) each.
    assert!(held <= 64 * 4096, "64 headers hold {held} bytes");
}

/// The same for each fragment's header: after 1 MiB of real data,
/// a continuation header alone added a second 1 MiB.
#[test]
fn test_fragment_header_reserves_nothing() {
    let mut conn = Connection::server();
    let first = client_frame(0x2, false, &vec![7u8; 1 << 20]);
    let mut rest = &first[..];
    while !rest.is_empty() {
        let n = conn.feed(rest);
        rest = &rest[n..];
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    }
    let after_data = conn.memory_in_use();
    let h = header_only(Opcode::Continuation, true, 1 << 20);
    assert_eq!(conn.feed(&h), h.len());
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.memory_in_use(), after_data);
    // The claim ends at 1 MiB, so at most that, plus
    // the input buffer.
    assert!(after_data <= (2 << 20) + 64 * 1024, "{after_data}");
}

/// Parsing in place keeps feeding after every event linear while the input
/// buffer holds more than a frame header or a control frame.
#[test]
fn test_full_input_not_compacted_per_event() {
    let mut conn = ConnectionOptions::new().with_limits(SMALL_BUFFER).server();
    let mut wire = Vec::new();
    while wire.len() < 600 {
        wire.extend_from_slice(&client_frame(0x2, true, b""));
    }
    let mut rest = &wire[..];
    let mut events = 0;
    let n = conn.feed(rest);
    assert_eq!(n, 256);
    rest = &rest[n..];
    assert!(matches!(conn.poll(), Ok(Event::Binary(b"")))); // one 6-byte frame read
    events += 1;
    // 250 bytes unread: nothing fits yet, and nothing is copied.
    assert_eq!(conn.feed(rest), 0);
    loop {
        match conn.poll().unwrap() {
            Event::Binary(_) => events += 1,
            Event::NeedInput => {
                if rest.is_empty() {
                    break;
                }
                let n = conn.feed(rest);
                assert!(n > 0, "room once the buffer is parsed");
                rest = &rest[n..];
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(events, wire.len() / 6);
}

/// Input buffer small enough that a short frame already streams.
const SMALL_BUFFER: Limits = match Limits::new().try_with_input_buffer(256) {
    Ok(limits) => limits,
    Err(_) => panic!("256 is an accepted input buffer size"),
};

// Streamed text is validated once, with a cut sequence carried into
// the next chunk. Fail-fast must hold at every cut, and the delivered text
// must equal the input for every cut.

fn streamed_text(payload: &[u8], cut: usize) -> Result<Vec<String>, WsError> {
    // One text frame larger than the input buffer, so it streams; the
    // payload's first `cut` bytes arrive in the first read.
    let mut conn = ConnectionOptions::new().with_limits(SMALL_BUFFER).server();
    let wire = client_frame(0x1, true, payload);
    let header = wire.len() - payload.len();
    let (first, second) = wire.split_at(header + cut);
    let mut got = Vec::new();
    for piece in [first, second] {
        let mut rest = piece;
        loop {
            let n = conn.feed(rest);
            rest = &rest[n..];
            loop {
                match conn.poll()? {
                    Event::Text(t) => got.push(t.to_string()),
                    Event::NeedInput => break,
                    other => panic!("{other:?}"),
                }
            }
            if rest.is_empty() {
                break;
            }
        }
    }
    Ok(got)
}

#[test]
fn test_streamed_text_every_cut_delivers_whole() {
    let text = "a€𝄞é".repeat(100);
    for cut in 0..=text.len() {
        let got = streamed_text(text.as_bytes(), cut).unwrap();
        assert_eq!(got, std::slice::from_ref(&text), "cut {cut}");
    }
}

#[test]
fn test_streamed_text_invalid_prefix_fails_before_rest_arrives() {
    // F4 90 starts no valid sequence (above U+10FFFF): it must fail when the
    // first part arrives, not when the message completes.
    let mut payload = vec![b'a'; 300];
    payload.extend_from_slice(&[0xF4, 0x90, 0x80, 0x80]);
    payload.extend_from_slice(&[b'b'; 300]);
    let mut conn = ConnectionOptions::new().with_limits(SMALL_BUFFER).server();
    let wire = client_frame(0x1, true, &payload);
    let header = wire.len() - payload.len();
    let upto = header + 302; // ... 'a' F4 90 | 80 80 'b' ...
    let mut rest = &wire[..upto];
    let mut failed = None;
    while failed.is_none() && !rest.is_empty() {
        let n = conn.feed(rest);
        rest = &rest[n..];
        match conn.poll() {
            Ok(Event::NeedInput) => {}
            Err(e) => failed = Some(e),
            Ok(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(failed, Some(WsError::InvalidUtf8));
}

#[test]
fn test_streamed_text_truncated_at_end_fails() {
    let mut payload = vec![b'a'; 300];
    payload.extend_from_slice(&[0xE2, 0x82]); // a cut euro sign, then the end
    for cut in [0, 299, 300, 301, 302] {
        assert_eq!(
            streamed_text(&payload, cut).unwrap_err(),
            WsError::InvalidUtf8,
            "cut {cut}"
        );
    }
}

#[test]
fn test_streamed_text_detach_moves_without_copy() {
    let text = "κόσμε".repeat(200);
    let mut conn = ConnectionOptions::new().with_limits(SMALL_BUFFER).server();
    let wire = client_frame(0x1, true, text.as_bytes());
    let mut rest = &wire[..];
    let mut owned = Vec::new();
    while !rest.is_empty() {
        let n = conn.feed(rest);
        rest = &rest[n..];
        while let Ok(ev) = conn.poll() {
            match ev {
                Event::NeedInput => break,
                Event::Text(_) => {
                    assert_eq!(
                        conn.detach_message(&mut owned).unwrap(),
                        Some(straumr_ws::MessageKind::Text)
                    );
                }
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(owned, text.as_bytes());
}

#[test]
fn test_invalid_text_not_lent_for_detach() {
    // A Text message that fails UTF-8 validation must not be left for
    // `detach_message` to hand out as Text.
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&[0x81, 0x82, 0, 0, 0, 0, 0xc0, 0x80]);
    assert_eq!(conn.poll().err(), Some(WsError::InvalidUtf8));
    let mut owned = Vec::new();
    assert_eq!(conn.detach_message(&mut owned).unwrap(), None);
    assert!(owned.is_empty());
}

/// `detach_message` gives nothing once input was fed, however
/// the buffer moved.
#[test]
fn test_detach_none_after_feed() {
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&client_frame(0x1, true, b"abc"));
    assert!(matches!(conn.poll(), Ok(Event::Text("abc"))));
    let _feed_result = conn.feed(&client_frame(0x9, true, b""));
    assert_eq!(conn.detach_message(&mut Vec::new()).unwrap(), None);
}
