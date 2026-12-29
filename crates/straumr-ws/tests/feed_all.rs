//! `feed_all`: a read of any size, handed over whole, gives the same events
//! as the same bytes fed piece by piece, wherever the reads cut the frames.

mod common;

use common::{Ev, client_frame, close_payload, drive};
use straumr_ws::{Connection, Event};

/// A client's stream: a text message, a binary message larger than
/// the input buffer, a Ping, a text message in two fragments, a small
/// binary message, and a Close.
fn stream() -> Vec<u8> {
    let mut s = Vec::new();
    s.extend(client_frame(0x1, true, b"hello"));
    s.extend(client_frame(
        0x2,
        true,
        &vec![7u8; straumr_ws::Limits::new().input_buffer() + 1],
    ));
    s.extend(client_frame(0x9, true, b"ping"));
    s.extend(client_frame(0x1, false, "frag".as_bytes()));
    s.extend(client_frame(0x0, true, "mented κόσμε".as_bytes()));
    s.extend(client_frame(0x2, true, &[1, 2, 3]));
    s.extend(client_frame(0x8, true, &close_payload(1000, "done")));
    s
}

/// Hands each read over with `feed_all`, then polls until the connection
/// needs input, draining the output after every poll.
fn run_reads(conn: &mut Connection, reads: &[&[u8]], expected: &[Ev]) -> Vec<u8> {
    let mut remaining = expected.iter();
    let mut out = Vec::new();
    for read in reads {
        conn.feed_all(read);
        loop {
            let stop = match conn.poll() {
                Ok(Event::NeedInput | Event::Closed) => true,
                result => {
                    let event = Ev::from_poll(result);
                    assert_eq!(
                        remaining.next(),
                        Some(&event),
                        "read of {} bytes",
                        read.len()
                    );
                    false
                }
            };
            let output = conn.output();
            out.extend_from_slice(output);
            let written = output.len();
            conn.advance_output(written).unwrap();
            if stop {
                break;
            }
        }
    }
    assert_eq!(remaining.len(), 0, "missing events after final read");
    out
}

#[test]
fn test_feed_all_reads_cutting_frames_anywhere_match_one_feed() {
    let s = stream();
    let (expected, expected_out) = drive(&mut Connection::server(), &[&s], false);
    assert_eq!(expected.len(), 6, "{expected:?}");
    for size in [
        1,
        2,
        3,
        7,
        13,
        100,
        4095,
        4096,
        65_535,
        65_536,
        65_537,
        70_000,
        s.len(),
    ] {
        let reads: Vec<&[u8]> = s.chunks(size).collect();
        let out = run_reads(&mut Connection::server(), &reads, &expected);
        assert_eq!(out, expected_out, "reads of {size} bytes");
    }
    // Every cut point of one read into two, across the small frames
    // around the large one.
    let small: Vec<u8> = s[..20].iter().chain(&s[s.len() - 60..]).copied().collect();
    let (expected, expected_out) = drive(&mut Connection::server(), &[&small], false);
    for cut in 0..=small.len() {
        let (a, b) = small.split_at(cut);
        let out = run_reads(&mut Connection::server(), &[a, b], &expected);
        assert_eq!(out, expected_out, "cut at {cut}");
    }
}

#[test]
fn test_feed_all_after_partial_feed_keeps_order() {
    // The mistake `feed_all` exists for: a read larger than the input
    // buffer. Mixed with `feed`, nothing is lost or reordered.
    let s = stream();
    let (expected, expected_out) = drive(&mut Connection::server(), &[&s], false);
    let mut conn = Connection::server();
    let taken = common::feed_progress(&mut conn, &s, "partial feed");
    assert!(taken < s.len());
    conn.feed_all(&s[taken..]);
    assert_eq!(run_reads(&mut conn, &[&[]], &expected), expected_out);
}

#[test]
fn test_feed_all_grows_then_returns_to_the_input_buffer() {
    // 2 MiB of small frames in one read.
    let frame = client_frame(0x2, true, &[9u8; 100]);
    let read: Vec<u8> = frame
        .iter()
        .copied()
        .cycle()
        .take(frame.len() * 20_000)
        .collect();
    let mut conn = Connection::server();
    conn.feed_all(&read);
    assert!(conn.memory_in_use() >= read.len());
    for _ in 0..20_000 {
        assert!(matches!(conn.poll().unwrap(), Event::Binary(_)));
    }
    assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
    // The next read goes into a buffer of the input buffer's size.
    conn.feed_all(&frame);
    assert!(matches!(conn.poll().unwrap(), Event::Binary(_)));
    let input = conn.limits().input_buffer();
    assert!(conn.memory_in_use() <= input, "{}", conn.memory_in_use());
}

#[test]
fn test_feed_all_takes_nothing_once_a_close_was_received() {
    let mut conn = Connection::server();
    conn.feed_all(&client_frame(0x8, true, &close_payload(1000, "")));
    assert!(matches!(conn.poll().unwrap(), Event::Close(_)));
    let before = conn.memory_in_use();
    conn.feed_all(&vec![0u8; 1 << 20]);
    assert_eq!(conn.memory_in_use(), before);
}

#[test]
fn test_repeated_bulk_append_grows_geometrically() {
    let mut conn = Connection::server();
    let read = vec![0; conn.limits().input_buffer() + 1];
    conn.feed_all(&read);
    let mut last = conn.memory_in_use();
    let mut changes = 0;
    for _ in 0..1024 {
        conn.feed_all(&[0]);
        let now = conn.memory_in_use();
        changes += usize::from(now != last);
        last = now;
    }
    assert!(changes <= 1, "{changes} capacity changes");
    assert_eq!(conn.buffered_input(), read.len() + 1024);
}
