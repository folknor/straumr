use crate::common;
use straumr_test_ws::frames::{client_frame, drive};
use straumr_ws::{CloseCode, Connection, ConnectionOptions, Event, Limits, State, WsError};

#[test]
fn test_stats_count_both_directions() {
    let mut conn = Connection::server();
    let mut wire = client_frame(0x1, true, b"a");
    wire.extend_from_slice(&client_frame(0x9, true, b""));
    wire.extend_from_slice(&client_frame(0xA, true, b""));
    wire.extend_from_slice(&client_frame(0x2, false, b"b"));
    wire.extend_from_slice(&client_frame(0x0, true, b"c"));
    let (events, out) = drive(&mut conn, &[&wire], false);
    assert_eq!(events.len(), 4);
    conn.send_text("reply").unwrap();
    let n = conn.output().len();
    conn.advance_output(n).unwrap();
    let s = conn.stats();
    assert_eq!(s.bytes_in, wire.len() as u64);
    assert_eq!(
        (s.frames_in, s.messages_in, s.pings_in, s.pongs_in),
        (5, 2, 1, 1)
    );
    assert_eq!(s.messages_out, 1);
    assert_eq!(s.bytes_out, (out.len() + n) as u64);
}

#[test]
fn test_wipe_zeroes_and_fails() {
    let mut conn = straumr_test_ws::client([4; 32]);
    conn.send_text("secret").unwrap();
    let _feed_result = conn.feed(&common::server_frame(0x1, false, b"half a secr"));
    drop(conn.poll());
    conn.wipe();
    assert_eq!(conn.state(), State::Closed);
    assert!(conn.output().is_empty());
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
    assert!(conn.send_text("x").is_err());
    // A server's wipe in the middle of a message, then input is ignored.
    let mut server = Connection::server();
    let _feed_result = server.feed(&client_frame(0x1, false, b"a"));
    drop(server.poll());
    server.wipe();
    let _feed_result = server.feed(&client_frame(0x0, true, b"b"));
    assert!(matches!(server.poll(), Ok(Event::Closed)));
}

#[test]
fn test_release_memory_keeps_pending_frees_idle() {
    let mut conn = Connection::server();
    assert_eq!(conn.memory_in_use(), 0);
    let _feed_result = conn.feed(&client_frame(0x1, false, &[b'a'; 1000]));
    drop(conn.poll());
    conn.send_binary(&[0; 5000]).unwrap();
    conn.release_memory();
    // A partial message and pending output are kept.
    assert!(conn.memory_in_use() >= 1000 + 5000);
    let _feed_result = conn.feed(&client_frame(0x0, true, b"b"));
    assert!(matches!(conn.poll(), Ok(Event::Text(_))));
    let n = conn.output().len();
    conn.advance_output(n).unwrap();
    conn.release_memory();
    assert_eq!(conn.memory_in_use(), 0);
    // And the connection still works afterwards.
    let _feed_result = conn.feed(&client_frame(0x1, true, b"again"));
    assert!(matches!(conn.poll(), Ok(Event::Text("again"))));
}

#[test]
fn test_retain_shrinks_buffers_after_burst() {
    let limits = Limits::new().with_retain(4096);
    let mut conn = ConnectionOptions::new().with_limits(limits).server();
    conn.send_binary(&[0; 100_000]).unwrap();
    let n = conn.output().len();
    conn.advance_output(n).unwrap();
    assert!(
        conn.memory_in_use() <= 64 * 1024,
        "output shrunk after drain"
    );
    let mut wire = client_frame(0x2, false, &[1; 50_000]);
    wire.extend_from_slice(&client_frame(0x0, true, &[1; 50_000]));
    let (events, _) = drive(&mut conn, &wire.chunks(4096).collect::<Vec<_>>(), false);
    assert_eq!(events.len(), 1);
    drop(conn.poll());
    assert!(
        conn.memory_in_use() <= 2 * 64 * 1024,
        "{}",
        conn.memory_in_use()
    );
}

#[test]
fn test_input_buffer_limit_bounds_feed() {
    let mut conn = ConnectionOptions::new()
        .with_limits(Limits::new().try_with_input_buffer(256).unwrap())
        .server();
    assert_eq!(conn.feed(&[0x81; 1000]), 256);
    // A 125-byte control frame still fits whole.
    let mut conn = ConnectionOptions::new()
        .with_limits(Limits::new().try_with_input_buffer(256).unwrap())
        .server();
    let ping = client_frame(0x9, true, &[1; 125]);
    let (events, _) = drive(&mut conn, &[&ping], false);
    assert_eq!(events, [common::Ev::Ping(vec![1; 125])]);
}

#[test]
fn test_commit_and_advance_reject_excess_without_progress() {
    let mut conn = Connection::server();
    let _ = conn.read_buf();
    conn.commit(1).unwrap();
    let room = conn.read_buf().len();
    assert!(conn.commit(usize::MAX).is_err());
    assert_eq!(conn.read_buf().len(), room);

    let mut conn = Connection::server();
    conn.send_text("abc").unwrap();
    conn.advance_output(1).unwrap();
    let offered = conn.output().len();
    assert_eq!(
        conn.advance_output(offered + 1),
        Err(straumr_ws::AdvanceError::Count(straumr_base::BadCount {
            transfer: straumr_base::Transfer::Write,
            offered,
            reported: offered + 1
        }))
    );
    assert_eq!(conn.output(), b"\x03abc");
    conn.advance_output(4).unwrap();
    assert!(conn.advance_output(1).is_err());
    conn.advance_output(0).unwrap();
}

#[test]
fn test_control_frame_split_counted_once() {
    // A control frame waits for its whole payload, decoding its header on
    // every poll; each wait counted it again in `frames_in`.
    let mut wire = client_frame(0x9, true, b"ping payload");
    wire.extend(client_frame(0x2, false, b"ab"));
    wire.extend(client_frame(0x0, true, b"cd"));
    let mut conn = Connection::server();
    for byte in &wire {
        assert_eq!(conn.feed(core::slice::from_ref(byte)), 1);
        while !matches!(conn.poll(), Ok(Event::NeedInput)) {}
    }
    let stats = conn.stats();
    assert_eq!(
        (stats.frames_in, stats.pings_in, stats.messages_in),
        (3, 1, 1)
    );
    assert_eq!(stats.data_frames_in(), 2);
}

// T-18: many connections, memory per connection.

#[test]
fn test_attack_many_idle_connections_hold_no_heap() {
    let mut conns: Vec<Connection> = (0..10_000).map(|_| Connection::server()).collect();
    for c in &mut conns {
        let _feed_result = c.feed(&client_frame(0x1, true, b"hello"));
        drop(c.poll());
        c.release_memory();
    }
    assert!(conns.iter().all(|c| c.memory_in_use() == 0));
    assert!(core::mem::size_of::<Connection>() <= 512);
}

// T-28: allocation failure (the counting allocator test in
// tests/memory.rs fails an 8 MiB reassembly; here, the error's contract).

#[test]
fn test_attack_allocation_failure_closes_1011() {
    assert_eq!(
        WsError::AllocationFailed.close_code(),
        Some(CloseCode::INTERNAL_ERROR)
    );
}

// T-29: information leaks through Debug and Display.

#[test]
fn test_attack_debug_and_display_leak_no_payload() {
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&client_frame(0x1, true, b"secret-token-123"));
    drop(conn.poll());
    conn.send_text("another-secret").unwrap();
    let debug = format!("{conn:?}");
    assert!(!debug.contains("secret"), "{debug}");
    for e in [
        WsError::InvalidUtf8.to_string(),
        straumr_ws::SendRefusal::Busy.to_string(),
        WsError::AllocationFailed.to_string(),
    ] {
        assert!(!e.contains("secret"));
    }
    let message = straumr_ws::PreparedMessage::new("secret", &Default::default()).unwrap();
    assert!(format!("{message:?}").len() < 200);
}

/// A `panic!("{other:?}")` or an `expect_err` prints what was received.
#[test]
fn test_attack_debug_of_a_message_shows_no_payload() {
    let payloads: [(u8, &[u8], &str); 5] = [
        (0x1, b"secret", "Text(<6 bytes>)"),
        (0x2, b"secret", "Binary(<6 bytes>)"),
        (0x9, b"secret", "Ping(<6 bytes>)"),
        (0xA, b"secret", "Pong(<6 bytes>)"),
        (
            0x8,
            b"\x03\xE8secret",
            "{ code: CloseCode(1000), reason: <6 bytes> }))",
        ),
    ];
    for (opcode, payload, shown) in payloads {
        let mut conn = Connection::server();
        let _feed_result = conn.feed(&client_frame(opcode, true, payload));
        let event = conn.poll().unwrap();
        for debug in [
            format!("{event:?}"),
            format!("{:?}", event.to_message().unwrap().unwrap()),
        ] {
            assert!(debug.ends_with(shown), "{debug}");
        }
    }
}
