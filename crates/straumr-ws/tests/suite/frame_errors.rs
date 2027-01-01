use crate::common;
use straumr_test_ws::frames::{Ev, client_frame, drive, server_frame};
use straumr_ws::frame;
use straumr_ws::{CloseCode, Connection, ConnectionOptions, Event, Limits, Moment, WsError};

// T-23: log injection through close reasons.

#[test]
fn test_attack_close_reason_control_characters_delivered_verbatim() {
    let mut conn = straumr_test_ws::client([9; 32]);
    let mut payload = 1000u16.to_be_bytes().to_vec();
    payload.extend_from_slice("bye\n\u{1b}[31mred".as_bytes());
    let _feed_result = conn.feed(&server_frame(0x8, true, &payload));
    match conn.poll().unwrap() {
        Event::Close(Some(frame)) => {
            assert_eq!(frame.code(), CloseCode::NORMAL);
            assert_eq!(frame.reason(), "bye\n\u{1b}[31mred");
            // What a caller logs: the escaped form.
            assert_eq!(
                frame.reason().escape_debug().to_string(),
                "bye\\n\\u{1b}[31mred"
            );
        }
        other => panic!("{other:?}"),
    }
}

// T-27: cross-protocol bytes after the upgrade.

#[test]
fn test_attack_http_bytes_after_upgrade_fail_1002() {
    let mut conn = Connection::server();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: chat.example\r\n\r\n");
    let e = conn.poll().unwrap_err();
    assert_eq!(e.close_code(), Some(CloseCode::PROTOCOL_ERROR));
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
    // The Close with 1002 is queued.
    assert_eq!(conn.output(), [0x88, 0x02, 0x03, 0xEA]);
    // And every later send is refused.
    assert!(matches!(
        conn.send_text("x"),
        Err(straumr_ws::SendRefusal::ConnectionFailed)
    ));
}

// T-12: frame flood. Work per poll is bounded by the buffered bytes.

#[test]
fn test_attack_frame_flood_empty_continuations_delivered_once() {
    let mut conn = Connection::server();
    let mut wire = client_frame(0x1, false, b"a");
    let empty = client_frame(0x0, false, b"");
    for _ in 0..200_000 {
        wire.extend_from_slice(&empty);
    }
    wire.extend_from_slice(&client_frame(0x0, true, b"b"));
    let pieces: Vec<&[u8]> = wire.chunks(64 * 1024).collect();
    let (events, out) = drive(&mut conn, &pieces, false);
    assert_eq!(events, [Ev::Text("ab".to_string())]);
    assert!(out.is_empty());
}

#[test]
fn test_attack_bounded_work_one_event_per_poll() {
    let mut conn = Connection::server();
    let mut wire = Vec::new();
    for _ in 0..1000 {
        wire.extend_from_slice(&client_frame(0xA, true, b""));
    }
    assert_eq!(conn.feed(&wire), wire.len());
    // One poll returns one event and leaves the rest buffered.
    assert!(matches!(conn.poll(), Ok(Event::Pong(bytes)) if bytes.as_ref()==b""));
    let mut count = 1;
    while let Ok(Event::Pong(_)) = conn.poll() {
        count += 1;
    }
    assert_eq!(count, 1000);
}

// T-6: unmasked client data (proxy cache poisoning).

#[test]
fn test_attack_unmasked_client_frame_fails_1002() {
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&server_frame(0x1, true, b"GET /poison HTTP/1.1"));
    assert_eq!(conn.poll().unwrap_err(), WsError::UnmaskedFrame);
    assert_eq!(conn.output(), [0x88, 0x02, 0x03, 0xEA]);
}

// T-7: predictable masking keys. Distinct first keys are an OS integration
// smoke check only. Even a predictable counter could pass it.
#[test]
fn test_attack_os_masking_keys_distinct_across_connections() {
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..1_000 {
        let mut conn = Connection::try_client().expect("OS entropy for first masking batch");
        conn.send_binary(b"x").unwrap();
        let out = conn.output();
        let _ = seen.insert([out[2], out[3], out[4], out[5]]);
    }
    assert!(seen.len() > 990, "{} distinct first keys", seen.len());
}

#[test]
fn test_attack_injected_masks_follow_source_across_refills() {
    // With a zero seed the source emits consecutive little-endian words.
    let mut conn = straumr_test_ws::client([0; 32]);
    for word in 0_u32..1_000 {
        conn.send_binary(b"x").unwrap();
        let [a, b, c, d] = word.to_le_bytes();
        assert_eq!(conn.output(), [0x82, 0x81, a, b, c, d, b'x' ^ a]);
        conn.advance_output(7).unwrap();
    }
    // Debug hides the masking batch.
    let text = format!("{conn:?}");
    assert!(!text.contains("seed") && !text.contains("pool"), "{text}");
}

// T-8: masked frames from a server.

#[test]
fn test_attack_masked_server_frame_fails_1002() {
    let mut conn = straumr_test_ws::client([1; 32]);
    let _feed_result = conn.feed(&client_frame(0x1, true, b"x"));
    assert_eq!(conn.poll().unwrap_err(), WsError::MaskedFrame);
}

// T-9 and T-10: oversized frames and length lies.

#[test]
fn test_attack_length_lie_fails_before_payload_1009() {
    let mut conn = Connection::server();
    // A header announcing 2^40 bytes, then nothing.
    let _feed_result = conn.feed(&[0x82, 0xFF, 0, 0, 0x01, 0, 0, 0, 0, 0, 1, 2, 3, 4]);
    assert_eq!(conn.poll().unwrap_err(), WsError::FrameTooLarge);
    assert!(conn.memory_in_use() < 128 * 1024);
}

// T-11: the 64-bit length's high bit.

#[test]
fn test_attack_length_high_bit_fails_1002() {
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&[0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]);
    assert_eq!(conn.poll().unwrap_err(), WsError::InvalidLength);
}

// T-19 to T-21: compression bombs, corrupt DEFLATE, leaks through size.

#[test]
fn test_attack_compressed_frame_fails_1002_from_its_header() {
    // A zlib bomb's first block: 64 MiB of zeros would come out of 64 KiB.
    let bomb: Vec<u8> = [
        &[0xec, 0xc1, 0x01, 0x0d, 0x00, 0x00, 0x00, 0xc2][..],
        &[0; 64 * 1024],
    ]
    .concat();
    for opcode in [0x1, 0x2] {
        for mut conn in [Connection::server(), straumr_test_ws::client([3; 32])] {
            let masked = conn.role() == straumr_ws::Role::Server;
            let wire = common::raw(0x80 | 0x40 | opcode, masked, &bomb);
            // The header alone is enough: no payload is read or kept.
            let header = wire.len() - bomb.len();
            assert_eq!(conn.feed(&wire[..header]), header);
            assert_eq!(conn.poll().unwrap_err(), WsError::ReservedBits);
            assert!(conn.memory_in_use() <= 8 * 1024);
            conn.release_memory();
            assert!(matches!(conn.poll(), Ok(Event::Closed)));
        }
    }
    // RSV1 on a continuation is refused too.
    let mut conn = Connection::server();
    let wire = [
        client_frame(0x1, false, b"plain"),
        common::raw(0x80 | 0x40, true, &bomb),
    ]
    .concat();
    let _feed_result = conn.feed(&wire);
    assert_eq!(conn.poll().unwrap_err(), WsError::ReservedBits);
}

// T-22: invalid UTF-8 for downstream parsers.

#[test]
fn test_attack_invalid_utf8_fails_1007() {
    for bad in [
        &[0xC0u8, 0x80][..],
        &[0xED, 0xA0, 0x80],
        &[0xF4, 0x90, 0x80, 0x80],
        &[0xFF],
    ] {
        let mut conn = Connection::server();
        let _feed_result = conn.feed(&client_frame(0x1, true, bad));
        let e = conn.poll().unwrap_err();
        assert_eq!(
            (e, e.close_code()),
            (WsError::InvalidUtf8, Some(CloseCode::INVALID_PAYLOAD))
        );
    }
}

// T-25: panics as denial of service (the fuzz targets cover arbitrary
// bytes; here, the extreme values every API accepts).

#[test]
fn test_attack_extreme_arguments_never_panic() {
    let mut conn = ConnectionOptions::new()
        .with_limits(
            Limits::new()
                .try_with_max_frame(u64::MAX)
                .unwrap()
                .with_max_message(u64::MAX)
                .with_max_output(0)
                .try_with_input_buffer(Limits::MAX_INPUT_BUFFER)
                .unwrap()
                .with_retain(usize::MAX),
        )
        .server();
    assert!(conn.commit(usize::MAX).is_err());
    assert!(conn.advance_output(usize::MAX).is_err());
    let _on_time_result = conn.on_time(Moment::from_millis(u64::MAX));
    let _send_binary_result = conn.send_binary(&[]);
    let _close_result = conn.close(CloseCode::new(4999).unwrap());
    drop(conn.poll());
    frame::apply_mask(&mut [0; 7], [1, 2, 3, 4], usize::MAX);
}

// T-26: a revoked session keeps a long-lived socket.

#[test]
fn test_attack_revoked_session_close_1008_mid_message_then_input_ignored() {
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&client_frame(0x1, false, b"half"));
    drop(conn.poll());
    conn.close(straumr_ws::CloseFrame::new(CloseCode::POLICY_VIOLATION, "session ended").unwrap())
        .unwrap();
    assert_eq!(&conn.output()[..4], [0x88, 0x0F, 0x03, 0xF0]);
    conn.wipe();
    let _feed_result = conn.feed(&client_frame(0x0, true, b" rest"));
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
}
