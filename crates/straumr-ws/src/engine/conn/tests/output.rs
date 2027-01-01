use super::*;

#[test]
fn test_send_wrong_state_refused() {
    let mut conn = Connection::server();
    conn.send_text_fragment("a", crate::engine::frame::Finality::More)
        .unwrap();
    assert!(matches!(
        conn.send_text("b"),
        Err(SendRefusal::FragmentInProgress {
            kind: MessageKind::Text
        })
    ));
    assert!(matches!(
        conn.send_binary_fragment(b"b", crate::engine::frame::Finality::Last),
        Err(SendRefusal::OtherKindInProgress)
    ));
    conn.send_text_fragment("c", crate::engine::frame::Finality::Last)
        .unwrap();
    conn.close(CloseCode::NORMAL).unwrap();
    assert!(matches!(
        conn.close(CloseCode::NORMAL),
        Err(SendRefusal::CloseAlreadySent)
    ));
    assert!(matches!(
        conn.send_ping(b""),
        Err(SendRefusal::CloseAlreadySent)
    ));
}

#[test]
fn test_send_over_send_frame_split_into_frames() {
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_limits(Limits::new().try_with_send_frame(200).unwrap())
        .server();
    let payload = vec![7u8; 450];
    let count = straumr_test_base::allocation_requests(|| conn.send_binary(&payload).unwrap());
    assert_eq!(count, 1, "one output allocation for all three frames");
    let out = conn.output().to_vec();
    let (h1, n1) = FrameHeader::decode(&out).unwrap().unwrap();
    assert_eq!(
        (h1.opcode(), h1.is_final(), h1.payload_len()),
        (Opcode::Binary, false, 200)
    );
    let rest = &out[n1 + 200..];
    let (h2, n2) = FrameHeader::decode(rest).unwrap().unwrap();
    assert_eq!(
        (h2.opcode(), h2.is_final(), h2.payload_len()),
        (Opcode::Continuation, false, 200)
    );
    let (h3, _) = FrameHeader::decode(&rest[n2 + 200..]).unwrap().unwrap();
    assert_eq!(
        (h3.opcode(), h3.is_final(), h3.payload_len()),
        (Opcode::Continuation, true, 50)
    );
}

#[test]
fn test_output_advance_compacts_written_prefix() {
    use crate::tuning::OUT_COMPACT;
    // Leave some bytes pending while crossing the compaction threshold.
    let budget = OUT_COMPACT * 2 + 4096;
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(budget as u64))
        .server();
    const FRAME: usize = 1000 + 4;
    for _ in 0..(OUT_COMPACT + 2).div_ceil(FRAME) {
        conn.send_binary(&[7; 1000]).unwrap();
    }
    let wire = conn.output().to_vec();
    let base = conn.output().as_ptr();
    conn.advance_output(OUT_COMPACT).unwrap();
    assert_eq!(conn.output().as_ptr(), base.wrapping_add(OUT_COMPACT));
    let written = (OUT_COMPACT + 1).max(wire.len() / 2 + 1);
    conn.advance_output(written - OUT_COMPACT).unwrap();
    assert_eq!(conn.output(), &wire[written..]);
    assert_eq!(
        conn.output().as_ptr(),
        base,
        "prefix retained past both thresholds"
    );
    // Fill again while the suffix is still queued.
    for _ in 0..(budget - conn.buffered_output()) / FRAME {
        conn.send_binary(&[3; 1000]).unwrap();
    }
    assert_eq!(conn.send_binary(&[3; 1000]), Err(SendRefusal::Busy));
    assert!(conn.output().starts_with(&wire[written..]));
    assert!(conn.buffered_output() <= budget);
    assert!(
        conn.memory_in_use()
            <= 2 * (budget + usize::try_from(Limits::CONTROL_HEADROOM).unwrap()) + OUT_COMPACT
    );
    conn.advance_output(conn.output().len()).unwrap();
    assert!(conn.output().is_empty());
}

#[test]
fn test_pong_unwritten_replaced_by_latest() {
    let mut conn = Connection::server();
    let mut wire = masked(0x9, true, b"one");
    wire.extend(masked(0x9, true, b"two"));
    assert_eq!(conn.feed(&wire), wire.len());
    assert!(matches!(conn.poll().unwrap(), Event::Ping(bytes) if bytes.as_ref()==b"one"));
    assert!(matches!(conn.poll().unwrap(), Event::Ping(bytes) if bytes.as_ref()==b"two"));
    assert_eq!(conn.output(), [0x8A, 0x03, b't', b'w', b'o']);
}

#[test]
fn protocol_contract_prepared_frames_respect_recipient_limit() {
    let limits = Limits::new().try_with_send_frame(125).unwrap();
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_limits(limits)
        .server();
    let data = [1; 126];
    let large = crate::engine::PreparedMessage::new(&data, &Default::default()).unwrap();
    assert_eq!(
        conn.send_prepared(&large),
        Err(SendRefusal::PreparedFrameTooLarge)
    );
    let (_, mut sender) = conn.poll_split().unwrap();
    assert_eq!(
        sender.send_prepared(&large),
        Err(SendRefusal::PreparedFrameTooLarge)
    );
    assert_eq!(conn.buffered_output(), 0);
    assert_eq!(conn.stats().messages_out, 0);
    let split = crate::engine::PreparedMessage::new(
        &data,
        &crate::engine::PreparationLimits::from(&limits),
    )
    .unwrap();
    conn.send_prepared(&split).unwrap();
    assert_eq!(conn.output(), split.as_bytes());
}

/// A client whose source of masking keys fails after the first batch.
fn client_with_one_batch() -> Connection {
    let first = std::sync::atomic::AtomicBool::new(true);
    let source = entropy_source(move |buf| {
        if !first.swap(false, std::sync::atomic::Ordering::Relaxed) {
            return Err(EntropyError::Os(9));
        }
        buf.fill(1);
        Ok(())
    });
    crate::engine::ConnectionOptions::new()
        .client_numbered(straumr_base::ids::ConnectionId::next(), source)
        .unwrap()
}

/// What a send accepted is written although the reply to a Ping or a Close,
/// or the Close of a failure, has no mask and is not.
#[test]
fn output_accepted_before_a_mask_failure_still_leaves() {
    for frame in [&[0x89, 0][..], &[0x88, 0], &[0x83, 0]] {
        let mut conn = client_with_one_batch();
        conn.send_text("kept").unwrap();
        let queued = conn.output().to_vec();
        conn.release_memory();
        conn.feed_all(frame);
        assert!(conn.poll().is_err());
        assert_eq!(conn.output(), queued);
        assert!(!conn.should_close_transport());
        conn.advance_output(queued.len()).unwrap();
        assert!(conn.output().is_empty());
        conn.output_flushed();
        assert!(conn.should_close_transport());
    }
}

/// RFC 6455 section 5.5.2: no Pong is owed once the peer's Close is here. One
/// written then can fail a closing handshake that is complete.
#[test]
fn an_unwritten_pong_ends_with_the_peers_close() {
    let wire = [masked(9, true, b"p"), masked(8, true, b"\x03\xe8")].concat();
    for (written, left) in [(0, &b""[..]), (1, b"\x01p")] {
        let mut conn = Connection::server();
        conn.close(CloseCode::NORMAL).unwrap();
        conn.advance_output(conn.output().len()).unwrap();
        conn.feed_all(&wire);
        assert!(matches!(conn.poll(), Ok(Event::Ping(bytes)) if bytes.as_ref()==b"p"));
        assert_eq!(conn.output(), b"\x8a\x01p");
        conn.advance_output(written).unwrap();
        assert!(matches!(conn.poll(), Ok(Event::Close(Some(_)))));
        // A frame that has begun to leave is never cut.
        assert_eq!(conn.output(), left);
        conn.advance_output(conn.output().len()).unwrap();
        conn.output_flushed();
        assert!(conn.should_close_transport());
    }
}

/// A Pong that waits for room must not turn up behind the last Close.
#[test]
fn a_deferred_pong_never_follows_the_last_close() {
    for (end, close) in [
        (masked(8, true, b"\x03\xe8"), [0x88_u8, 2, 0x03, 0xe8]),
        (vec![0x81, 0], [0x88, 2, 0x03, 0xea]),
    ] {
        let mut conn = crate::engine::ConnectionOptions::new()
            .with_limits(Limits::new().with_max_output(2))
            .server();
        for byte in 1..=3 {
            conn.feed_all(&masked(9, true, &[byte; 125]));
            assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
            if byte == 1 {
                conn.advance_output(1).unwrap();
            } else if byte == 2 {
                conn.send_text("").unwrap();
            }
        }
        let before = conn.output().to_vec();
        conn.feed_all(&end);
        // The peer's Close, or the frame that fails the connection.
        assert!(matches!(
            conn.poll(),
            Ok(Event::Close(_)) | Err(WsError::UnmaskedFrame)
        ));
        assert_eq!(conn.output(), [&before[..], &close].concat());
        conn.advance_output(conn.output().len()).unwrap();
        assert!(conn.output().is_empty());
        conn.output_flushed();
        assert!(conn.should_close_transport());
    }
}

#[test]
fn ping_mask_failure_is_visible_and_does_not_spin() {
    let mut conn = client_with_one_batch();
    let interval = core::time::Duration::from_millis(1);
    let interval = straumr_base::time::NonZeroDuration::new(interval).unwrap();
    let keepalive = crate::engine::Keepalive::new().with_ping_interval(interval);
    conn.set_keepalive(keepalive, Moment::ZERO);
    conn.release_memory();
    conn.on_time(Moment::ZERO).unwrap();
    assert_eq!(
        conn.on_time(Moment::from_millis(1)),
        Ok(Tick::PingFailed(SendRefusal::RandomUnavailable(
            EntropyError::Os(9)
        )))
    );
    assert!(conn.is_open());
    assert_eq!(conn.next_deadline(), None);
}

#[test]
fn protocol_contract_automatic_mask_failure_is_terminal() {
    for opcode in [0x89, 0x88] {
        #[cfg(feature = "tokio")]
        let reports = crate::reports::Reports::begin();
        let mut conn = client_with_one_batch();
        conn.release_memory();
        conn.feed_all(&[opcode, 0]);
        let error = conn.poll().unwrap_err();
        assert_eq!(error, WsError::ReplyMaskUnavailable(EntropyError::Os(9)));
        assert_eq!(error.close_code(), None);
        assert!(conn.output().is_empty());
        assert!(conn.should_close_transport());
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
        #[cfg(feature = "tokio")]
        {
            use crate::model::WsFailure;
            use crate::reports::Report;
            reports.expect(&[
                Report::EntropyUnavailable,
                Report::Failed(Role::Client, WsFailure::ReplyMaskUnavailable),
            ]);
        }
    }
}

#[test]
fn protocol_contract_latest_pong_survives_backpressure() {
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(2))
        .server();
    let ping = |conn: &mut Connection, byte| {
        conn.feed_all(&masked(9, true, &[byte; 125]));
        assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    };
    ping(&mut conn, 1);
    conn.advance_output(1).unwrap();
    ping(&mut conn, 2);
    conn.send_text("").unwrap();
    let before = conn.output().to_vec();
    for byte in 3..=7 {
        ping(&mut conn, byte);
        assert_eq!(conn.output(), before);
    }
    conn.advance_output(before.len()).unwrap();
    assert_eq!(conn.output(), [&[0x8a, 125][..], &[7; 125]].concat());
}
