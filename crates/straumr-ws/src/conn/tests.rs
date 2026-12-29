use super::lifecycle::{Phase, TransportEnd};
use crate::{
    CallRefusal, CloseCode, Keepalive, MessageKind, Millis, Tick,
    frame::{FrameHeader, Opcode, apply_mask},
};
use core::time::Duration;
use std::vec;
use straumr_crypto::rng::{RngError, entropy_source};

use super::*;

fn masked(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let opcode = Opcode::from_u8(opcode).unwrap();
    FrameHeader::new(opcode, fin, payload.len() as u64)
        .with_mask([1, 2, 3, 4])
        .encode(&mut out)
        .unwrap();
    let start = out.len();
    out.extend_from_slice(payload);
    apply_mask(&mut out[start..], [1, 2, 3, 4], 0);
    out
}

#[test]
fn keepalive_change_accounts_for_input_since_the_last_tick() {
    let mut conn = Connection::server();
    conn.feed_all(&masked(1, true, b"ready"));
    assert!(matches!(conn.poll(), Ok(Event::Text("ready"))));
    let rules = Keepalive::new().with_idle_timeout(Duration::from_millis(10));
    conn.set_keepalive(rules, Millis(30));
    assert_eq!(conn.next_deadline(), Some(Millis(40)));
    assert_eq!(conn.on_time(Millis(40)), Err(WsError::IdleTimeout));
}

#[test]
fn keepalive_change_starts_progress_before_the_first_tick() {
    let rules = Keepalive::new().with_message_timeout(Duration::from_millis(10));
    for wire in [masked(2, false, b"part"), vec![0x89]] {
        let mut conn = Connection::server();
        conn.feed_all(&wire);
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        conn.set_keepalive(rules, Millis(30));
        assert_eq!(conn.next_deadline(), Some(Millis(40)));
        assert_eq!(conn.on_time(Millis(40)), Err(WsError::MessageTimeout));
    }
}

#[test]
fn test_ending_starts_once_and_rounds_up() {
    let mut conn = Connection::server()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(100)));
    conn.close(CloseCode::NORMAL, "").unwrap();
    assert_eq!(conn.close_deadline(), None);
    assert!(!conn.ending_expired(Duration::MAX));
    conn.start_ending(Duration::from_micros(1_500));
    conn.start_ending(Duration::from_millis(50));
    conn = conn.with_keepalive(Keepalive::new());
    assert_eq!(conn.close_deadline(), Some(Millis(102)));
    assert_eq!(conn.next_deadline(), Some(Millis(102)));
    assert!(!conn.ending_expired(Duration::from_micros(101_999)));
    assert!(conn.ending_expired(Duration::from_millis(102)));
    // Observation alone must leave the late search possible.
    conn.expire_transport(false);
    assert_eq!(conn.state(), State::Closing);
    assert!(!conn.transport_end(Drain::Abandoned));
    conn.give_up(GiveUp::CloseTimeout);
    assert_eq!(conn.state(), State::Closed);
    assert!(conn.should_close_transport());
    assert_eq!(conn.next_deadline(), None);
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
}

#[test]
fn test_ending_without_a_timeout_never_expires() {
    let mut conn =
        Connection::server().with_keepalive(Keepalive::new().with_close_timeout(Duration::MAX));
    conn.close(CloseCode::NORMAL, "").unwrap();
    conn.start_ending(Duration::ZERO);
    assert_eq!(conn.close_deadline(), None);
    assert_eq!(conn.next_deadline(), None);
    assert!(!conn.ending_expired(Duration::MAX));
}

#[test]
fn test_ending_retains_a_saturated_deadline() {
    let mut conn = Connection::server()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(1)));
    conn.start_ending(Duration::from_millis(u64::MAX));
    conn.start_ending(Duration::ZERO);
    assert_eq!(conn.close_deadline(), Some(Millis(u64::MAX)));
    assert!(conn.ending_expired(Duration::from_millis(u64::MAX)));
}

#[test]
fn test_transport_end_distinguishes_handoff_flush_and_abandonment() {
    let mut server = Connection::server();
    let wire = masked(8, true, b"");
    assert_eq!(server.feed(&wire), wire.len());
    assert!(matches!(server.poll(), Ok(Event::Close(None))));
    server.start_ending(Duration::ZERO);
    assert!(!server.should_close_transport());
    server.advance_output(server.output().len()).unwrap();
    assert!(server.should_close_transport());
    assert_eq!(server.next_deadline(), None);
    assert_eq!(server.close_deadline(), Some(Millis(5000)));
    assert!(!server.transport_end(Drain::Pending));
    assert!(server.transport_end(Drain::Drained));

    let mut client = Connection::try_client().unwrap();
    assert_eq!(client.feed(&[0x88, 0]), 2);
    assert!(matches!(client.poll(), Ok(Event::Close(None))));
    client.advance_output(client.output().len()).unwrap();
    assert!(!client.transport_end(Drain::Drained));
    assert!(client.transport_end(Drain::Abandoned));
    assert_eq!(client.on_time(Millis(7)), Ok(Tick::Nothing));
    assert_eq!(client.on_time(Millis(5007)), Ok(Tick::Nothing));
    assert!(client.transport_end(Drain::Drained));
    assert!(client.should_close_transport());
}

#[test]
fn test_write_failure_deadline_while_parsing_buffered_input() {
    let mut conn = Connection::try_client().unwrap();
    conn.send_text("queued").unwrap();
    assert_eq!(conn.feed(&[0x81, 1, b'x']), 3);
    conn.start_ending(Duration::from_millis(42));
    assert_eq!(conn.next_deadline(), Some(Millis(5042)));
    assert!(matches!(conn.poll(), Ok(Event::Text("x"))));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.give_up(GiveUp::Transport);
    assert_eq!(conn.state(), State::Closed);
    assert!(conn.should_close_transport());
    assert_eq!(conn.next_deadline(), None);
    assert_eq!(
        conn.send_text("y"),
        Err(WsError::Refused(CallRefusal::ConnectionFailed))
    );
    assert!(matches!(
        conn.writer.session.phase,
        Phase::Closed {
            transport: TransportEnd::Broken,
            ..
        }
    ));
}

#[test]
fn replacing_limits_rechecks_the_entire_streaming_frame() {
    let frame = masked(2, true, &[7; 200]);
    for (limits, error) in [
        (
            Limits::new().try_with_max_frame(150).unwrap(),
            WsError::FrameTooLarge,
        ),
        (
            Limits::new()
                .try_with_max_frame(200)
                .unwrap()
                .with_max_message(150),
            WsError::MessageTooLarge,
        ),
    ] {
        let mut conn = Connection::server();
        conn.feed_all(&frame[..frame.len() - 100]);
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        let mut conn = conn.with_limits(limits);
        assert_eq!(conn.poll().unwrap_err(), error);
        assert_eq!(conn.output(), [0x88, 2, 0x03, 0xf1]);
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
    }
}

#[test]
fn replacing_limits_counts_fragments_and_pending_utf8() {
    let mut conn = Connection::server();
    conn.feed_all(&masked(1, false, b"a\xe2\x82"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    let mut conn = conn.with_limits(Limits::new().with_max_message(2));
    assert_eq!(conn.poll().unwrap_err(), WsError::MessageTooLarge);
}

#[test]
fn test_receive_streamed_and_fast_path_same_events() {
    let frame = masked(0x1, true, "κόσμε".as_bytes());
    let mut whole = Connection::server();
    assert_eq!(whole.feed(&frame), frame.len());
    assert!(matches!(whole.poll().unwrap(), Event::Text("κόσμε")));
    let mut bytewise = Connection::server();
    let mut got = None;
    for b in &frame {
        assert_eq!(bytewise.feed(core::slice::from_ref(b)), 1);
        if let Event::Text(t) = bytewise.poll().unwrap() {
            got = Some(std::string::String::from(t));
        }
    }
    assert_eq!(got.as_deref(), Some("κόσμε"));
}

#[test]
fn test_fragments_empty_pieces_delivered() {
    let mut conn = Connection::server();
    let mut wire = masked(0x1, false, b"");
    wire.extend(masked(0x0, false, b""));
    wire.extend(masked(0x0, true, b""));
    wire.extend(masked(0x2, true, b""));
    assert_eq!(conn.feed(&wire), wire.len());
    assert!(matches!(conn.poll().unwrap(), Event::Text("")));
    assert!(matches!(conn.poll().unwrap(), Event::Binary(b"")));
    assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
}

#[test]
fn send_after_eof_reports_failure_without_a_close_frame() {
    let mut conn = Connection::server();
    conn.feed_eof();
    assert_eq!(conn.poll().unwrap_err(), WsError::UnexpectedEof);
    assert!(conn.output().is_empty());
    assert_eq!(
        conn.send_text("x"),
        Err(WsError::Refused(CallRefusal::ConnectionFailed))
    );
}

#[test]
fn test_send_wrong_state_refused() {
    let mut conn = Connection::server();
    conn.send_text_fragment("a", false).unwrap();
    assert!(matches!(
        conn.send_text("b"),
        Err(WsError::Refused(CallRefusal::FragmentInProgress {
            kind: MessageKind::Text
        }))
    ));
    assert!(matches!(
        conn.send_binary_fragment(b"b", true),
        Err(WsError::Refused(CallRefusal::OtherKindInProgress))
    ));
    conn.send_text_fragment("c", true).unwrap();
    assert!(matches!(
        conn.close(CloseCode::NO_STATUS, ""),
        Err(WsError::Refused(CallRefusal::CloseCodeNotSendable))
    ));
    let long = "x".repeat(124);
    assert!(matches!(
        conn.close(CloseCode::NORMAL, &long),
        Err(WsError::Refused(CallRefusal::ReasonTooLong))
    ));
    conn.close(CloseCode::NORMAL, "").unwrap();
    assert!(matches!(
        conn.close(CloseCode::NORMAL, ""),
        Err(WsError::Refused(CallRefusal::CloseAlreadySent))
    ));
    assert!(matches!(
        conn.send_ping(b""),
        Err(WsError::Refused(CallRefusal::CloseAlreadySent))
    ));
}

#[test]
fn test_send_over_send_frame_split_into_frames() {
    let mut conn =
        Connection::server().with_limits(Limits::new().try_with_send_frame(200).unwrap());
    let payload = vec![7u8; 450];
    let count = straumr_test_support::allocations(|| conn.send_binary(&payload).unwrap());
    assert_eq!(count, 1, "one output allocation for all three frames");
    let out = conn.output().to_vec();
    let (h1, n1) = FrameHeader::decode(&out).unwrap().unwrap();
    assert_eq!(
        (h1.opcode, h1.fin, h1.payload_len),
        (Opcode::Binary, false, 200)
    );
    let rest = &out[n1 + 200..];
    let (h2, n2) = FrameHeader::decode(rest).unwrap().unwrap();
    assert_eq!(
        (h2.opcode, h2.fin, h2.payload_len),
        (Opcode::Continuation, false, 200)
    );
    let (h3, _) = FrameHeader::decode(&rest[n2 + 200..]).unwrap().unwrap();
    assert_eq!(
        (h3.opcode, h3.fin, h3.payload_len),
        (Opcode::Continuation, true, 50)
    );
}

#[test]
fn test_output_advance_compacts_written_prefix() {
    use crate::tuning::OUT_COMPACT;
    // Leave some bytes pending while crossing the compaction threshold.
    let budget = OUT_COMPACT * 2 + 4096;
    let mut conn = Connection::server().with_limits(Limits::new().with_max_output(budget as u64));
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
    assert_eq!(conn.send_binary(&[3; 1000]), Err(WsError::OutputFull));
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
fn test_reassembly_large_buffer_released_after_delivery() {
    let mut conn = Connection::server();
    // Two 1 MiB fragments plus one byte: the reassembly buffer grows
    // past Limits::DEFAULT_RETAIN and must be released after delivery.
    let payload = vec![b'a'; Limits::DEFAULT_RETAIN];
    let mut wire = masked(0x2, false, &payload);
    wire.extend(masked(0x0, false, &payload));
    wire.extend(masked(0x0, true, b"z"));
    let mut fed = 0;
    let mut seen = false;
    while !seen {
        fed += conn.feed(&wire[fed..]);
        match conn.poll().unwrap() {
            Event::Binary(b) => {
                assert_eq!(b.len(), 2 * payload.len() + 1);
                seen = true;
            }
            Event::NeedInput => {}
            other => panic!("{other:?}"),
        }
    }
    assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
    assert_eq!(conn.reader.data.msg.capacity(), 0);
}

#[test]
fn protocol_contract_complete_buffered_frames_do_not_time_out() {
    #[cfg(feature = "tokio")]
    let reports = crate::reports::Reports::begin();
    let mut conn =
        Connection::server().with_keepalive(Keepalive::new().with_message_timeout(Duration::ZERO));
    conn.feed_all(&[masked(1, true, b"a"), masked(1, true, b"b")].concat());
    assert!(matches!(conn.poll(), Ok(Event::Text("a"))));
    assert_eq!(conn.next_deadline(), None);
    assert_eq!(conn.check_progress(Duration::ZERO), Ok(()));
    assert!(matches!(conn.poll(), Ok(Event::Text("b"))));
    conn.feed_all(&masked(9, true, b"ab")[..7]);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(
        conn.check_progress(Duration::ZERO),
        Err(WsError::MessageTimeout)
    );
    #[cfg(feature = "tokio")]
    {
        use crate::reports::Report;
        use straumr_diagnostics::WsFailure;
        reports.expect(&[Report::Failed(Role::Server, WsFailure::MessageTimeout)]);
    }
}

#[test]
fn protocol_contract_positive_timers_never_truncate_to_zero() {
    let short = Duration::from_nanos(1);
    let mut conn = Connection::server().with_keepalive(
        Keepalive::new()
            .with_ping_interval(crate::NonZeroDuration::new(short).unwrap())
            .with_idle_timeout(Duration::from_micros(1001)),
    );
    assert_eq!(conn.on_time(Millis(10)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(11)));
    assert_eq!(conn.on_time(Millis(11)), Ok(Tick::PingQueued));
    assert_eq!(conn.on_time(Millis(12)), Err(WsError::IdleTimeout));

    let mut conn =
        Connection::server().with_keepalive(Keepalive::new().with_message_timeout(short));
    conn.feed_all(&[0x81]);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(1)), Err(WsError::MessageTimeout));

    let mut conn = Connection::server().with_keepalive(Keepalive::new().with_close_timeout(short));
    conn.close(CloseCode::NORMAL, "").unwrap();
    assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(1)), Err(WsError::CloseTimeout));
    assert!(conn.output().is_empty());
}

#[test]
fn protocol_contract_prepared_frames_respect_recipient_limit() {
    let limits = Limits::new().try_with_send_frame(125).unwrap();
    let mut conn = Connection::server().with_limits(limits);
    let data = [1; 126];
    let large = crate::PreparedMessage::binary(&data);
    assert!(matches!(
        conn.send_prepared(&large),
        Err(WsError::Refused(_))
    ));
    let (_, mut sender) = conn.poll_split().unwrap();
    assert!(matches!(
        sender.send_prepared(&large),
        Err(WsError::Refused(_))
    ));
    assert_eq!(conn.buffered_output(), 0);
    assert_eq!(conn.stats().messages_out, 0);
    let split = crate::PreparedMessage::binary_with(&data, &limits);
    conn.send_prepared(&split).unwrap();
    assert_eq!(conn.output(), split.as_bytes());
}

#[test]
fn protocol_contract_only_client_initiates_extension_close() {
    let mut server = Connection::server();
    assert_eq!(
        server.close(CloseCode::MANDATORY_EXTENSION, ""),
        Err(WsError::Refused(CallRefusal::CloseCodeNotSendable))
    );
    assert!(server.output().is_empty());
    let mut client = Connection::try_client().unwrap();
    client.close(CloseCode::MANDATORY_EXTENSION, "foo").unwrap();
    server.feed_all(client.output());
    assert!(matches!(server.poll(), Ok(Event::Close(Some(_)))));
    client.feed_all(server.output());
    assert!(matches!(client.poll(), Ok(Event::Close(Some(_)))));
}

#[test]
fn protocol_contract_early_close_errors() {
    for (body, prefix, error) in [
        (&b"x"[..], 0, WsError::InvalidClosePayload),
        (b"\x03\xeeabc", 2, WsError::InvalidCloseCode),
        (b"\x03\xe8a\xffb", 4, WsError::InvalidUtf8),
    ] {
        let mut conn = Connection::server();
        let frame = masked(8, true, body);
        conn.feed_all(&frame[..6 + prefix]);
        assert_eq!(conn.poll().unwrap_err(), error);
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
        let stats = conn.stats();
        assert_eq!(
            (stats.frames_in, stats.closes_in, stats.data_frames_in()),
            (1, 1, 0)
        );
    }
    let frame = masked(8, true, b"\x03\xe8\xc3\xa9");
    let mut conn = Connection::server();
    conn.feed_all(&frame[..9]);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.feed_all(&frame[9..]);
    assert!(matches!(
        conn.poll(),
        Ok(Event::Close(Some(CloseFrame { reason: "é", .. })))
    ));
}

#[test]
fn protocol_contract_release_abandoned_input() {
    let mut conn = Connection::server();
    conn.feed_all(&masked(2, false, &[7; 4096]));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.feed_all(&[masked(8, true, b""), masked(1, true, b"ignored")].concat());
    assert!(matches!(conn.poll(), Ok(Event::Close(None))));
    conn.advance_output(conn.output().len()).unwrap();
    conn.release_memory();
    assert_eq!(conn.memory_in_use(), 0);
    assert_eq!(conn.feed(b"ignored"), 0);
    assert!(conn.read_buf().is_empty());
}

#[test]
fn protocol_contract_eof_cannot_be_undone() {
    let mut conn = Connection::server();
    conn.feed_eof();
    conn.feed_all(&masked(8, true, b""));
    assert_eq!(conn.poll().unwrap_err(), WsError::UnexpectedEof);
}

/// A client whose source of masking keys fails after the first batch.
fn client_with_one_batch() -> Connection {
    let first = std::sync::atomic::AtomicBool::new(true);
    Connection::try_client_with_entropy(entropy_source(move |buf| {
        if !first.swap(false, std::sync::atomic::Ordering::Relaxed) {
            return Err(RngError::Os(9));
        }
        buf.fill(1);
        Ok(())
    }))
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
        conn.close(CloseCode::NORMAL, "").unwrap();
        conn.advance_output(conn.output().len()).unwrap();
        conn.feed_all(&wire);
        assert!(matches!(conn.poll(), Ok(Event::Ping(bytes)) if bytes.as_ref()==b"p"));
        assert_eq!(conn.output(), b"\x8a\x01p");
        conn.advance_output(written).unwrap();
        assert!(matches!(conn.poll(), Ok(Event::Close(Some(_)))));
        // A frame that has begun to leave is never cut.
        assert_eq!(conn.output(), left);
        conn.advance_output(conn.output().len()).unwrap();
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
        let mut conn = Connection::server().with_limits(Limits::new().with_max_output(2));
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
        assert!(conn.should_close_transport());
    }
}

#[test]
fn ping_mask_failure_is_visible_and_does_not_spin() {
    let mut conn =
        client_with_one_batch().with_keepalive(crate::Keepalive::new().with_ping_interval(
            crate::NonZeroDuration::new(core::time::Duration::from_millis(1)).unwrap(),
        ));
    conn.release_memory();
    conn.on_time(Millis(0)).unwrap();
    assert_eq!(
        conn.on_time(Millis(1)),
        Ok(Tick::PingFailed(WsError::RandomUnavailable(RngError::Os(
            9
        ))))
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
        assert_eq!(error, WsError::ReplyMaskUnavailable(RngError::Os(9)));
        assert_eq!(error.close_code(), Some(CloseCode::ABNORMAL));
        assert!(conn.output().is_empty());
        assert!(conn.should_close_transport());
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
        #[cfg(feature = "tokio")]
        {
            use crate::reports::Report;
            use straumr_diagnostics::WsFailure;
            reports.expect(&[
                Report::EntropyUnavailable,
                Report::Failed(Role::Client, WsFailure::ReplyMaskUnavailable),
            ]);
        }
    }
}

#[test]
fn protocol_contract_latest_pong_survives_backpressure() {
    let mut conn = Connection::server().with_limits(Limits::new().with_max_output(2));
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

#[global_allocator]
static COUNTING: straumr_test_support::Counting = straumr_test_support::Counting;

#[test]
fn receive_growing_messages_reuse_both_buffers() {
    for opcode in [1, 2] {
        for (fragmented, retain) in [(false, 4096), (true, 4096), (true, 64)] {
            let mut conn = Connection::server()
                .with_limits(Limits::new().with_retain(retain).with_max_message(1500));
            let mut into = Vec::new();
            let frames: Vec<_> = (1000..=1500)
                .map(|len| {
                    let payload = vec![b'x'; len];
                    if fragmented {
                        let mut wire = masked(opcode, false, &payload[..500]);
                        wire.extend(masked(0, true, &payload[500..]));
                        wire
                    } else {
                        masked(opcode, true, &payload)
                    }
                })
                .collect();
            let _ = conn.read_buf();
            let count = straumr_test_support::allocations(|| {
                for (i, wire) in frames.iter().enumerate() {
                    assert_eq!(conn.feed(wire), wire.len());
                    assert!(matches!(conn.poll_into(&mut into), Ok(Polled::Message(_))));
                    assert_eq!(into.len(), 1000 + i);
                    assert!(into.capacity() <= 1500);
                    assert!(into.iter().all(|&b| b == b'x'));
                }
            });
            if retain == 64 {
                // Neither swapped allocation survives to the next reassembly.
                assert!(count >= frames.len());
            } else {
                // A direct copy grows one buffer. Fragmentation fills two
                // alternating buffers, each starting with a half message.
                let limit = if fragmented { 6 } else { 2 };
                assert!(
                    count <= limit,
                    "{opcode} fragmented={fragmented}: {count} allocations"
                );
            }
        }
    }
}

#[test]
fn receive_promotes_full_reads_only_and_keeps_partial_control() {
    let mut conn = Connection::server();
    let window = conn.read_buf().len();
    assert_eq!(window, 4096);
    let mut wire = masked(2, true, &vec![1; window - 9]);
    let ping = masked(9, true, b"hi");
    wire.push(ping[0]);
    assert_eq!(wire.len(), window);
    conn.read_buf().copy_from_slice(&wire);
    conn.commit(window).unwrap();
    assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.read_buf().len(), 2 * window - 1);
    assert_eq!(conn.read_buf().len(), 2 * window - 1);
    assert_eq!(conn.feed(&ping[1..]), ping.len() - 1);
    assert!(matches!(conn.poll(), Ok(Event::Ping(bytes)) if bytes.as_ref()==b"hi"));
    conn.release_memory();
    assert_eq!(conn.read_buf().len(), window);

    let frame = masked(2, true, &vec![1; window - 8]);
    for chunk in frame.chunks(1) {
        assert_eq!(conn.feed(chunk), 1);
    }
    assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
    assert_eq!(conn.read_buf().len(), window);
    conn.feed_all(&frame);
    assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.read_buf().len(), 2 * window);
}

/// Whatever the next call is, a window over `retain` goes once it is read to its end, and
/// what the last event lent goes with it only if it was in there.
#[test]
fn a_drained_input_window_follows_retain() {
    let message = masked(2, true, &[7; 50_000]);
    for retain in [0, 4096, 60_000] {
        let limits = Limits::new().with_retain(retain);
        let used = || {
            let mut conn = Connection::server().with_limits(limits);
            conn.feed_all(&message);
            assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
            assert!(conn.memory_in_use() > retain, "it is lent");
            conn
        };
        let mut conn = used();
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        assert_eq!(conn.memory_in_use(), 0);
        let mut conn = used();
        assert_eq!(conn.read_buf().len(), 4096);
        assert_eq!(conn.detach_message(&mut Vec::new()).unwrap(), None);
        let mut conn = used();
        assert_eq!(conn.feed(&masked(9, true, b"")), 6);
        assert_eq!(conn.memory_in_use(), 4096);
        assert!(matches!(conn.poll(), Ok(Event::Ping(bytes)) if bytes.as_ref()==b""));
        let mut conn = used();
        let mut into = Vec::new();
        assert_eq!(
            conn.detach_message(&mut into).unwrap(),
            Some(MessageKind::Binary)
        );
        assert_eq!(into, [7; 50_000]);
    }
    // One that is not over it stays, and so does no input past the limit of the buffer.
    let mut conn = Connection::server();
    conn.feed_all(&message);
    while !matches!(conn.poll(), Ok(Event::NeedInput)) {}
    assert_eq!(conn.memory_in_use(), 64 << 10);
    conn.feed_all(&masked(2, true, &vec![7; 1 << 20]));
    while !matches!(conn.poll(), Ok(Event::NeedInput)) {}
    assert_eq!(conn.memory_in_use(), 0);

    // A reassembled message is not in there.
    let mut conn = Connection::server().with_limits(Limits::new().with_retain(0));
    conn.feed_all(&[masked(1, false, b"a"), masked(0, true, b"b")].concat());
    assert!(matches!(conn.poll(), Ok(Event::Text("ab"))));
    let _ = conn.read_buf();
    let mut into = Vec::new();
    assert_eq!(
        conn.detach_message(&mut into).unwrap(),
        Some(MessageKind::Text)
    );
    assert_eq!(into, b"ab");
}

/// The caller has written into the window and not said so yet.
#[test]
fn an_uncommitted_input_window_is_never_freed() {
    let ping = masked(9, true, b"hi");
    for poll in [false, true] {
        let mut conn = Connection::server().with_limits(Limits::new().with_retain(0));
        for _ in 0..2 {
            conn.read_buf()[..ping.len()].copy_from_slice(&ping);
            if poll {
                assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
            } else {
                assert_eq!(conn.read_buf().len(), 4096);
            }
            conn.commit(ping.len()).unwrap();
            assert!(matches!(conn.poll(), Ok(Event::Ping(bytes)) if bytes.as_ref()==b"hi"));
        }
    }
}

/// Without this the window of a large message would begin anew at every read of it.
#[test]
fn an_input_window_grows_within_a_message_whatever_retain_is() {
    let mut conn = Connection::server().with_limits(Limits::new().with_retain(0));
    // It ends with the window, between two fragments.
    let first = masked(2, false, &[1; 4096 - 8]);
    conn.read_buf().copy_from_slice(&first);
    conn.commit(first.len()).unwrap();
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.read_buf().len(), 8192);
    assert_eq!(conn.feed(&masked(9, true, b"hi")), 8);
    assert!(matches!(conn.poll(), Ok(Event::Ping(bytes)) if bytes.as_ref()==b"hi"));
    conn.advance_output(conn.output().len()).unwrap();
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.read_buf().len(), 8192);
    assert_eq!(conn.feed(&masked(0, true, b"")), 6);
    assert!(matches!(conn.poll(), Ok(Event::Binary(data)) if data.len() == 4088));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.memory_in_use(), 0);
}

#[test]
fn receive_large_frames_use_bounded_intermediate_storage() {
    let mut conn = Connection::server();
    let wire = masked(2, true, &vec![7; 1 << 20]);
    for expected in [20, 17] {
        let mut rest = &wire[..];
        let mut reads = 0;
        while !rest.is_empty() {
            let buf = conn.read_buf();
            let n = rest.len().min(buf.len());
            assert_ne!(n, 0);
            buf[..n].copy_from_slice(&rest[..n]);
            conn.commit(n).unwrap();
            reads += 1;
            rest = &rest[n..];
            if rest.is_empty() {
                let Polled::Message(Message::Binary(data)) = conn.poll_message().unwrap() else {
                    panic!("missing owned message");
                };
                assert_eq!(data.len(), 1 << 20);
                assert!(data.iter().all(|&b| b == 7));
            } else {
                assert!(matches!(conn.poll_message(), Ok(Polled::NeedInput)));
                if expected == 17 && reads == 1 {
                    assert_eq!(conn.reader.data.msg.capacity(), 128 << 10);
                }
            }
        }
        assert_eq!(reads, expected);
        assert!(matches!(conn.poll_message(), Ok(Polled::NeedInput)));
    }
}

#[test]
fn receive_owned_text_across_move_threshold() {
    for len in 4095..=4097 {
        let text = "\u{1f642}".repeat(len / 4) + &"x".repeat(len % 4);
        for fragmented in [false, true] {
            let mut conn = Connection::server();
            let wire = if fragmented {
                let mut wire = masked(1, false, &text.as_bytes()[..3]);
                wire.extend(masked(9, true, b"hi"));
                wire.extend(masked(0, true, &text.as_bytes()[3..]));
                wire
            } else {
                masked(1, true, text.as_bytes())
            };
            conn.feed_all(&wire);
            if fragmented {
                assert!(matches!(
                    conn.poll_into(&mut Vec::new()),
                    Ok(Polled::Message(_))
                ));
            }
            assert!(
                matches!(conn.poll_message(), Ok(Polled::Message(Message::Text(s))) if s == text)
            );
            assert_eq!(conn.detach_message(&mut Vec::new()).unwrap(), None);
        }
    }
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
    assert_eq!(conn.reader.buffered(), read.len() + 1024);
}
