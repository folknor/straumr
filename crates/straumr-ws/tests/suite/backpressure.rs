//! The output budget and its control headroom (slow consumers), split
//! borrows, detaching messages, prepared messages, counters, and wiping.

use crate::common;

use common::{client_frame, decode_frames, drive};
use straumr_ws::frame::ControlPayload;
use straumr_ws::{
    CloseCode, Connection, ConnectionOptions, Event, Limits, Message, MessageKind, OwnedCloseFrame,
    PreparedMessage, SendRefusal, State, frame::Opcode,
};

fn budgeted(bytes: u64) -> Connection {
    ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(bytes))
        .server()
}

#[test]
fn test_output_budget_exact_fit_accepted_one_more_refused() {
    let mut conn = budgeted(1000);
    // 2-byte header + 126-byte payload uses the 16-bit length: 4 + 996.
    conn.send_binary(&[0; 996]).unwrap();
    assert_eq!(conn.buffered_output(), 1000);
    let before = conn.output().to_vec();
    assert_eq!(conn.send_binary(&[]), Err(SendRefusal::Busy));
    assert_eq!(conn.send_text("x"), Err(SendRefusal::Busy));
    assert_eq!(conn.send_ping(b""), Err(SendRefusal::Busy));
    assert_eq!(conn.stats().messages_out, 1);
    assert_eq!(conn.output(), before, "a refused send changes nothing");
    assert!(conn.is_open());
}

#[test]
fn test_output_budget_close_and_pong_use_headroom() {
    let mut conn = budgeted(1000);
    conn.send_binary(&[0; 996]).unwrap();
    // A Ping arrives: its Pong is queued in the headroom.
    let _feed_result = conn.feed(&client_frame(0x9, true, &[7; 125]));
    assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    assert_eq!(conn.buffered_output(), 1000 + 127);
    // A Close with the longest reason still fits.
    conn.close(straumr_ws::CloseFrame::new(CloseCode::TRY_AGAIN_LATER, &"r".repeat(123)).unwrap())
        .unwrap();
    assert_eq!(conn.buffered_output(), 1000 + 127 + 127);
    let frames = decode_frames(conn.output());
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[1].0, Opcode::Pong);
    assert_eq!(frames[2].0, Opcode::Close);
}

#[test]
fn test_output_budget_ping_flood_unread_stays_bounded() {
    let mut conn = budgeted(1000);
    conn.send_binary(&[0; 996]).unwrap();
    let mut wire = Vec::new();
    for i in 0..10_000u32 {
        wire.extend_from_slice(&client_frame(0x9, true, &i.to_be_bytes()));
    }
    let pieces: Vec<&[u8]> = wire.chunks(4096).collect();
    for piece in pieces {
        let mut rest = piece;
        while !rest.is_empty() {
            let n = conn.feed(rest);
            rest = &rest[n..];
            while let Ok(Event::Ping(_)) = conn.poll() {}
        }
    }
    // One Pong, the latest, after the data.
    let frames = decode_frames(conn.output());
    assert_eq!(frames.len(), 2);
    assert_eq!(
        frames[1],
        (Opcode::Pong, true, 9_999u32.to_be_bytes().to_vec())
    );
    assert!(conn.buffered_output() as u64 <= 1000 + Limits::CONTROL_HEADROOM);
}

#[test]
fn test_output_budget_drain_then_send_again() {
    let mut conn = budgeted(1000);
    conn.send_binary(&[0; 996]).unwrap();
    assert_eq!(conn.send_text("x"), Err(SendRefusal::Busy));
    conn.advance_output(500).unwrap();
    conn.send_text("x").unwrap();
    // Fragments are refused whole too.
    assert_eq!(
        conn.send_binary_fragment(&[0; 600], false),
        Err(SendRefusal::Busy)
    );
    assert!(conn.can_send());
}

#[test]
fn test_output_budget_exact_after_the_queue_was_compacted() {
    // Written bytes are cut off the front of a long queue; where the caller's
    // frames end moves with them.
    let mut conn = budgeted(100_000);
    for _ in 0..99 {
        conn.send_binary(&[0; 1000]).unwrap();
    }
    conn.advance_output(70_000).unwrap();
    let pending = 99 * 1004 - 70_000;
    let _feed_result = conn.feed(&client_frame(0x9, true, &[7; 125]));
    assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    assert_eq!(conn.buffered_output(), pending + 127);
    let fits = 100_000 - pending - 10;
    assert_eq!(conn.send_binary(&vec![0; fits + 1]), Err(SendRefusal::Busy));
    conn.send_binary(&vec![0; fits]).unwrap();
}

#[test]
fn test_output_budget_lifted_accepts_anything() {
    let mut conn = budgeted(u64::MAX);
    conn.send_binary(&vec![0; 1 << 20]).unwrap();
    conn.send_binary(&vec![0; 1 << 20]).unwrap();
}

#[test]
fn test_poll_split_reply_while_holding_message() {
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&client_frame(0x1, true, b"ping me"));
    let (event, mut sender) = conn.poll_split().unwrap();
    match event {
        Event::Text(text) => sender.send_text(text).unwrap(),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        decode_frames(conn.output()),
        [(Opcode::Text, true, b"ping me".to_vec())]
    );
}

#[test]
fn test_detach_message_matches_event_both_paths() {
    // Single frame, lent from the input buffer: copied.
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&client_frame(0x2, true, &[1, 2, 3]));
    assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
    let mut owned = vec![9; 10];
    assert_eq!(
        conn.detach_message(&mut owned).unwrap(),
        Some(MessageKind::Binary)
    );
    assert_eq!(owned, [1, 2, 3]);
    // Reassembled: swapped, no copy.
    let mut conn = Connection::server();
    let mut wire = client_frame(0x1, false, b"Hel");
    wire.extend_from_slice(&client_frame(0x0, true, b"lo"));
    let _feed_result = conn.feed(&wire);
    assert!(matches!(conn.poll(), Ok(Event::Text("Hello"))));
    let mut owned = Vec::with_capacity(1000);
    let old = owned.as_ptr();
    assert_eq!(
        conn.detach_message(&mut owned).unwrap(),
        Some(MessageKind::Text)
    );
    assert_eq!(owned, b"Hello");
    assert_ne!(owned.as_ptr(), old);
    // Not after a control frame, and not twice.
    let _feed_result = conn.feed(&client_frame(0x9, true, b""));
    assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    assert_eq!(conn.detach_message(&mut owned).unwrap(), None);
    assert_eq!(owned, b"Hello", "nothing changes on None");
    // The next message still arrives whole after a swap.
    let _feed_result = conn.feed(&client_frame(0x1, false, b"a"));
    let _feed_result = conn.feed(&client_frame(0x0, true, b"b"));
    let mut got = None;
    for _ in 0..4 {
        if let Ok(Event::Text(t)) = conn.poll() {
            got = Some(t.to_string());
            break;
        }
    }
    assert_eq!(got.as_deref(), Some("ab"));
}

#[test]
fn test_detach_message_after_feed_refused() {
    let mut conn = ConnectionOptions::new()
        .with_limits(Limits::new().try_with_input_buffer(256).unwrap())
        .server();
    let frame = client_frame(0x2, true, &[5; 100]);
    let _feed_result = conn.feed(&frame);
    assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
    // Feeding may compact the buffer under the lent bytes.
    let _feed_result = conn.feed(&[0; 200]);
    let mut owned = Vec::new();
    assert_eq!(conn.detach_message(&mut owned).unwrap(), None);
}

#[test]
fn test_prepared_message_broadcast_and_refusals() {
    let msg = PreparedMessage::new(
        &"x".repeat(300),
        &straumr_ws::PreparationLimits::from(&Limits::new().try_with_send_frame(125).unwrap()),
    )
    .unwrap();
    let mut a = Connection::server();
    let mut b = Connection::server();
    a.send_prepared(&msg).unwrap();
    b.send_prepared(&msg).unwrap();
    assert_eq!(a.output(), b.output());
    // A client reading it gets the whole text.
    let mut client = straumr_test_ws::client([3; 32]);
    let (events, _) = drive(&mut client, &[a.output()], false);
    assert_eq!(events, [common::Ev::Text("x".repeat(300))]);
    // Refused for a client, during fragments, past the budget.
    assert!(matches!(
        client.send_prepared(&msg),
        Err(straumr_ws::SendRefusal::ClientCannotSendPrepared)
    ));
    let mut c = Connection::server();
    c.send_text_fragment("a", false).unwrap();
    assert!(matches!(
        c.send_prepared(&msg),
        Err(straumr_ws::SendRefusal::FragmentInProgress { .. })
    ));
    let mut d = budgeted(100);
    assert_eq!(
        d.send_prepared(&msg),
        Err(SendRefusal::TooLarge {
            size: msg.encoded_len(),
            limit: 100
        })
    );
    assert_eq!(a.stats().messages_out, 1);
}

#[test]
fn test_send_owned_messages_and_to_message() {
    let mut conn = Connection::server();
    for m in [
        Message::from("t"),
        Message::from(&[1u8][..]),
        Message::Ping(ControlPayload::new(&[2]).unwrap()),
        Message::Pong(ControlPayload::new(&[3]).unwrap()),
        Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::NORMAL, "bye").unwrap(),
        )),
    ] {
        conn.send(&m).unwrap();
    }
    let ops: Vec<_> = decode_frames(conn.output())
        .into_iter()
        .map(|f| f.0)
        .collect();
    assert_eq!(
        ops,
        [
            Opcode::Text,
            Opcode::Binary,
            Opcode::Ping,
            Opcode::Pong,
            Opcode::Close
        ]
    );
    assert!(matches!(
        conn.send(Message::Close(None)),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));

    let mut server = Connection::server();
    let _feed_result = server.feed(&client_frame(0x8, true, &[0x03, 0xE8, b'o', b'k']));
    let event = server.poll().unwrap();
    assert_eq!(
        event.to_message().unwrap(),
        Some(Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::NORMAL, "ok").unwrap()
        )))
    );
}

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
fn exact_fragment_budgets_match_prepared_and_masked_wire() {
    // Independent wire sizes at both extended-length boundaries, an
    // exact multiple, an empty message, and a short final fragment.
    for (max, len, headers, count) in [
        (125, 0, 2, 1),
        (125, 250, 4, 2),
        (126, 251, 6, 2),
        (126, 252, 8, 2),
        (65_535, 65_535, 4, 1),
        (65_536, 65_662, 14, 2),
    ] {
        let payload = vec![9; len];
        let limits = Limits::new().try_with_send_frame(max).unwrap();
        let prepared =
            PreparedMessage::new(&payload, &straumr_ws::PreparationLimits::from(&limits)).unwrap();
        assert_eq!(prepared.encoded_len(), len + headers);
        assert_eq!(prepared.is_empty(), payload.is_empty());
        assert_eq!(
            PreparedMessage::new(
                &payload,
                &straumr_ws::PreparationLimits::from(&limits).with_max_encoded(len + headers)
            ),
            Ok(prepared.clone())
        );
        assert_eq!(
            PreparedMessage::new(
                &payload,
                &straumr_ws::PreparationLimits::from(&limits).with_max_encoded(len + headers - 1)
            ),
            Err(straumr_ws::ValueError::TooLarge)
        );
        for masked in [false, true] {
            let expected = len + headers + if masked { count * 4 } else { 0 };
            let endpoint = |limits| {
                let mut conn = if masked {
                    straumr_test_ws::client([4; 32])
                } else {
                    Connection::server()
                };
                conn.set_limits(limits);
                conn
            };
            let mut short = endpoint(limits.with_max_output(expected as u64 - 1));
            assert_eq!(
                short.send_binary(&payload),
                Err(SendRefusal::TooLarge {
                    size: expected,
                    limit: expected as u64 - 1
                })
            );
            assert!(short.output().is_empty());
            let mut exact = endpoint(limits.with_max_output(expected as u64));
            exact.send_binary(&payload).unwrap();
            assert_eq!(exact.output().len(), expected);
            if !masked {
                assert_eq!(exact.output(), prepared.as_bytes());
            }
            let frames = decode_frames(exact.output());
            assert_eq!(frames.len(), count);
            for (i, (opcode, fin, _)) in frames.iter().enumerate() {
                assert_eq!(
                    *opcode,
                    if i == 0 {
                        Opcode::Binary
                    } else {
                        Opcode::Continuation
                    }
                );
                assert_eq!(*fin, i + 1 == count);
            }
        }
    }
}

#[test]
fn control_payload_checks_the_wire_limit_before_queueing() {
    let max = ControlPayload::new(&[7; 125]).unwrap();
    assert_eq!(max.as_ref(), &[7; 125]);
    assert_eq!(
        ControlPayload::new(&[0; 126]),
        Err(straumr_ws::ValueError::Invalid(
            straumr_ws::InvalidControl::ControlTooLong
        ))
    );
    assert_eq!(
        straumr_ws::frame::ControlRef::new(&[0; 126])
            .map_err(straumr_ws::ValueError::from)
            .and_then(|bytes| Event::Ping(bytes).to_message().map_err(Into::into)),
        Err(straumr_ws::ValueError::Invalid(
            straumr_ws::InvalidControl::ControlTooLong
        ))
    );
    assert_eq!(
        straumr_ws::frame::ControlRef::new(&[0; 126])
            .map_err(straumr_ws::ValueError::from)
            .and_then(|bytes| Event::Pong(bytes).to_message().map_err(Into::into)),
        Err(straumr_ws::ValueError::Invalid(
            straumr_ws::InvalidControl::ControlTooLong
        ))
    );
    let mut server = Connection::server();
    for message in [Message::Ping(max.clone()), Message::Pong(max)] {
        server.send(&message).unwrap();
    }
    assert_eq!(server.buffered_output(), 254);
}

#[test]
fn failed_mask_refill_rolls_back_fragments_and_keeps_pong_replaceable() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use straumr_base::entropy::{EntropyError, entropy_source};

    let draws = AtomicUsize::new(0);
    let batch = std::sync::Arc::new(std::sync::OnceLock::new());
    let first = std::sync::Arc::clone(&batch);
    let source = entropy_source(move |bytes| {
        first.get_or_init(|| bytes.len());
        if draws.fetch_add(1, Ordering::Relaxed) == 1 {
            return Err(EntropyError::Unavailable);
        }
        bytes.fill(7);
        Ok(())
    });
    let mut client = ConnectionOptions::new()
        .with_limits(Limits::new().try_with_send_frame(125).unwrap())
        .client_numbered(straumr_ws::ConnectionId::next(), source)
        .unwrap();

    client.feed_all(&common::server_frame(0x9, true, b"first"));
    assert!(matches!(client.poll(), Ok(Event::Ping(bytes)) if bytes.as_ref()==b"first"));
    let before = client.output().to_vec();
    // One four-byte mask went to the Pong, so the last fragment needs a refill.
    let frames = batch.get().unwrap() / 4;
    assert!(frames > 1);
    assert_eq!(
        client.send_binary(&vec![0; frames * 125]),
        Err(SendRefusal::RandomUnavailable(EntropyError::Unavailable))
    );
    assert_eq!(client.output(), before);
    assert_eq!(client.stats().messages_out, 0);

    client.feed_all(&common::server_frame(0x9, true, b"second"));
    assert!(matches!(client.poll(), Ok(Event::Ping(bytes)) if bytes.as_ref()==b"second"));
    assert_eq!(
        decode_frames(client.output()),
        [(Opcode::Pong, true, b"second".to_vec())]
    );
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
fn test_ping_flood_unread_output_bounded() {
    // A peer that sends Pings but never reads our output must not make the
    // output queue grow: only the latest automatic Pong stays unsent.
    let mut conn = Connection::server();
    let ping = client_frame(0x9, true, &[0xab; 125]);
    for _ in 0..1000 {
        assert_eq!(conn.feed(&ping), ping.len());
        assert!(matches!(conn.poll().unwrap(), Event::Ping(_)));
        // The caller looks at the output (as an I/O loop does) but the
        // socket accepts nothing.
        let _ = conn.output();
    }
    assert_eq!(conn.output().len(), 2 + 125);
}

#[test]
fn test_pong_behind_user_frame_kept() {
    // Replacing an unsent Pong is only allowed while it is the last thing
    // queued; a Pong behind a data frame must stay in order.
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&client_frame(0x9, true, b"1"));
    assert!(matches!(conn.poll().unwrap(), Event::Ping(bytes) if bytes.as_ref()==b"1"));
    let _ = conn.output();
    conn.send_text("x").unwrap();
    let _feed_result = conn.feed(&client_frame(0x9, true, b"2"));
    assert!(matches!(conn.poll().unwrap(), Event::Ping(bytes) if bytes.as_ref()==b"2"));
    assert_eq!(
        conn.output(),
        [0x8A, 0x01, b'1', 0x81, 0x01, b'x', 0x8A, 0x01, b'2']
    );
    // A partly written Pong is never rewritten either.
    conn.advance_output(7).unwrap();
    let _feed_result = conn.feed(&client_frame(0x9, true, b"3"));
    assert!(matches!(conn.poll().unwrap(), Event::Ping(bytes) if bytes.as_ref()==b"3"));
    assert_eq!(conn.output(), [0x01, b'2', 0x8A, 0x01, b'3']);
}

#[test]
fn test_client_full_output_fits_masked_pong_and_close() {
    // A client's masked Pong and Close are 131 bytes each: both must fit
    // above a full output budget.
    let mut conn = straumr_test_ws::client([7; 32]);
    conn.set_limits(Limits::new().with_max_output(1000));
    conn.send_binary(&[0; 992]).unwrap();
    assert_eq!(conn.buffered_output(), 1000);
    let mut ping = vec![0x89, 125];
    ping.extend_from_slice(&[0xab; 125]);
    let _feed_result = conn.feed(&ping);
    let _ = conn.poll().unwrap();
    assert_eq!(conn.buffered_output(), 1131);
    conn.close(straumr_ws::CloseFrame::new(CloseCode::NORMAL, &"x".repeat(123)).unwrap())
        .unwrap();
    assert_eq!(conn.buffered_output(), 1262);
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

#[test]
fn control_reservations_match_masked_wire_sizes() {
    assert_eq!(Limits::CONTROL_HEADROOM, 407);
    assert_eq!(Limits::AUTOMATIC_HEADROOM, 276);
}

#[test]
fn send_ahead_and_reservation_use_the_encoders_budget() {
    use straumr_ws::Outgoing;
    for masked in [false, true] {
        let (mut conn, ping) = if masked {
            (
                straumr_test_ws::client([8; 32]),
                common::server_frame(9, true, b"hi"),
            )
        } else {
            (Connection::server(), client_frame(9, true, b"hi"))
        };
        let size = 250 + 2 * if masked { 6 } else { 2 };
        let limits = Limits::new()
            .try_with_send_frame(125)
            .unwrap()
            .with_send_ahead(0)
            .with_max_output(size);
        conn.set_limits(limits);
        conn.feed_all(&ping);
        assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
        let automatic = conn.buffered_output();
        let item = Message::Binary(vec![7; 250]);
        assert_eq!(limits.check_reservation(conn.role(), &item), Ok(()));
        conn.send_ahead(&Outgoing::Message(&item)).unwrap();
        assert_eq!(conn.buffered_output() as u64, automatic as u64 + size);
        let queued = conn.output().to_vec();
        let large = Message::Binary(vec![7; 251]);
        let error = limits.check_reservation(conn.role(), &large).unwrap_err();
        assert!(matches!(error, SendRefusal::TooLarge { .. }));
        assert_eq!(conn.send_ahead(&Outgoing::Message(&large)), Err(error));
        assert_eq!(
            conn.send_ahead(&Outgoing::Message(&item)),
            Err(SendRefusal::Busy)
        );
        assert_eq!(conn.output(), queued);
    }
}

/// The budgets of an open connection can go below what it holds. That stays, and the new ones hold
/// for everything from there on.
#[test]
fn lowered_limits_leave_what_is_there_and_hold_from_then_on() {
    // A loan is over the new budget, and is still taken over whole.
    for fragmented in [false, true] {
        let mut conn = Connection::server();
        if fragmented {
            conn.feed_all(&client_frame(1, false, &[b'a'; 20]));
            conn.feed_all(&client_frame(0, true, &[b'a'; 20]));
        } else {
            conn.feed_all(&client_frame(1, true, &[b'a'; 40]));
        }
        assert!(matches!(conn.poll(), Ok(Event::Text(text)) if text.len() == 40));
        conn.set_limits(Limits::new().with_max_message(10).with_max_output(6));
        let mut own = Vec::new();
        assert_eq!(
            conn.detach_message(&mut own).unwrap(),
            Some(MessageKind::Text)
        );
        assert_eq!(own, [b'a'; 40]);
        conn.feed_all(&client_frame(1, true, &[b'a'; 11]));
        assert_eq!(
            conn.poll().unwrap_err(),
            straumr_ws::WsError::MessageTooLarge
        );
        // A Close has room of its own.
        assert_eq!(conn.output(), [0x88, 2, 0x03, 0xf1]);
    }

    // Output that is partly written goes out in order, and nothing more is taken before there is room.
    let mut conn = Connection::server();
    conn.send_binary(&[1; 300]).unwrap();
    let queued = conn.output().to_vec();
    conn.advance_output(100).unwrap();
    conn.set_limits(Limits::new().with_max_output(50));
    assert_eq!(conn.output(), &queued[100..]);
    assert_eq!(conn.send_binary(&[2; 10]), Err(SendRefusal::Busy));
    conn.advance_output(queued.len() - 100 - 38).unwrap();
    conn.send_binary(&[2; 10]).unwrap();
    assert_eq!(conn.output().len(), 50);
    assert_eq!(conn.send_binary(b""), Err(SendRefusal::Busy));
    conn.close(CloseCode::NORMAL).unwrap();
    let close = common::server_frame(8, true, &common::close_payload(1000, ""));
    assert!(conn.output().ends_with(&close));
    assert_eq!(conn.output().len(), 54);
}

/// One message for connections that were set up in different ways. Each keeps to its own limits, and a
/// refusal by one changes nothing for another.
#[test]
fn a_prepared_message_meets_the_limits_of_each_recipient() {
    let small = Limits::new().try_with_send_frame(125).unwrap();
    let pieces = PreparedMessage::new(
        &"x".repeat(300),
        &straumr_ws::PreparationLimits::from(&small),
    )
    .unwrap();
    let whole = PreparedMessage::new(&"x".repeat(300), &Default::default()).unwrap();
    let recipient = |limits| ConnectionOptions::new().with_limits(limits).server();
    let (mut usual, mut narrow, mut short) = (
        recipient(Limits::new()),
        recipient(small),
        recipient(small.with_max_output(200)),
    );
    for (message, fits) in [(&pieces, true), (&whole, false)] {
        usual.send_prepared(message).unwrap();
        let sent = narrow.send(message);
        if fits {
            sent.unwrap();
        } else {
            assert_eq!(sent, Err(SendRefusal::PreparedFrameTooLarge));
        }
        assert!(short.send(message).is_err());
        assert!(short.output().is_empty() && short.is_open());
    }
    assert_eq!(
        usual.output(),
        [pieces.as_bytes(), whole.as_bytes()].concat()
    );
    assert_eq!(narrow.output(), pieces.as_bytes());
    // What one has written is none of the others' business.
    usual.advance_output(pieces.encoded_len()).unwrap();
    assert_eq!(usual.output(), whole.as_bytes());
    narrow.wipe();
    assert_eq!(pieces.payload_len(), 300);
    let (events, _) = drive(
        &mut straumr_test_ws::client([3; 32]),
        &[pieces.as_bytes(), whole.as_bytes()],
        false,
    );
    assert_eq!(events, vec![common::Ev::Text("x".repeat(300)); 2]);
}
