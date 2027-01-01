use crate::common;
use straumr_test_ws::frames::{Ev, client_frame, decode_frames, drive};
use straumr_ws::frame::{ControlPayload, Opcode};
use straumr_ws::{
    CloseCode, Connection, ConnectionOptions, Event, Limits, Message, MessageKind, SendRefusal,
};

pub(super) fn budgeted(bytes: u64) -> Connection {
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
        conn.send_binary_fragment(&[0; 600], straumr_ws::frame::Finality::More),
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

// T-14: unsolicited Pong flood.

#[test]
fn test_attack_pong_flood_output_stays_empty() {
    let mut conn = Connection::server();
    let mut wire = Vec::new();
    for _ in 0..10_000 {
        wire.extend_from_slice(&client_frame(0xA, true, b"pong"));
    }
    let pieces: Vec<&[u8]> = wire.chunks(4096).collect();
    let (events, out) = drive(&mut conn, &pieces, false);
    assert_eq!(events.len(), 10_000);
    assert!(events.iter().all(|e| *e == Ev::Pong(b"pong".to_vec())));
    assert!(out.is_empty());
    assert!(conn.output().is_empty());
}

// T-13: Ping flood without reading.

#[test]
fn test_attack_ping_flood_output_bounded_one_pong() {
    let mut conn = Connection::server();
    let mut wire = Vec::new();
    for i in 0..10_000u32 {
        wire.extend_from_slice(&client_frame(0x9, true, &i.to_be_bytes()));
    }
    let mut rest = &wire[..];
    while !rest.is_empty() {
        let n = conn.feed(rest);
        rest = &rest[n..];
        while let Ok(Event::Ping(_)) = conn.poll() {}
    }
    assert_eq!(conn.output(), [0x8A, 0x04, 0, 0, 0x27, 0x0F]);
    assert_eq!(conn.stats().pings_in, 10_000);
}

// T-17: slow consumer.

#[test]
fn test_attack_slow_consumer_refused_at_budget_close_still_fits() {
    let mut conn = ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(4096))
        .server();
    while conn.send_binary(&[0; 100]).is_ok() {}
    assert_eq!(
        conn.send_binary(&[0; 100]),
        Err(straumr_ws::SendRefusal::Busy)
    );
    conn.close(straumr_ws::CloseFrame::new(CloseCode::TRY_AGAIN_LATER, "slow").unwrap())
        .unwrap();
    assert!(conn.buffered_output() as u64 <= 4096 + Limits::CONTROL_HEADROOM);
}
