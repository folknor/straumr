use super::*;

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
    assert_eq!(conn.reader.data.message.capacity(), 0);
}

#[global_allocator]
static COUNTING: straumr_test_support::Counting = straumr_test_support::Counting;

#[test]
fn receive_growing_messages_reuse_both_buffers() {
    for opcode in [1, 2] {
        for (fragmented, retain) in [(false, 4096), (true, 4096), (true, 64)] {
            let mut conn = crate::engine::ConnectionOptions::new()
                .with_limits(Limits::new().with_retain(retain).with_max_message(1500))
                .server();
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
            let mut conn = crate::engine::ConnectionOptions::new()
                .with_limits(limits)
                .server();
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
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_limits(Limits::new().with_retain(0))
        .server();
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
        let mut conn = crate::engine::ConnectionOptions::new()
            .with_limits(Limits::new().with_retain(0))
            .server();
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
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_limits(Limits::new().with_retain(0))
        .server();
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
                    assert_eq!(conn.reader.data.message.capacity(), 128 << 10);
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
