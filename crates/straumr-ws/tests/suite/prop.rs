//! Property tests for the engine's invariants.
//!
//! - Frames follow RFC 6455: the header codec round-trips every valid
//!   header; masking in pieces equals masking whole.
//! - Messages survive any fragmentation and any split of the wire bytes,
//!   in both directions, with control frames interleaved.
//! - Text is validated incrementally: a text message is accepted exactly
//!   when `std::str::from_utf8` accepts its bytes, however it is
//!   fragmented and split.
//! - Sizes are bounded: a message is refused exactly when a frame exceeds
//!   the frame budget or the message exceeds the message budget (checked
//!   against a direct computation).
//! - Hostile bytes never panic (with the default budgets, small ones, and
//!   the budgets lifted entirely) and the parse does not depend on splits.
//! - Every frame shape round-trips through encode and decode, and masking
//!   is its own inverse at any offset.

use crate::common;

use common::{Ev, client_frame, drive, split};
use proptest::prelude::*;
use straumr_ws::{
    Connection, ConnectionOptions, Event, Limits, WsError,
    frame::{FrameHeader, Opcode, apply_mask},
};

fn opcode() -> impl Strategy<Value = Opcode> {
    prop_oneof![
        Just(Opcode::Continuation),
        Just(Opcode::Text),
        Just(Opcode::Binary),
        Just(Opcode::Close),
        Just(Opcode::Ping),
        Just(Opcode::Pong),
    ]
}

fn payload_len() -> impl Strategy<Value = u64> {
    prop_oneof![0u64..=125, 126u64..=65_535, 65_536u64..=(i64::MAX as u64)]
}

#[derive(Clone, Debug)]
enum Msg {
    Text(String, Vec<usize>),
    Binary(Vec<u8>, Vec<usize>),
    Ping(Vec<u8>),
}

fn msg() -> impl Strategy<Value = Msg> {
    prop_oneof![
        (".{0,40}", proptest::collection::vec(any::<usize>(), 0..4))
            .prop_map(|(s, c)| Msg::Text(s, c)),
        (
            proptest::collection::vec(any::<u8>(), 0..300),
            proptest::collection::vec(any::<usize>(), 0..4)
        )
            .prop_map(|(b, c)| Msg::Binary(b, c)),
        proptest::collection::vec(any::<u8>(), 0..=125).prop_map(Msg::Ping),
    ]
}

/// Sends `msgs` from `sender`, fragmenting at the given cuts (text cuts are
/// moved to the nearest char boundary at or below), with each ping placed
/// between the first and second fragment of the next data message if there
/// is one.
fn send_all(sender: &mut Connection, msgs: &[Msg]) -> Vec<u8> {
    for m in msgs {
        match m {
            Msg::Ping(p) => sender.send_ping(p).unwrap(),
            Msg::Text(s, cuts) => {
                let mut points: Vec<usize> = cuts
                    .iter()
                    .map(|c| {
                        let mut p = c % (s.len() + 1);
                        while !s.is_char_boundary(p) {
                            p -= 1;
                        }
                        p
                    })
                    .collect();
                points.sort_unstable();
                points.dedup();
                if points.is_empty() {
                    sender.send_text(s).unwrap();
                } else {
                    let mut last = 0;
                    for p in points {
                        sender
                            .send_text_fragment(&s[last..p], straumr_ws::frame::Finality::More)
                            .unwrap();
                        last = p;
                    }
                    sender
                        .send_text_fragment(&s[last..], straumr_ws::frame::Finality::Last)
                        .unwrap();
                }
            }
            Msg::Binary(b, cuts) => {
                if cuts.is_empty() {
                    sender.send_binary(b).unwrap();
                } else {
                    let pieces = split(b, cuts);
                    let n = pieces.len();
                    for (i, piece) in pieces.into_iter().enumerate() {
                        sender
                            .send_binary_fragment(piece, (i + 1 == n).into())
                            .unwrap();
                    }
                }
            }
        }
    }
    let wire = sender.output().to_vec();
    sender.advance_output(wire.len()).unwrap();
    wire
}

fn expected(msgs: &[Msg]) -> Vec<Ev> {
    msgs.iter()
        .map(|m| match m {
            Msg::Text(s, _) => Ev::Text(s.clone()),
            Msg::Binary(b, _) => Ev::Binary(b.clone()),
            Msg::Ping(p) => Ev::Ping(p.clone()),
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(common::MODEL_CASES))]

    #[test]
    fn prop_header_round_trip(
        op in opcode(),
        fin in any::<bool>(),
        len in payload_len(),
        mask in proptest::option::of(any::<[u8; 4]>()),
    ) {
        let (fin, len) = if op.is_control() { (true, len % 126) } else { (fin, len) };
        let mut header = FrameHeader::try_new(op, fin.into(), len).unwrap();
        if let Some(k) = mask {
            header = header.with_mask(k);
        }
        let mut wire = Vec::new();
        header.encode(&mut wire);
        prop_assert_eq!(wire.len(), header.encoded_len());
        let (decoded, n) = FrameHeader::decode(&wire).unwrap().unwrap();
        prop_assert_eq!(decoded, header);
        prop_assert_eq!(n, wire.len());
        // Every proper prefix asks for more input.
        for cut in 0..wire.len() {
            prop_assert_eq!(FrameHeader::decode(&wire[..cut]), Ok(None));
        }
    }

    #[test]
    fn prop_frame_round_trip(
        op in opcode(),
        fin in any::<bool>(),
        payload in prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..=125),
            proptest::collection::vec(any::<u8>(), 126..300),
            proptest::collection::vec(any::<u8>(), 65_536..65_600),
        ],
        mask in proptest::option::of(any::<[u8; 4]>()),
    ) {
        // A whole frame: header, then the payload masked under its key.
        let (fin, payload) = if op.is_control() {
            (true, payload[..payload.len().min(125)].to_vec())
        } else {
            (fin, payload)
        };
        let mut header = FrameHeader::try_new(op, fin.into(), payload.len() as u64).unwrap();
        if let Some(k) = mask {
            header = header.with_mask(k);
        }
        let mut wire = Vec::new();
        header.encode(&mut wire);
        let start = wire.len();
        wire.extend_from_slice(&payload);
        if let Some(k) = mask {
            apply_mask(&mut wire[start..], k, 0);
        }
        let (decoded, n) = FrameHeader::decode(&wire).unwrap().unwrap();
        prop_assert_eq!(decoded, header);
        prop_assert_eq!(n, start);
        let mut body = wire[n..].to_vec();
        prop_assert_eq!(body.len() as u64, decoded.payload_len());
        if let Some(k) = decoded.mask() {
            apply_mask(&mut body, k, 0);
        }
        prop_assert_eq!(body, payload);
    }

    #[test]
    fn prop_masking_is_an_involution_at_any_offset(
        data in proptest::collection::vec(any::<u8>(), 0..64),
        key in any::<[u8; 4]>(),
        offset in any::<usize>(),
    ) {
        let mut masked = data.clone();
        apply_mask(&mut masked, key, offset);
        // Against a byte-by-byte reference.
        for (i, (m, d)) in masked.iter().zip(&data).enumerate() {
            prop_assert_eq!(*m, d ^ key[(offset % 4 + i) % 4]);
        }
        apply_mask(&mut masked, key, offset);
        prop_assert_eq!(masked, data);
    }

    #[test]
    fn prop_masking_in_pieces_matches_whole(
        data in proptest::collection::vec(any::<u8>(), 0..200),
        key in any::<[u8; 4]>(),
        cuts in proptest::collection::vec(any::<usize>(), 0..5),
    ) {
        let mut whole = data.clone();
        apply_mask(&mut whole, key, 0);
        let mut pieces = data.clone();
        let mut offset = 0;
        let mut points: Vec<usize> = cuts.iter().map(|c| c % (data.len() + 1)).collect();
        points.sort_unstable();
        points.push(data.len());
        for p in points {
            apply_mask(&mut pieces[offset..p], key, offset);
            offset = p;
        }
        prop_assert_eq!(&pieces, &whole);
        apply_mask(&mut pieces, key, 0);
        prop_assert_eq!(pieces, data);
    }

    #[test]
    fn prop_client_to_server_round_trip(
        msgs in proptest::collection::vec(msg(), 0..8),
        cuts in proptest::collection::vec(any::<usize>(), 0..10),
        seed in any::<[u8; 32]>(),
        frame_limit in prop_oneof![Just(1u64 << 20), 125u64..400],
    ) {
        let limits = Limits::new().try_with_max_frame(frame_limit).unwrap().try_with_send_frame(frame_limit).unwrap();
        let mut client = straumr_test_ws::client(seed);
        client.set_limits(limits);
        let wire = send_all(&mut client, &msgs);
        let mut server = ConnectionOptions::new().with_limits(limits).server();
        let (events, _) = drive(&mut server, &split(&wire, &cuts), false);
        prop_assert_eq!(events, expected(&msgs));
    }

    #[test]
    fn prop_server_to_client_round_trip(
        msgs in proptest::collection::vec(msg(), 0..8),
        cuts in proptest::collection::vec(any::<usize>(), 0..10),
    ) {
        let mut server = Connection::server();
        let wire = send_all(&mut server, &msgs);
        let mut client = straumr_test_ws::client([9; 32]);
        let (events, _) = drive(&mut client, &split(&wire, &cuts), false);
        prop_assert_eq!(events, expected(&msgs));
    }

    #[test]
    fn prop_utf8_validation_matches_std(
        bytes in prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..40),
            ".{0,12}".prop_map(String::into_bytes),
            // Valid text with one byte changed: errors near real sequences.
            (".{1,12}", any::<usize>(), any::<u8>()).prop_map(|(s, i, b)| {
                let mut v = s.into_bytes();
                let n = v.len();
                v[i % n] = b;
                v
            }),
        ],
        frags in proptest::collection::vec(any::<usize>(), 0..5),
        cuts in proptest::collection::vec(any::<usize>(), 0..6),
    ) {
        let pieces = split(&bytes, &frags);
        let n = pieces.len();
        let wire: Vec<u8> = pieces
            .iter()
            .enumerate()
            .flat_map(|(i, p)| client_frame(if i == 0 { 0x1 } else { 0x0 }, i + 1 == n, p))
            .collect();
        let mut server = Connection::server();
        let (events, _) = drive(&mut server, &split(&wire, &cuts), false);
        match std::str::from_utf8(&bytes) {
            Ok(s) => prop_assert_eq!(events, vec![Ev::Text(s.to_string())]),
            Err(_) => prop_assert_eq!(events, vec![Ev::Err(WsError::InvalidUtf8)]),
        }
    }

    #[test]
    fn prop_size_budgets_match_direct_computation(
        sizes in proptest::collection::vec(0usize..600, 1..6),
        frame_limit in 125u64..500,
        message_limit in 0u64..1500,
    ) {
        let limits = Limits::new().try_with_max_frame(frame_limit).unwrap().with_max_message(message_limit);
        let n = sizes.len();
        let wire: Vec<u8> = sizes
            .iter()
            .enumerate()
            .flat_map(|(i, &len)| client_frame(if i == 0 { 0x2 } else { 0x0 }, i + 1 == n, &vec![7; len]))
            .collect();
        // Reference: walk the frames as the headers announce them.
        let mut total = 0u64;
        let mut verdict = Ok(());
        for &len in &sizes {
            if len as u64 > frame_limit {
                verdict = Err(WsError::FrameTooLarge);
                break;
            }
            total += len as u64;
            if total > message_limit {
                verdict = Err(WsError::MessageTooLarge);
                break;
            }
        }
        let mut server = ConnectionOptions::new().with_limits(limits).server();
        let (events, _) = drive(&mut server, &[&wire], false);
        match verdict {
            Ok(()) => prop_assert_eq!(events, vec![Ev::Binary(vec![7; usize::try_from(total).unwrap()])]),
            Err(e) => prop_assert_eq!(events, vec![Ev::Err(e)]),
        }
    }
}

/// Frame-shaped noise: real headers with random bits flipped, random
/// lengths, and random payloads, so the parser reaches deep states.
fn frame_soup() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        (
            any::<u8>(),
            any::<bool>(),
            proptest::collection::vec(any::<u8>(), 0..140),
            any::<u8>(),
        ),
        0..12,
    )
    .prop_map(|frames| {
        let mut out = Vec::new();
        for (b0, mask, payload, noise) in frames {
            let b0 = if noise % 4 == 0 {
                b0
            } else {
                (b0 & 0x8F) | [0x1, 0x2, 0x0, 0x9, 0xA, 0x8][noise as usize % 6]
            };
            out.extend(common::raw(b0, mask || noise % 7 != 0, &payload));
            if noise % 11 == 0 {
                out.push(noise);
            }
        }
        out
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(common::PARSER_CASES))]

    #[test]
    fn prop_never_panics_on_arbitrary_bytes(
        input in proptest::collection::vec(any::<u8>(), 0..600),
        cuts in proptest::collection::vec(any::<usize>(), 0..8),
        client in any::<bool>(),
        eof in any::<bool>(),
        budgets in 0u8..3,
    ) {
        let limits = match budgets {
            0 => Limits::new().try_with_max_frame(200).unwrap().with_max_message(500),
            1 => Limits::new(),
            // Lifted entirely: a hostile length must still cost nothing.
            _ => Limits::new().try_with_max_frame(u64::MAX).unwrap().with_max_message(u64::MAX),
        };
        let mut conn = if client { straumr_test_ws::client([1; 32]) } else { Connection::server() };
        conn.set_limits(limits);
        let _ = drive(&mut conn, &split(&input, &cuts), eof);
    }

    #[test]
    fn prop_never_panics_on_frame_soup_with_lifted_budgets(
        input in frame_soup(),
        cuts in proptest::collection::vec(any::<usize>(), 0..10),
        eof in any::<bool>(),
    ) {
        let limits = Limits::new().try_with_max_frame(u64::MAX).unwrap().with_max_message(u64::MAX);
        let mut conn = ConnectionOptions::new().with_limits(limits).server();
        let _ = drive(&mut conn, &split(&input, &cuts), eof);
    }

    #[test]
    fn prop_split_invariant(
        input in frame_soup(),
        cuts in proptest::collection::vec(any::<usize>(), 0..10),
        eof in any::<bool>(),
    ) {
        let limits = Limits::new().try_with_max_frame(200).unwrap().with_max_message(600);
        let mut a = ConnectionOptions::new().with_limits(limits).server();
        let mut b = ConnectionOptions::new().with_limits(limits).server();
        let whole = drive(&mut a, &[&input], eof);
        let pieces = drive(&mut b, &split(&input, &cuts), eof);
        prop_assert_eq!(whole, pieces);
        // The frame and message counters do not depend on splits either (a
        // control frame whose payload arrives late counts once). `bytes_in`
        // may: after a failure, `feed` takes nothing more.
        let counts = |s: straumr_ws::Stats| {
            (s.frames_in, s.messages_in, s.pings_in, s.pongs_in, s.closes_in, s.bytes_out)
        };
        prop_assert_eq!(counts(a.stats()), counts(b.stats()));
    }
}

#[test]
fn test_receive_hundred_thousand_frames_delivered() {
    // Scale check: 100,000 masked messages in 64 KiB reads.
    let mut client = straumr_test_ws::client([5; 32]);
    for i in 0..100_000u32 {
        if i % 2 == 0 {
            client.send_text("message").unwrap();
        } else {
            client.send_binary(&i.to_le_bytes()).unwrap();
        }
    }
    let wire = client.output().to_vec();
    let mut server = Connection::server();
    let (events, _) = drive(
        &mut server,
        &wire.chunks(64 * 1024).collect::<Vec<_>>(),
        false,
    );
    assert_eq!(events.len(), 100_000);
    assert_eq!(events[0], Ev::Text("message".into()));
    assert_eq!(events[99_999], Ev::Binary(99_999u32.to_le_bytes().to_vec()));
}

#[test]
fn test_receive_sixteen_mib_in_one_mib_frames_delivered() {
    // The largest default message, streamed through the 64 KiB input buffer.
    let data: Vec<u8> = (0..16 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let mut client = straumr_test_ws::client([6; 32]);
    client.send_binary(&data).unwrap();
    let wire = client.output().to_vec();
    let mut server = Connection::server();
    let (events, _) = drive(
        &mut server,
        &wire.chunks(1 << 16).collect::<Vec<_>>(),
        false,
    );
    assert_eq!(events, vec![Ev::Binary(data)]);
}

/// A request head close to a real one, with fields drawn from a small
/// pool so that valid, refused, and malformed heads all occur.
fn head_bytes() -> impl Strategy<Value = Vec<u8>> {
    let field = prop_oneof![
        Just(&b"Host: a.example\r\n"[..]),
        Just(&b"Upgrade: websocket\r\n"[..]),
        Just(&b"Connection: Upgrade\r\n"[..]),
        Just(&b"Sec-WebSocket-Version: 13\r\n"[..]),
        Just(&b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"[..]),
        Just(&b"Origin: https://a.example\r\n"[..]),
        Just(&b"Sec-WebSocket-Protocol: a, \"b\"\r\n"[..]),
        Just(&b"Content-Length: 1\r\n"[..]),
        Just(&b"X: \r\n"[..]),
        Just(&b"Bad Name: x\r\n"[..]),
        Just(&b"X: a\rb\r\n"[..]),
        Just(&b"X: a\nb\r\n"[..]),
    ];
    (prop::collection::vec(field, 0..12), any::<bool>()).prop_map(|(fields, end)| {
        let mut wire = b"GET /x HTTP/1.1\r\n".to_vec();
        for f in fields {
            wire.extend_from_slice(f);
        }
        if end {
            wire.extend_from_slice(b"\r\n\x81\x80\0\0\0\0");
        }
        wire
    })
}

/// A reference same-origin test over the structured parts.
fn reference_same(a: &(String, String, Option<u16>), b: &(String, String, Option<u16>)) -> bool {
    let port = |(scheme, _, port): &(String, String, Option<u16>)| {
        port.unwrap_or(if scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            80
        })
    };
    a.0.eq_ignore_ascii_case(&b.0) && a.1.eq_ignore_ascii_case(&b.1) && port(a) == port(b)
}

fn origin_parts() -> impl Strategy<Value = (String, String, Option<u16>)> {
    (
        prop_oneof![
            Just("http"),
            Just("HTTP"),
            Just("https"),
            Just("Https"),
            Just("ftp")
        ],
        prop_oneof![
            Just("a.example"),
            Just("A.Example"),
            Just("b.example"),
            Just("a.example.evil")
        ],
        prop_oneof![
            Just(None),
            Just(Some(80)),
            Just(Some(443)),
            Just(Some(8080))
        ],
    )
        .prop_map(|(s, h, p)| (s.to_string(), h.to_string(), p))
}

fn serialize((scheme, host, port): &(String, String, Option<u16>)) -> String {
    match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(common::MODEL_CASES))]

    #[test]
    fn prop_server_opening_matches_from_head_for_every_cut(
        wire in head_bytes(),
        cuts in prop::collection::vec(1usize..40, 1..20),
    ) {
        let mut opening = straumr_ws::ServerOpening::new();
        let mut rest = &wire[..];
        let mut read = 0;
        let mut steps = cuts.iter().cycle();
        let got = loop {
            let (piece, behind) = rest.split_at((*steps.next().unwrap()).min(rest.len()));
            (rest, read) = (behind, read + piece.len());
            match opening.feed(piece) {
                Ok(straumr_ws::Fed::More(_)) if rest.is_empty() => break Ok(None),
                Ok(straumr_ws::Fed::More(more)) => opening = more,
                Ok(straumr_ws::Fed::Done(requested)) => {
                    let taken = read - requested.leftover().len();
                    break Ok(Some((requested.handshake().clone(), taken)));
                }
                Err(refused) => break Err(refused),
            }
        };
        prop_assert_eq!(got, straumr_ws::ServerHandshake::from_head(&wire[..read]));
    }

    #[test]
    fn prop_origin_allowlist_matches_reference(
        allowed in prop::collection::vec(origin_parts(), 1..4),
        origin in origin_parts(),
    ) {
        let web = |p: &(String, String, Option<u16>)| p.0.eq_ignore_ascii_case("http") || p.0.eq_ignore_ascii_case("https");
        let entries: Vec<String> = allowed.iter().filter(|p| web(p)).map(serialize).collect();
        let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
        let policy = straumr_ws::OriginPolicy::allow(&refs);
        if refs.is_empty() {
            prop_assert_eq!(policy, Err(straumr_ws::ConfigError::EmptyOrigins));
            return Ok(());
        }
        let policy = policy.unwrap();
        let expect = web(&origin) && allowed.iter().filter(|p| web(p)).any(|a| reference_same(a, &origin));
        prop_assert_eq!(policy.permits(Some(&serialize(&origin)), "unused.example"), expect);
    }
}

#[derive(Clone, Debug)]
enum Op {
    Text(usize),
    Binary(usize),
    Ping,
    Close,
    Drain(usize),
    PeerPing,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0usize..3000).prop_map(Op::Text),
        (0usize..70_000).prop_map(Op::Binary),
        Just(Op::Ping),
        Just(Op::Close),
        (0usize..5000).prop_map(Op::Drain),
        (0usize..150_000).prop_map(Op::Drain),
        Just(Op::PeerPing),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(common::MODEL_CASES))]

    #[test]
    fn prop_output_never_exceeds_budget_plus_headroom(
        budget in 0u64..200_000,
        ops in prop::collection::vec(op(), 1..60),
        client in any::<bool>(),
    ) {
        let limits = Limits::new().with_max_output(budget);
        let mut conn = if client {
            straumr_test_ws::client([8; 32])
        } else {
            Connection::server()
        };
        conn.set_limits(limits);
        let ping = if client {
            common::server_frame(0x9, true, &[1; 125])
        } else {
            client_frame(0x9, true, &[1; 125])
        };
        // Everything ever queued, so that its frames can be walked.
        let mut written = Vec::new();
        for op in ops {
            let before = conn.output().to_vec();
            // What the next message has to share the budget with: all but the
            // Pongs behind the last frame this end queued.
            let all = [&written[..], &before[..]].concat();
            let (mut at, mut counted) = (0, 0);
            while at < all.len() {
                let (h, n) = FrameHeader::decode(&all[at..]).unwrap().unwrap();
                at += n + usize::try_from(h.payload_len()).unwrap();
                if h.opcode() != Opcode::Pong {
                    counted = at.saturating_sub(written.len());
                }
            }
            prop_assert_eq!(at, all.len(), "whole frames");
            let open = conn.is_open();
            let size = |n: usize| match n {
                0..126 => n + 2,
                126..65_536 => n + 4,
                _ => n + 10,
            } + if client { 4 } else { 0 };
            let room = |n: usize| !open || (counted + size(n)) as u64 <= budget;
            let expected = match op {
                Op::Text(n) | Op::Binary(n) => Some(room(n)),
                _ => None,
            };
            let r = match op {
                Op::Text(n) => conn.send_text(&"t".repeat(n)),
                Op::Binary(n) => conn.send_binary(&vec![0; n]),
                Op::Ping => conn.send_ping(b"p"),
                Op::Close => conn.close(straumr_ws::CloseFrame::new(straumr_ws::CloseCode::NORMAL, "bye").unwrap()),
                Op::Drain(n) => {
                    written.extend_from_slice(&before[..n.min(before.len())]);
                    conn.advance_output(n.min(before.len())).unwrap();
                    Ok(())
                }
                Op::PeerPing => {
                    let _feed_result = conn.feed(&ping);
                    drop(conn.poll());
                    Ok(())
                }
            };
            if let Some(fits) = expected {
                prop_assert_eq!(!matches!(r,Err(straumr_ws::SendRefusal::Busy | straumr_ws::SendRefusal::TooLarge{..})), fits);
            }
            if r.is_err() {
                prop_assert_eq!(conn.output(), &before[..], "a refused send changes nothing");
            }
            prop_assert!(conn.buffered_output() as u64 <= budget + Limits::CONTROL_HEADROOM);
        }
    }

    /// From an empty queue, whatever the connection queues by itself before
    /// the next send, and however much of it is written, takes no room.
    #[test]
    fn prop_automatic_frames_take_no_room(
        budget in 10u64..400,
        client in any::<bool>(),
        steps in prop::collection::vec((0usize..126, 0usize..140, 0u64..40), 0..30),
    ) {
        let keepalive = straumr_ws::Keepalive::new()
            .with_ping_interval(straumr_ws::NonZeroDuration::new(core::time::Duration::from_millis(20)).unwrap());
        let mut conn = if client {
            straumr_test_ws::client([8; 32])
        } else {
            Connection::server()
        };
        conn.set_limits(Limits::new().with_max_output(budget));
        conn.set_keepalive(keepalive, straumr_ws::Moment::ZERO);
        let mut now = 0;
        let _on_time_result = conn.on_time(straumr_ws::Moment::from_millis(now));
        let mut wire = Vec::new();
        for (ping, written, wait) in steps {
            let payload = vec![7; ping];
            let frame = if client {
                common::server_frame(0x9, true, &payload)
            } else {
                client_frame(0x9, true, &payload)
            };
            let _feed_result = conn.feed(&frame);
            drop(conn.poll());
            let _on_time_result = conn.on_time(straumr_ws::Moment::from_millis(now));
            now += wait;
            let _on_time_result = conn.on_time(straumr_ws::Moment::from_millis(now));
            prop_assert!(conn.buffered_output() as u64 <= budget + Limits::AUTOMATIC_HEADROOM);
            let n = written.min(conn.output().len());
            wire.extend_from_slice(&conn.output()[..n]);
            conn.advance_output(n).unwrap();
        }
        let header = if client { 6 } else { 2 };
        let fits = usize::try_from(budget).unwrap().saturating_sub(header).min(125);
        prop_assert_eq!(conn.send_binary(&vec![1; fits]), Ok(()));
        wire.extend_from_slice(conn.output());
        // Nothing was cut: every frame is whole, the data last.
        let frames = common::decode_frames(&wire);
        prop_assert_eq!(&frames.last().unwrap().2, &vec![1; fits]);
    }

    #[test]
    fn prop_detach_message_matches_event(msgs in prop::collection::vec(msg(), 1..8), cuts in prop::collection::vec(1usize..300, 1..6)) {
        let mut client = straumr_test_ws::client([9; 32]);
        let wire = send_all(&mut client, &msgs);
        let mut server = Connection::server();
        let mut got = Vec::new();
        let mut rest = &wire[..];
        let mut i = 0;
        while !rest.is_empty() {
            let take = cuts[i % cuts.len()].min(rest.len());
            i += 1;
            let mut chunk = &rest[..take];
            rest = &rest[take..];
            while !chunk.is_empty() {
                let n = server.feed(chunk);
                chunk = &chunk[n..];
                loop {
                    let seen = match server.poll() {
                        Ok(Event::Text(t)) => Some(t.as_bytes().to_vec()),
                        Ok(Event::Binary(b)) => Some(b.to_vec()),
                        Ok(Event::NeedInput) | Ok(Event::Closed) | Err(_) => break,
                        Ok(_) => None,
                    };
                    if let Some(bytes) = seen {
                        let mut owned = Vec::new();
                        prop_assert!(server.detach_message(&mut owned).unwrap().is_some());
                        prop_assert_eq!(&owned, &bytes);
                        got.push(owned);
                    }
                }
            }
        }
        let want: Vec<Vec<u8>> = expected(&msgs)
            .into_iter()
            .filter_map(|e| match e {
                Ev::Text(t) => Some(t.into_bytes()),
                Ev::Binary(b) => Some(b),
                _ => None,
            })
            .collect();
        prop_assert_eq!(got, want);
    }

    #[test]
    fn prop_keepalive_deadline_monotone_and_progresses(
        ping in 1u64..10_000, idle in 1u64..20_000, steps in prop::collection::vec((0u64..5_000, any::<bool>()), 1..40),
    ) {
        use core::time::Duration;
        let k = straumr_ws::Keepalive::new()
            .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_millis(ping)).unwrap())
            .with_idle_timeout(Duration::from_millis(idle));
        let mut conn = ConnectionOptions::new().with_keepalive(k).server();
        let mut now = 0u64;
        prop_assert_eq!(conn.on_time(straumr_ws::Moment::from_millis(now)), Ok(straumr_ws::Tick::Nothing));
        for (advance, input) in steps {
            if input {
                let _feed_result = conn.feed(&client_frame(0xA, true, b""));
                drop(conn.poll());
            }
            now += advance;
            let deadline = conn.next_deadline();
            match conn.on_time(straumr_ws::Moment::from_millis(now)) {
                Err(_) => {
                    // Closed: only the wait for the unsent Close stays
                    // armed, and it lies in the future.
                    match conn.next_deadline() {
                        None => prop_assert_eq!(conn.buffered_output(), 0),
                        Some(d) => {
                            prop_assert!(conn.buffered_output() > 0);
                            prop_assert!(d > straumr_ws::Moment::from_millis(now));
                        }
                    }
                    break;
                }
                Ok(_) => {
                    if let (Some(before), Some(after)) = (deadline, conn.next_deadline()) {
                        // A tick at or past a deadline moves it on.
                        if before <= straumr_ws::Moment::from_millis(now) && !input {
                            prop_assert!(after > before || after > straumr_ws::Moment::from_millis(now));
                        }
                    }
                }
            }
        }
    }
}
