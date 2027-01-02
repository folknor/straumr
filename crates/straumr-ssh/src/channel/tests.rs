use super::*;

type Client = Channel<u32>;
const OPEN: &[u8] = b"\x5a\0\0\0\x07session\0\0\0\0\0\x20\0\0\0\0\x80\0";
const REQUEST: &[u8] = b"\x62\0\0\0\x2a\0\0\0\x09subsystem\x01\0\0\0\x04sftp";
const SUCCESS: &[u8] = &[99, 0, 0, 0, 0];
const EOF: &[u8] = &[96, 0, 0, 0, 0];
const CLOSE: &[u8] = &[97, 0, 0, 0, 0];

fn fields(code: u8, words: &[u32], bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![code];
    v.extend(words.iter().flat_map(|word| word.to_be_bytes()));
    v.extend(bytes);
    v
}

fn message(code: u8) -> Vec<u8> {
    match code {
        80 => fields(code, &[1], b"x\x01"),
        90 => fields(code, &[7], b"session\0\0\0\x08\0\0\0\0\0\0\x80\0"),
        91 => fields(code, &[0, 42, 0, 32768], &[]),
        92 => fields(code, &[0, 1, 0, 0], &[]),
        93 => fields(code, &[0, 1], &[]),
        94 => fields(code, &[0, 1], b"a"),
        95 => fields(code, &[0, 1, 1], b"b"),
        98 => fields(code, &[0, 1], b"x\x01"),
        _ => fields(code, &[0], &[]),
    }
}

fn expect(c: &mut Client, payload: &[u8]) {
    assert_eq!(&**c.control().unwrap().unwrap(), payload);
    assert!(c.control().unwrap().is_none());
    c.written().unwrap();
}

fn state(stage: usize) -> Client {
    let mut c = Client::default();
    if stage == 0 {
        return c;
    }
    expect(&mut c, OPEN);
    if stage == 1 {
        return c;
    }
    assert_eq!(c.input(&message(91), 0), Ok(Event::None));
    if stage == 2 {
        return c;
    }
    expect(&mut c, REQUEST);
    if stage == 3 {
        return c;
    }
    if stage == 7 {
        assert_eq!(c.input(&message(100), 0), Ok(Event::Refused));
        return c;
    }
    assert_eq!(c.input(SUCCESS, 0), Ok(Event::Ready));
    if stage == 8 || stage == 9 {
        c.close().unwrap();
        assert!(c.control().unwrap().is_some());
        if stage == 9 {
            c.written().unwrap();
        }
        return c;
    }
    if stage == 4 {
        return c;
    }
    assert_eq!(c.input(EOF, 0), Ok(Event::Eof));
    if stage == 5 {
        return c;
    }
    assert_eq!(c.input(CLOSE, 0), Ok(Event::Close));
    c
}

#[test]
fn service_dispatch_and_exact_lengths() {
    for stage in 0..=9 {
        for code in 0..=255 {
            let payload = message(code);
            let mut c = state(stage);
            let result = c.input(&payload, 0);
            let allowed = match code {
                80 | 90 => true,
                91 | 92 => stage == 1,
                93 | 97 | 98 => matches!(stage, 2..=5 | 7..=9),
                94 | 95 => matches!(stage, 4 | 8 | 9),
                96 => matches!(stage, 2..=4 | 7..=9),
                99 | 100 => stage == 3,
                _ => false,
            };
            assert_eq!(
                result.is_ok() || matches!(result, Err(Error::OpenFailed { .. })),
                allowed,
                "{stage} {code} {result:?}"
            );
            if !allowed {
                assert_eq!(c.input(&message(80), 0), Err(Error::Closed));
                continue;
            }
            for n in 0..payload.len() {
                assert!(matches!(
                    state(stage).input(&payload[..n], 0),
                    Err(Error::Wire(_))
                ));
            }
            if code >= 91 {
                let mut wrong = payload.clone();
                wrong[4] = 42;
                assert_eq!(state(stage).input(&wrong, 0), Err(Error::Recipient));
            }
            if !matches!(code, 80 | 98) {
                let mut trailing = payload;
                trailing.push(0);
                assert_eq!(
                    state(stage).input(&trailing, 0),
                    Err(Error::Wire(wire::Error::Trailing))
                );
            }
        }
    }
}

#[test]
fn only_completed_requests_can_receive_an_answer() {
    for (stage, number) in [(0, 91), (0, 92), (2, 99), (2, 100)] {
        let mut c = state(stage);
        assert!(c.control().unwrap().is_some());
        assert_eq!(c.input(&message(number), 0), Err(Error::Unexpected));
        assert_eq!(c.written(), Err(Error::Closed));
    }
    let mut c = state(3);
    assert_eq!(c.input(&message(100), 0), Ok(Event::Refused));
    assert!(c.send(b"init").is_err());
    expect(&mut c, &[97, 0, 0, 0, 42]);
    let mut failure = fields(92, &[0, 7, 5000], &[1; 5000]);
    failure.extend([0; 4]);
    assert_eq!(
        state(1).input(&failure, 0),
        Err(Error::OpenFailed {
            reason: 7,
            description: vec![1; limits::CHANNEL_DIAGNOSTIC]
        })
    );
}

#[test]
fn openssh_zero_window_and_packet_commitment() {
    let mut c = state(0);
    assert_eq!(
        c.input(&fields(80, &[23], b"hostkeys-00@openssh.com\0opaque"), 0),
        Ok(Event::None)
    );
    expect(&mut c, OPEN);
    assert_eq!(
        c.input(&fields(91, &[0, 42, 0, 2], &[]), 0),
        Ok(Event::None)
    );
    expect(&mut c, REQUEST);
    assert_eq!(c.input(&fields(93, &[0, 3], &[]), 0), Ok(Event::None));
    assert!(c.send(b"abc").is_err());
    assert_eq!(c.input(SUCCESS, 0), Ok(Event::Ready));
    let first = c.send(b"abc").unwrap().unwrap();
    assert_eq!(first.accepted.get(), 2);
    assert_eq!(&**first.payload, &fields(94, &[42, 2], b"ab"));
    assert!(c.send(b"c").unwrap().is_none());
    assert_eq!(c.input(&message(94), 9), Ok(Event::Data));
    c.written().unwrap();
    assert_eq!(c.send(b"c").unwrap().unwrap().accepted.get(), 1);
    c.written().unwrap();
    assert!(c.send(b"d").unwrap().is_none());
    assert_eq!(
        c.input(&fields(93, &[0, u32::MAX], &[]), 0),
        Ok(Event::None)
    );
    assert_eq!(c.input(&message(93), 0), Err(Error::Window));
    assert_eq!(
        state(1).input(&fields(91, &[0, 1, 1, 0], &[]), 0),
        Err(Error::PacketSize)
    );
}

#[test]
fn ordered_refusals_even_at_zero_credit() {
    let mut c = state(4);
    for (kind, reason) in [
        ("session", 1),
        ("x11", 1),
        ("forwarded-tcpip", 1),
        ("unknown", 3),
    ] {
        let mut open = fields(90, &[small(kind.len()).unwrap()], kind.as_bytes());
        open.extend(&fields(0, &[77, 0, 32768], &[])[1..]);
        assert_eq!(
            c.input(&open, 0),
            Ok(Event::Reply(fields(92, &[77, reason, 0, 0], &[])))
        );
    }
    for code in [98, 80, 98, 80] {
        let mut request = message(code);
        request.extend(b"opaque");
        let expected = if code == 98 {
            vec![100, 0, 0, 0, 42]
        } else {
            vec![82]
        };
        assert_eq!(c.input(&request, 0), Ok(Event::Reply(expected)));
        request[if code == 98 { 10 } else { 6 }] = 0;
        assert_eq!(c.input(&request, 0), Ok(Event::None));
    }
    assert_eq!(c.input(&message(93), 0), Ok(Event::None));
    assert_eq!(c.send(b"xy").unwrap().unwrap().accepted.get(), 1);
}

fn full_window() -> Client {
    let mut c = state(4);
    let data = vec![7; limits::CHANNEL_DATA];
    for i in 1..limits::WINDOW / limits::CHANNEL_DATA {
        let kind = if i % 2 == 0 { 1 } else { 99 };
        assert_eq!(
            c.input(&fields(95, &[0, kind, 32768], &data), 0),
            Ok(Event::None)
        );
    }
    assert_eq!(
        c.input(&fields(94, &[0, 32768], &data), 123),
        Ok(Event::Data)
    );
    c
}

#[test]
fn shared_credit_only_for_consumed_bytes_and_only_once() {
    let mut c = full_window();
    assert_eq!(c.receive.remaining, 0);
    assert_eq!(c.consume_data(32769), Err(Error::Consumption));
    c.consume_data(1).unwrap();
    let release = small(limits::WINDOW - 32767).unwrap();
    assert_eq!(
        &**c.control().unwrap().unwrap(),
        &fields(93, &[42, release], &[])
    );
    c.consume_data(3).unwrap();
    assert_eq!(c.receive.remaining, 0);
    c.written().unwrap();
    let suffix = c.data().unwrap();
    assert_eq!(*suffix.mark(), 123);
    assert_eq!(suffix.bytes(), &[7; 32764]);
    c.consume_data(32764).unwrap();
    assert_eq!(c.consume_data(1), Err(Error::Consumption));
    assert!(c.control().unwrap().is_none());
    assert_eq!(c.receive.consumed, 32767);
    assert_eq!(c.receive.remaining + c.receive.consumed, limits::WINDOW);
    assert_eq!(full_window().input(&message(95), 0), Err(Error::Window));
    let mut c = full_window();
    c.consume_data(32768).unwrap();
    assert!(c.control().unwrap().is_some());
    assert_eq!(c.input(&message(94), 0), Err(Error::Window));
}

#[test]
fn bounded_stderr_and_data() {
    let mut c = full_window();
    c.consume_data(32768).unwrap();
    expect(
        &mut c,
        &fields(93, &[42, small(limits::WINDOW).unwrap()], &[]),
    );
    assert_eq!(c.input(&message(95), 0), Ok(Event::None));
    let (a, b) = c.stderr();
    let tail = [a, b].concat();
    assert_eq!(tail.len(), limits::STDERR_TAIL);
    assert_eq!(tail.last(), Some(&b'b'));
    assert!(tail[..tail.len() - 1].iter().all(|&x| x == 7));
    for words in [&[0, 32769][..], &[0, 1, 32769]] {
        let code = if words.len() == 2 { 94 } else { 95 };
        assert_eq!(
            state(4).input(&fields(code, words, &[0; 32769]), 0),
            Err(Error::PacketSize)
        );
    }
}

#[test]
fn several_windows_both_ways_with_pauses() {
    let mut c = state(4);
    let bytes = vec![35; limits::CHANNEL_DATA + 1];
    for i in 0..200 {
        assert_eq!(c.input(&fields(93, &[0, 32768], &[]), 0), Ok(Event::None));
        let sent = c.send(&bytes).unwrap().unwrap();
        assert_eq!(sent.accepted.get(), 32768);
        assert_eq!(&sent.payload[9..], &bytes[..32768]);
        assert_eq!(
            c.input(&fields(94, &[0, 32768], &bytes[..32768]), i),
            Ok(Event::Data)
        );
        c.consume_data(100).unwrap();
        c.written().unwrap();
        assert_eq!(*c.data().unwrap().mark(), i);
        assert_eq!(c.data().unwrap().bytes(), &bytes[100..32768]);
        c.consume_data(32668).unwrap();
        if i % 4 == 3 {
            expect(&mut c, &fields(93, &[42, 131072], &[]));
        }
    }
}

#[test]
fn independent_halves_and_exit_evidence() {
    let status = fields(98, &[0, 11], b"exit-status\0\xff\xff\xff\xff");
    let signal = fields(
        98,
        &[0, 11],
        b"exit-signal\0\0\0\0\x04TERM\x01\0\0\0\x03bye\0\0\0\0",
    );
    let mut c = state(5);
    assert_eq!(c.input(&message(93), 0), Ok(Event::None));
    assert!(c.send(b"x").unwrap().is_some());
    c.send_eof().unwrap();
    assert!(c.control().unwrap().is_none());
    c.written().unwrap();
    expect(&mut c, &[96, 0, 0, 0, 42]);
    assert!(c.sent_eof() && c.peer_eof());
    assert_eq!(c.input(&status, 0), Ok(Event::Exit));
    assert_eq!(c.exit(), Some(&Exit::Status(u32::MAX)));
    assert_eq!(c.input(&signal, 0), Err(Error::Unexpected));
    let mut c = state(4);
    c.send_eof().unwrap();
    expect(&mut c, &[96, 0, 0, 0, 42]);
    assert!(c.send(b"no").is_err());
    assert_eq!(c.input(&signal, 0), Ok(Event::Exit));
    assert_eq!(
        c.exit(),
        Some(&Exit::Signal {
            name: "TERM".into(),
            core_dumped: true,
            message: b"bye".to_vec()
        })
    );
    assert_eq!(c.input(&message(94), 1), Ok(Event::Data));
    c.consume_data(1).unwrap();
    assert_eq!(c.input(EOF, 0), Ok(Event::Eof));
}

#[test]
fn close_crossings_preserve_unread_input_and_finish_once() {
    for local_first in [true, false] {
        for partial in [true, false] {
            let mut c = state(4);
            assert_eq!(c.input(&message(93), 0), Ok(Event::None));
            assert!(c.send(b"x").unwrap().is_some());
            if local_first {
                c.close().unwrap();
            }
            if !partial {
                c.written().unwrap();
                if local_first {
                    expect(&mut c, &[97, 0, 0, 0, 42]);
                }
            }
            assert_eq!(c.input(&message(94), 17), Ok(Event::Data));
            assert_eq!(c.input(CLOSE, 0), Ok(Event::Close));
            assert!(c.send(b"no").is_err());
            if partial {
                c.written().unwrap();
            }
            if partial || !local_first {
                expect(&mut c, &[97, 0, 0, 0, 42]);
            }
            assert!(c.control().unwrap().is_none());
            assert!(!c.finished());
            assert_eq!(*c.data().unwrap().mark(), 17);
            c.consume_data(1).unwrap();
            assert!(c.finished() && !c.peer_eof() && c.exit().is_none());
        }
    }
}

#[test]
fn exit_fields_require_one_exact_report_after_startup() {
    for body in [
        &b"exit-status\0\0\0\0\0"[..],
        b"exit-signal\0\0\0\0\x03INT\0\0\0\0\0\0\0\0\0",
    ] {
        let mut report = fields(98, &[0, 11], body);
        assert!(state(3).input(&report, 0).is_err());
        for n in 0..report.len() {
            assert!(state(4).input(&report[..n], 0).is_err());
        }
        assert_eq!(state(9).input(&report, 0), Ok(Event::Exit));
        report[20] = 1;
        assert!(state(4).input(&report, 0).is_err());
        report[20] = 0;
        report.push(0);
        assert_eq!(
            state(4).input(&report, 0),
            Err(Error::Wire(wire::Error::Trailing))
        );
    }
}

#[test]
fn packet_and_window_product() {
    let sizes = [0, 1, 17, 32767, 32768, 32769, u32::MAX];
    let input: Vec<_> = (0..=255u8).cycle().take(65539).collect();
    for credit in sizes {
        for maximum in sizes {
            let mut c = state(1);
            let open = c.input(&fields(91, &[0, 42, credit, maximum], &[]), 0);
            if maximum == 0 {
                assert_eq!(open, Err(Error::PacketSize));
                continue;
            }
            assert_eq!(open, Ok(Event::None));
            expect(&mut c, REQUEST);
            assert_eq!(c.input(SUCCESS, 0), Ok(Event::Ready));
            let mut remaining = u64::from(credit);
            let mut offset = 0;
            for length in [0, 1, 32767, 32768, 32769, 65539] {
                let bytes = &input[offset..length];
                let count = remaining.min(u64::from(maximum)).min(32768);
                let n = bytes.len().min(usize::try_from(count).unwrap());
                let packet = c.send(bytes).unwrap();
                if n == 0 {
                    assert!(packet.is_none());
                    continue;
                }
                let packet = packet.unwrap();
                assert_eq!(packet.accepted.get(), n);
                assert_eq!(
                    &**packet.payload,
                    fields(94, &[42, small(n).unwrap()], &bytes[..n])
                );
                assert!((packet.payload.len() + 5).next_multiple_of(16) <= limits::PACKET);
                assert!(c.send(bytes).unwrap().is_none());
                c.written().unwrap();
                offset += n;
                remaining -= u64::try_from(n).unwrap();
            }
            let fill = u32::try_from(u64::from(u32::MAX) - remaining).unwrap();
            assert_eq!(c.input(&fields(93, &[0, fill], &[]), 0), Ok(Event::None));
            for i in 0..256 {
                let n = (i % maximum) + 1;
                assert_eq!(c.input(&fields(93, &[0, 0], &[]), 0), Ok(Event::None));
                assert_eq!(
                    c.send(&input[..usize::try_from(n).unwrap()])
                        .unwrap()
                        .unwrap()
                        .accepted
                        .get(),
                    usize::try_from(n).unwrap()
                );
                assert_eq!(c.input(&fields(93, &[0, n], &[]), 0), Ok(Event::None));
                c.written().unwrap();
            }
            assert_eq!(c.input(&message(93), 0), Err(Error::Window));
        }
    }
}

#[test]
fn stalled_tail_and_control_at_zero_in_both_directions() {
    for n in [16383, 16384, 16385, 32767, 32768, 32769] {
        let mut c = state(4);
        let bytes: Vec<_> = (0..=255u8).cycle().take(n).collect();
        let event = c.input(&fields(95, &[0, 1, small(n).unwrap()], &bytes), 0);
        if n > limits::CHANNEL_DATA {
            assert_eq!(event, Err(Error::PacketSize));
        } else {
            assert_eq!(event, Ok(Event::None));
            let (a, b) = c.stderr();
            assert_eq!([a, b].concat(), bytes[n.saturating_sub(16384)..]);
        }
    }
    let mut c = full_window();
    assert!(c.send(b"x").unwrap().is_none());
    assert_eq!(
        c.input(&message(98), 0),
        Ok(Event::Reply(vec![100, 0, 0, 0, 42]))
    );
    assert_eq!(c.input(&message(93), 0), Ok(Event::None));
    assert_eq!(c.send(b"xy").unwrap().unwrap().accepted.get(), 1);
    c.written().unwrap();
    assert_eq!(c.input(EOF, 0), Ok(Event::Eof));
    assert_eq!(c.input(CLOSE, 0), Ok(Event::Close));
    expect(&mut c, &[97, 0, 0, 0, 42]);
    assert!(!c.finished());
    assert_eq!(*c.data().unwrap().mark(), 123);
    c.consume_data(32768).unwrap();
    assert!(c.finished());
}

#[test]
fn diagnostic_and_last_window_byte() {
    for n in [4095, 4096, 4097] {
        let mut failure = fields(92, &[0, 1, small(n).unwrap()], &vec![42; n]);
        failure.extend([0; 4]);
        assert_eq!(
            state(1).input(&failure, 0),
            Err(Error::OpenFailed {
                reason: 1,
                description: vec![42; n.min(4096)]
            })
        );
    }
    for kind in [1, 99] {
        let mut c = state(4);
        let block = fields(95, &[0, kind, 32768], &[0; 32768]);
        for _ in 0..63 {
            assert_eq!(c.input(&block, 0), Ok(Event::None));
        }
        assert_eq!(
            c.input(&fields(95, &[0, kind, 32767], &[0; 32767]), 0),
            Ok(Event::None)
        );
        assert_eq!(c.receive.remaining, 1);
        assert_eq!(c.input(&message(94), 1), Ok(Event::Data));
        assert_eq!(c.receive.remaining, 0);
        assert_eq!(c.input(&message(95), 2), Err(Error::Window));
    }
}

#[test]
fn adjustment_threshold_and_signal_diagnostic() {
    let mut c = state(4);
    for _ in 0..3 {
        assert_eq!(
            c.input(&fields(95, &[0, 1, 32768], &[0; 32768]), 0),
            Ok(Event::None)
        );
        assert!(c.control().unwrap().is_none());
    }
    assert_eq!(c.input(&message(95), 0), Ok(Event::None));
    expect(&mut c, &fields(93, &[42, 98305], &[]));
    for n in [4095, 4096, 4097] {
        let mut c = state(4);
        let mut signal = fields(98, &[0, 11], b"exit-signal\0\0\0\0\x04TERM\0");
        signal.extend(small(n).unwrap().to_be_bytes());
        signal.extend(vec![21; n]);
        signal.extend([0; 4]);
        assert_eq!(c.input(&signal, 0), Ok(Event::Exit));
        let Some(Exit::Signal { message, .. }) = c.exit() else {
            panic!()
        };
        assert_eq!(message, &vec![21; n.min(4096)]);
    }
}
