use super::output_budget::budgeted;
use crate::common;
use straumr_test_ws::frames::{decode_frames, drive};
use straumr_ws::frame::Opcode;
use straumr_ws::{Connection, ConnectionOptions, Limits, PreparedMessage, SendRefusal};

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
    c.send_text_fragment("a", straumr_ws::frame::Finality::More)
        .unwrap();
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
