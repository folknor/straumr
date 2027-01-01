use super::*;

// ---- The budgets, each at its last frame that passes and the first that does
// not.

fn encoded(f: &Frame<'_>) -> Vec<u8> {
    let mut wire = vec![];
    frame::encode(f, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
    wire
}

fn error_of(c: &mut ClientConn, wire: &[u8]) -> Option<ConnErrorKind> {
    assert_eq!(c.feed(wire), wire.len());
    match drain_client(c).pop() {
        Some(C::Error(e)) => Some(e),
        _ => None,
    }
}

const PING: Frame<'static> = Frame::Ping {
    ack: false,
    payload: [7; 8],
};

/// The request does, so that the control frames of a server whose answer was
/// not waited for are paid for. The response does not pay again.
#[test]
fn a_request_and_its_body_pay_for_control_frames() {
    let mut c = client(Config::new().control_budget(ControlBudget {
        burst: 1,
        per_work: 1,
    }));
    let ping = encoded(&PING);
    assert_eq!(error_of(&mut c, &ping), None);
    let id = c
        .send_request(&get("/"), AfterHeaders::End)
        .unwrap()
        .value();
    assert_eq!(error_of(&mut c, &ping), None);
    let ok = [(&b":status"[..], &b"200"[..])];
    headers(&mut c, &mut initial_encoder(), id, &ok, false);
    feed_all(&mut c, &data(id, false));
    assert_eq!(drain_client(&mut c).len(), 1);
    assert_eq!(error_of(&mut c, &ping), None);
    assert_eq!(
        error_of(&mut c, &ping),
        Some(ConnErrorKind::Budget(ConnectionBudget::Control(
            ControlBudget {
                burst: 1,
                per_work: 1
            }
        )))
    );

    let mut c = client(Config::new().control_budget(ControlBudget {
        burst: 1,
        per_work: 1,
    }));
    let id = c
        .send_request(&get("/"), AfterHeaders::End)
        .unwrap()
        .value();
    assert_eq!(error_of(&mut c, &ping), None);
    headers(&mut c, &mut initial_encoder(), id, &ok, false);
    assert_eq!(
        error_of(&mut c, &ping),
        Some(ConnErrorKind::Budget(ConnectionBudget::Control(
            ControlBudget {
                burst: 1,
                per_work: 1
            }
        )))
    );
}

/// A page is left: all its requests are cancelled at once, and the server has
/// answered each of them already. More of them than the control budget has.
#[test]
fn answers_to_cancelled_requests_are_no_flood() {
    let mut c = client(Config::new());
    let ids: Vec<u32> = (0..1500)
        .map(|_| {
            c.send_request(&get("/"), AfterHeaders::End)
                .unwrap()
                .value()
        })
        .collect();
    for &id in &ids {
        c.reset(sid(id), ErrorCode::CANCEL);
    }
    c.consume_output(c.output().len()).unwrap();
    let mut enc = initial_encoder();
    for &id in &ids {
        let fields = [(&b":status"[..], &b"200"[..])];
        assert!(headers(&mut c, &mut enc, id, &fields, false).is_empty());
        let mut wire = encoded(&Frame::Data {
            stream: sid(id),
            end_stream: true,
            data: b"",
            padding: None,
        });
        wire.extend(encoded(&Frame::RstStream {
            stream: sid(id),
            code: ErrorCode::NO_ERROR,
        }));
        assert_eq!(error_of(&mut c, &wire), None);
    }
    assert_eq!(c.recent_resets.len(), 0);
}

#[test]
fn a_cancelled_request_has_only_so_many_sections_to_come() {
    // Interim heads, the final one, and the trailers, less what has come.
    for (come, due) in [(0, 4), (1, 3), (2, 2), (3, 1)] {
        let mut c = client(Config::new().max_interim(2).control_budget(ControlBudget {
            burst: 0,
            per_work: 0,
        }));
        let id = c
            .send_request(&get("/"), AfterHeaders::End)
            .unwrap()
            .value();
        let mut enc = initial_encoder();
        for i in 0..come {
            let status: &[u8] = if i == 2 { b"200" } else { b"103" };
            let events = headers(&mut c, &mut enc, id, &[(b":status", status)], false);
            assert_eq!(events.len(), 1);
        }
        c.reset(sid(id), ErrorCode::CANCEL);
        for _ in 0..due {
            let events = headers(&mut c, &mut enc, id, &[(b"x", b"1")], false);
            assert!(events.is_empty(), "{come}: {events:?}");
        }
        assert_eq!(
            headers(&mut c, &mut enc, id, &[(b"x", b"1")], false),
            [C::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
                ControlBudget {
                    burst: 0,
                    per_work: 0
                }
            )))]
        );
    }
}

/// Like any other reset for a fault of the server.
#[test]
fn too_many_interim_heads_are_charged_as_a_reset() {
    let mut c = client(Config::new().max_interim(0).reset_budget(ResetBudget {
        burst: 1,
        per_response: 0,
    }));
    let mut enc = initial_encoder();
    let early = [(&b":status"[..], &b"103"[..])];
    for last in [false, true] {
        let id = c
            .send_request(&get("/"), AfterHeaders::End)
            .unwrap()
            .value();
        c.consume_output(c.output().len()).unwrap();
        let events = headers(&mut c, &mut enc, id, &early, false);
        let rejected = C::Reset {
            stream: id,
            outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Fields(
                Rejection::OverLimit(OverLimit::interim(0)),
            ))),
        };
        if last {
            assert_eq!(events, [C::ResetsSpent, rejected]);
        } else {
            assert_eq!(events, [rejected]);
        }
        let kind = c.output()[3];
        assert_eq!(kind, if last { 7 } else { 3 }, "GOAWAY or RST_STREAM");
    }
}

/// The server has got one response too many wrong. That keeps the client from
/// asking for more, and costs it nothing that it has asked for.
#[test]
fn a_client_without_reset_credit_finishes_what_it_has_begun() {
    let mut c = client(Config::new().reset_budget(ResetBudget {
        burst: 0,
        per_response: 4,
    }));
    let mut enc = initial_encoder();
    let ids: Vec<u32> = (0..3)
        .map(|_| {
            c.send_request(&get("/"), AfterHeaders::End)
                .unwrap()
                .value()
        })
        .collect();
    let bad = [(&b":status"[..], &b"20"[..])];
    let events = headers(&mut c, &mut enc, ids[0], &bad, true);
    assert!(
        matches!(events[..], [C::ResetsSpent, C::Reset { stream: 1, .. }]),
        "{events:?}"
    );
    assert!(!c.can_open());
    assert_eq!(
        c.send_request(&get("/"), AfterHeaders::End),
        Err(SendError::GoingAway)
    );
    // No other word of it, whatever else is wrong or right.
    let events = headers(&mut c, &mut enc, ids[1], &bad, true);
    assert!(
        matches!(events[..], [C::Reset { stream: 3, .. }]),
        "{events:?}"
    );
    assert!(!c.is_done());
    let good = [(&b":status"[..], &b"204"[..])];
    let events = headers(&mut c, &mut enc, ids[2], &good, true);
    assert_eq!(
        events,
        [C::Response {
            stream: 5,
            status: 204,
            end: true
        }]
    );
    assert!(c.is_done());
    assert!(!c.can_open(), "a good response does not bring it back");
}

/// Every response received allows for the resets it is set to, up to the burst.
#[test]
fn received_responses_pay_for_resets() {
    let mut c = client(Config::new().reset_budget(ResetBudget {
        burst: 3,
        per_response: 2,
    }));
    let mut enc = initial_encoder();
    let mut respond = |status: &[u8]| {
        let id = c
            .send_request(&get("/"), AfterHeaders::End)
            .unwrap()
            .value();
        let events = headers(&mut c, &mut enc, id, &[(b":status", status)], true);
        c.consume_output(c.output().len()).unwrap();
        !events.contains(&C::ResetsSpent)
    };
    for (good, bad) in [(1, 3), (1, 2), (2, 3)] {
        assert!((0..good).all(|_| respond(b"204")));
        assert!((0..bad).all(|_| respond(b"20")));
    }
    assert!(!respond(b"20"));
}

/// Wherever the writing has got to, the peer reads whole frames and whole field
/// blocks up to the `GOAWAY`, and nothing of a request that had not begun.
#[test]
fn a_client_that_ends_sends_nothing_that_had_not_begun() {
    let long = "v".repeat(40_000);
    let build = || {
        let mut c = ClientConn::new(Config::new());
        let fields = [HeaderField::new(b"x-long", long.as_bytes())];
        let parts = RequestParts {
            fields: &fields,
            ..get("/long")
        };
        c.send_request(&parts, AfterHeaders::End).unwrap();
        c.send_request(&get("/next"), AfterHeaders::End).unwrap();
        c
    };
    let whole = build().output().to_vec();
    let mut starts = Vec::new();
    let mut at = crate::H2_PREFACE.len();
    while let Some(header) = frame::FrameHeader::parse(&whole[at..]) {
        starts.push((at, header));
        at += frame::HEADER_LEN + header.len as usize;
    }
    assert_eq!(at, whole.len());
    let continues = |kind| kind == frame::FrameType::CONTINUATION;
    assert!(starts.iter().any(|(_, header)| continues(header.kind)));
    // Where it can stop. What comes before the first request is never left out.
    let first = starts
        .iter()
        .position(|(_, header)| header.kind == frame::FrameType::HEADERS)
        .unwrap();
    let mut ends: Vec<usize> = starts[first..]
        .iter()
        .filter(|(_, header)| !continues(header.kind))
        .map(|(at, _)| *at)
        .collect();
    ends.push(whole.len());
    let near = starts.iter().map(|(at, _)| *at).chain([whole.len()]);
    let cuts = near.flat_map(|at| [at - 1, at, at + 1, at + 8, at + 9]);
    for written in cuts.chain([0, 1]).filter(|n| *n <= whole.len()) {
        for step in [written.max(1), 7] {
            let mut c = build();
            let mut left = written;
            while left > 0 {
                let n = left.min(step);
                c.consume_output(n).unwrap();
                left -= n;
            }
            c.close_with(ErrorCode::INTERNAL_ERROR, "why");
            let end = *ends.iter().find(|end| **end >= written).unwrap();
            let kept = c.output().strip_prefix(&whole[written..end]);
            let goaway = encoded(&Frame::GoAway {
                last_stream: None,
                code: ErrorCode::INTERNAL_ERROR,
                debug: b"why",
            });
            assert_eq!(kept, Some(&goaway[..]), "after {written}");
        }
    }
}

#[test]
fn eviction_follows_reset_order_and_keeps_the_highest_forgotten_id() {
    let mut c = client(Config::new().control_budget(ControlBudget {
        burst: 0,
        per_work: 0,
    }));
    for _ in 0..300 {
        c.send_request(&get("/"), AfterHeaders::End).unwrap();
    }
    for id in (1..600).rev().step_by(2) {
        c.reset(sid(id), ErrorCode::CANCEL);
    }
    c.consume_output(c.output().len()).unwrap();
    c.shrink_idle_above(0);
    for _ in 0..302 {
        let stream = c.send_request(&get("/"), AfterHeaders::End).unwrap();
        c.reset(stream, ErrorCode::CANCEL);
    }
    assert_eq!(c.recent_resets.len(), 600);
    assert_eq!(c.side.forgotten, Some(ClientId(sid(599))));
    assert!(!c.recently_reset(sid(599)));
    assert!(!c.recently_reset(sid(597)));
    assert!(c.recently_reset(sid(595)));
    // A remembered stream below the watermark still has its own allowance.
    assert_eq!(error_of(&mut c, &data(595, true)), None);
    assert!(c.recent_resets.get_mut(sid(595)).unwrap().ended);
}
