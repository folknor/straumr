use super::*;

// ---- Attacks: each one must end the connection with its budget, or for resets
// what the connection takes, and must get through when the budget is turned off.

/// Nothing is taken any more, and whoever goes on all the same runs out of
/// credit for frames that do nothing.
const NO_MORE: [Ev; 2] = [
    Ev::ResetsSpent,
    Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
        ServerConfig::new().get_control_budget(),
    ))),
];

#[test]
fn test_attack_rapid_reset() {
    assert_eq!(rapid_reset(Config::new(), 1000), NO_MORE);
    assert!(
        rapid_reset(
            Config::new().reset_budget(ResetBudget {
                burst: u32::MAX,
                per_response: u32::MAX
            }),
            1000
        )
        .is_empty()
    );
}

#[test]
fn test_browser_cancels_stay_under_the_reset_budget() {
    // 1,000 requests answered, and one in five cancelled before its answer.
    let (mut conn, _) = open(Config::new());
    for i in 0..1000u32 {
        let id = 2 * i + 1;
        let mut c = Client::bare();
        let _ = c.get(id, "/");
        if i % 5 == 0 {
            let _ = c.frame(&Frame::RstStream {
                stream: sid(id),
                code: ErrorCode::CANCEL,
            });
        }
        let evs = run(&mut conn, &c.take());
        assert!(
            !evs.iter().any(|e| matches!(e, Ev::Error(_))),
            "{i}: {evs:?}"
        );
        if i % 5 != 0 {
            assert_eq!(
                conn.send_headers(sid(id), crate::status::NO_CONTENT, &[], AfterHeaders::End),
                Ok(ResponsePlan::Ended)
            );
        }
        let n = conn.output().len();
        conn.consume_output(n).unwrap();
    }
}

/// Provoked resets ("MadeYouReset"): frames that make the server reset the
/// stream itself, here a zero WINDOW_UPDATE.
#[test]
fn test_attack_provoked_resets() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        for i in 0..1000u32 {
            let id = 2 * i + 1;
            let _ = c.get(id, "/");
            c.wire
                .extend_from_slice(&[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            // The stream identifier is bytes 5 to 8 of the 13-byte frame.
            let at = c.wire.len() - 8;
            c.wire[at..at + 4].copy_from_slice(&id.to_be_bytes());
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_) | Ev::ResetsSpent));
        evs
    };
    assert_eq!(attack(Config::new()), NO_MORE);
    assert!(
        attack(Config::new().reset_budget(ResetBudget {
            burst: u32::MAX,
            per_response: u32::MAX
        }))
        .is_empty()
    );
}

#[test]
fn test_attack_continuation_flood() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        let _ = c.frame(&Frame::Headers {
            stream: sid(1),
            end_stream: true,
            end_headers: false,
            priority: None,
            fragment: b"",
            padding: None,
        });
        for _ in 0..10_000 {
            let _ = c.frame(&Frame::Continuation {
                stream: sid(1),
                end_headers: false,
                fragment: b"",
            });
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        evs
    };
    assert_eq!(
        attack(Config::new()),
        [Ev::Error(ConnErrorKind::Budget(
            ConnectionBudget::Continuations {
                stream: sid(1),
                limit: ServerConfig::new().get_max_continuations()
            }
        ))]
    );
    assert!(attack(Config::new().max_continuations(u32::MAX)).is_empty());
}

#[test]
fn test_attack_header_block_too_large() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        let junk = vec![0x82u8; 16_000];
        let _ = c.frame(&Frame::Headers {
            stream: sid(1),
            end_stream: true,
            end_headers: false,
            priority: None,
            fragment: &junk,
            padding: None,
        });
        for _ in 0..10 {
            let _ = c.frame(&Frame::Continuation {
                stream: sid(1),
                end_headers: false,
                fragment: &junk,
            });
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        evs
    };
    assert_eq!(
        attack(Config::new()),
        [Ev::Error(ConnErrorKind::Budget(
            ConnectionBudget::BlockBytes {
                stream: sid(1),
                limit: ServerConfig::new().get_max_header_block()
            }
        ))]
    );
    assert!(attack(Config::new().try_max_header_block(u32::MAX).unwrap()).is_empty());
}

#[test]
fn test_attack_hpack_bomb_is_oversized() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    // A 4,000-byte entry, then index 62 a thousand times in one block.
    let mut block = vec![0x40, 0x01, b'x', 0x7f, 0xf9, 0x1d];
    block.resize(block.len() + 3960, b'v');
    block.extend_from_slice(&[0xbe; 1000]);
    let _ = c.frame(&Frame::Headers {
        stream: sid(1),
        end_stream: true,
        end_headers: true,
        priority: None,
        fragment: &block,
        padding: None,
    });
    let evs = run_refusing(&mut conn, &c.take());
    assert_eq!(
        evs,
        [Ev::Oversized {
            stream: 1,
            reason: Rejection::OverLimit(OverLimit::header_list(
                conn.config.get_max_header_list_size()
            )),
            end: true
        }]
    );
    let out = reader.read(&mut conn);
    assert!(matches!(&out[0], Out::Headers { fields, .. } if fields[0].1 == "431"));
}

fn control_flood(config: Config, frame: &Frame<'_>, count: usize) -> Vec<Ev> {
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    for _ in 0..count {
        let _ = c.frame(frame);
    }
    // The flood is fed in pieces with the output read between them, so the
    // unread-answer budget is not what stops it.
    let wire = c.take();
    let mut evs = vec![];
    for piece in wire.chunks(4096) {
        evs.extend(run(&mut conn, piece));
        let n = conn.output().len();
        conn.consume_output(n).unwrap();
        if evs.iter().any(|e| matches!(e, Ev::Error(_))) {
            break;
        }
    }
    evs.retain(|e| matches!(e, Ev::Error(_)));
    evs
}

#[test]
fn test_attack_ping_flood() {
    let ping = Frame::Ping {
        ack: false,
        payload: [0; 8],
    };
    assert_eq!(
        control_flood(Config::new(), &ping, 20_000),
        [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ServerConfig::new().get_control_budget()
        )))]
    );
    assert!(
        control_flood(
            Config::new().control_budget(ControlBudget {
                burst: u32::MAX,
                per_work: u32::MAX
            }),
            &ping,
            20_000
        )
        .is_empty()
    );
}

#[test]
fn test_attack_settings_flood() {
    let settings = Frame::Settings(Settings::from_payload(&[0, 3, 0, 0, 0, 100]).unwrap());
    assert_eq!(
        control_flood(Config::new(), &settings, 20_000),
        [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ServerConfig::new().get_control_budget()
        )))]
    );
    assert!(
        control_flood(
            Config::new().control_budget(ControlBudget {
                burst: u32::MAX,
                per_work: u32::MAX
            }),
            &settings,
            20_000
        )
        .is_empty()
    );
}

#[test]
fn test_attack_empty_data_flood() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        let _ = c.post(1, &[]);
        for _ in 0..20_000 {
            let _ = c.data(1, b"", false);
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        evs
    };
    assert_eq!(
        attack(Config::new()),
        [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ServerConfig::new().get_control_budget()
        )))]
    );
    assert!(
        attack(Config::new().control_budget(ControlBudget {
            burst: u32::MAX,
            per_work: u32::MAX
        }))
        .is_empty()
    );
}

#[test]
fn test_attack_ping_without_reading() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        for _ in 0..5000 {
            let _ = c.frame(&Frame::Ping {
                ack: false,
                payload: [0; 8],
            });
        }
        // Nothing is read from the output.
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        (evs, conn.output().len())
    };
    // With the control budget on, it stops the flood first; off, the
    // unread answers are what stop it.
    assert_eq!(
        attack(Config::new()).0,
        [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ServerConfig::new().get_control_budget()
        )))]
    );
    let no_control = Config::new().control_budget(ControlBudget {
        burst: u32::MAX,
        per_work: u32::MAX,
    });
    let (evs, out) = attack(no_control);
    assert_eq!(
        evs,
        [Ev::Error(ConnErrorKind::Budget(
            ConnectionBudget::UnreadAnswers {
                queued: 1001,
                limit: 1000
            }
        ))]
    );
    assert!(out < 1100 * 17 + 100, "{out}");
    let (evs, out) = attack(no_control.try_max_unread_answers(u32::MAX).unwrap());
    assert!(evs.is_empty());
    assert!(out >= 5000 * 17);
}

#[test]
fn test_attack_stream_exhaustion_is_refused_not_queued() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    for i in 0..150u32 {
        let _ = c.get(2 * i + 1, "/");
    }
    let evs = run(&mut conn, &c.take());
    let requests = evs
        .iter()
        .filter(|e| matches!(e, Ev::Request { .. }))
        .count();
    let refused = evs
        .iter()
        .filter(|e| {
            matches!(
                e,
                Ev::Rejected {
                    reason: Rejection::TooManyStreams,
                    ..
                }
            )
        })
        .count();
    assert_eq!((requests, refused), (100, 50));
    assert_eq!(conn.open_streams(), 100);
}

#[test]
fn control_exhaustion_reports_its_budget() {
    let budget = ConnectionBudget::Control(ServerConfig::new().get_control_budget());
    let e = ConnError::new(ConnErrorKind::Budget(budget));
    assert_eq!(e.budget(), Some(budget));
    assert_eq!(e.code(), ErrorCode::ENHANCE_YOUR_CALM);
    assert!(
        ConnError::new(ConnErrorKind::FlowControl)
            .budget()
            .is_none()
    );
}

/// A client that sends requests and reads no response, which each end their
/// stream at once. It can wait for that end or give each stream up itself.
#[test]
fn test_attack_requests_without_reading() {
    let attack = |give_up: bool| {
        let (mut conn, _) = open(Config::new());
        let mut c = Client::bare();
        for i in 0..20_000u32 {
            let id = 2 * i + 1;
            let evs = run(&mut conn, &c.get(id, "/").take());
            if let Some(Ev::Error(e)) = evs.last() {
                return (*e, conn.output().len());
            }
            if conn.open_streams() == 1 {
                assert_eq!(
                    conn.send_headers(sid(id), crate::status::NO_CONTENT, &[], AfterHeaders::End),
                    Ok(ResponsePlan::Ended)
                );
            }
            if give_up {
                let _ = c.frame(&Frame::RstStream {
                    stream: sid(id),
                    code: ErrorCode::CANCEL,
                });
            }
        }
        panic!("the output grew to {}", conn.output().len())
    };
    let (error, out) = attack(false);
    assert_eq!(
        error,
        ConnErrorKind::Budget(ConnectionBudget::Control(
            ServerConfig::new().get_control_budget()
        ))
    );
    assert!(out < 20_000, "{out}");
    let (error, out) = attack(true);
    assert!(
        matches!(error, ConnErrorKind::Budget(ConnectionBudget::UnreadAnswers { queued, limit }) if queued > limit as usize)
    );
    assert!(out < 20_000, "{out}");
}

/// A whole answer to an oversized request earns the client nothing: that is
/// charged as a reset, and is no response completed.
#[test]
fn test_attack_oversized_requests() {
    let (mut conn, _) = open(Config::new().try_max_header_list_size(50).unwrap());
    let mut c = Client::bare();
    let mut evs = vec![];
    for i in 0..1000u32 {
        evs.extend(run_refusing(&mut conn, &c.get(2 * i + 1, "/").take()));
        conn.consume_output(conn.output().len()).unwrap();
        if matches!(evs.last(), Some(Ev::ResetsSpent)) {
            break;
        }
    }
    // The last one had its answer as well.
    assert_eq!(evs.pop(), Some(Ev::ResetsSpent));
    assert_eq!(evs.len(), 201);
    assert!(conn.is_done());
}

/// `DATA` needs no control frame to grow the output: credit goes back in an
/// update, whether the client reads it or not.
#[test]
fn test_attack_data_without_reading() {
    // Hold the whole workload exactly at the body cap. Only the unread
    // answers can stop these 100 frames.
    let config = Config::new()
        .message_limits(Limits::new().with_max_body(crate::BodyLimit(100 * 16_384)))
        .try_stream_window(65_535)
        .unwrap()
        .try_connection_window(65_535)
        .unwrap()
        .auto_release(true)
        .try_max_unread_answers(10)
        .unwrap();
    let upload = |reads: bool| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        run_ok(&mut conn, &c.post(1, &[]).take());
        let wire = c.data(1, &[0; 16_384], false).take();
        for _ in 0..100 {
            let events = run(&mut conn, &wire);
            if let Some(Ev::Error(e)) = events.last() {
                return Err((*e, conn.output().len()));
            }
            assert!(matches!(
                &events[..],
                [Ev::Data { stream: 1, data, end: false }] if data.len() == 16_384
            ));
            if reads {
                conn.consume_output(conn.output().len()).unwrap();
            }
        }
        Ok(())
    };
    assert_eq!(upload(true), Ok(()));
    let (error, out) = upload(false).unwrap_err();
    assert!(
        matches!(error, ConnErrorKind::Budget(ConnectionBudget::UnreadAnswers { queued, limit }) if queued > limit as usize)
    );
    // At most 12 updates of 13 bytes, and the GOAWAY.
    assert!(out <= 12 * 13 + 17, "{out}");
}
