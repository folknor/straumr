use super::*;

// ---- The budgets, each at its last frame that passes and the first that does
// not.

/// How often `wire` can be fed before the connection ends, with all output read,
/// and why it does.
fn passes(conn: &mut ServerConn, wire: &[u8]) -> (u32, ConnErrorKind) {
    for n in 0..100_000 {
        if let Some(Ev::Error(e)) = run(conn, wire).last() {
            return (n, *e);
        }
        conn.consume_output(conn.output().len()).unwrap();
    }
    panic!("nothing bounds it")
}

fn update(stream: u32, increment: u32) -> Vec<u8> {
    let stream = StreamId::new(stream).into();
    let increment = Increment::new(increment).unwrap();
    Client::bare()
        .frame(&Frame::WindowUpdate { stream, increment })
        .take()
}

fn ping() -> Vec<u8> {
    Client::bare()
        .frame(&Frame::Ping {
            ack: false,
            payload: [0; 8],
        })
        .take()
}

/// `WINDOW_UPDATE` with an increment of zero, an error of its stream.
fn zero_update(stream: u8) -> Vec<u8> {
    vec![0, 0, 4, 8, 0, 0, 0, 0, stream, 0, 0, 0, 0]
}

#[test]
fn every_control_frame_costs_the_same() {
    let mut settings = vec![];
    frame::settings_frame(&[], frame::DEFAULT_MAX_FRAME_SIZE, &mut settings).unwrap();
    let mut c = Client::bare();
    let frames = [
        ping(),
        settings,
        // An acknowledgment of no PING sent.
        c.frame(&Frame::Ping {
            ack: true,
            payload: [0; 8],
        })
        .take(),
        c.frame(&Frame::Priority {
            stream: sid(1),
            priority: Priority {
                exclusive: false,
                depends_on: None,
                weight: 3,
            },
        })
        .take(),
        c.frame(&Frame::PriorityUpdate {
            prioritized: sid(1),
            field: b"u=0",
        })
        .take(),
        // An unknown type.
        vec![0, 0, 0, 0xfa, 0, 0, 0, 0, 0],
        c.data(1, b"", false).take(),
        // No DATA was sent that they could answer.
        update(0, 1),
        update(1, 1),
        // On streams that are over.
        rst(3),
        zero_update(3),
    ];
    for (i, frame) in frames.iter().enumerate() {
        let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
            burst: 5,
            per_work: 1,
        }));
        let mut c = Client::bare();
        let wire = c.post(1, &[]).get(3, "/").take();
        assert_eq!(run(&mut conn, &wire).len(), 2);
        let sent = conn.send_headers(sid(3), crate::status::NO_CONTENT, &[], AfterHeaders::End);
        assert_eq!(sent, Ok(ResponsePlan::Ended));
        conn.consume_output(conn.output().len()).unwrap();
        assert_eq!(
            passes(&mut conn, frame),
            (
                5,
                ConnErrorKind::Budget(ConnectionBudget::Control(ControlBudget {
                    burst: 5,
                    per_work: 1
                }))
            ),
            "{i}"
        );
    }
    let (mut conn, _) = open(Config::new());
    assert_eq!(
        passes(&mut conn, &ping()),
        (
            1000,
            ConnErrorKind::Budget(ConnectionBudget::Control(
                ServerConfig::new().get_control_budget()
            ))
        )
    );
}

/// One is due from every peer.
#[test]
fn the_first_goaway_is_free() {
    let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
        burst: 2,
        per_work: 0,
    }));
    let goaway = Frame::GoAway {
        last_stream: None,
        code: ErrorCode::NO_ERROR,
        debug: b"",
    };
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    let wire = Client::bare().frame(&goaway).take();
    assert_eq!(
        passes(&mut conn, &wire),
        (
            3,
            ConnErrorKind::Budget(ConnectionBudget::Control(ControlBudget {
                burst: 2,
                per_work: 0
            }))
        )
    );
}

/// An acknowledgment of what this side sent answers it, also that of the `PING`
/// of a shutdown.
#[test]
fn acknowledgments_that_are_due_are_free() {
    let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
        burst: 0,
        per_work: 0,
    }));
    let mut c = Client::bare();
    run_ok(&mut conn, &c.get(1, "/").take());
    run_ok(
        &mut conn,
        &c.frame(&Frame::Settings(Settings::ack())).take(),
    );
    conn.shutdown();
    conn.consume_output(conn.output().len()).unwrap();
    let ack = c
        .frame(&Frame::Ping {
            ack: true,
            payload: SHUTDOWN_PING,
        })
        .take();
    assert_eq!(
        passes(&mut conn, &ack),
        (
            1,
            ConnErrorKind::Budget(ConnectionBudget::Control(ControlBudget {
                burst: 0,
                per_work: 0
            }))
        )
    );
}

/// Only a request that reaches the application is work, and so is a body.
#[test]
fn work_pays_for_control_frames() {
    let big = [b'a'; 300];
    let c = Client::bare;
    let cases = [
        (c().get(1, "/").take(), 2),
        (c().post(1, &[]).take(), 2),
        (c().post(1, &[]).data(1, b"x", false).take(), 4),
        (c().post(1, &[]).data(1, b"", true).take(), 2),
        (c().headers(1, &[(b":method", b"GET")], true).take(), 0),
        (c().headers(1, &[(b"x", &big)], true).take(), 0),
        (c().headers(1, &[(b"x", &big)], false).take(), 0),
    ];
    for (i, (wire, paid)) in cases.iter().enumerate() {
        let config = Config::new()
            .try_max_header_list_size(200)
            .unwrap()
            .control_budget(ControlBudget {
                burst: 5,
                per_work: 2,
            });
        let (mut conn, _) = open(config);
        assert!(run(&mut conn, &ping().repeat(5)).is_empty());
        assert!(!run(&mut conn, wire).is_empty());
        let end = (
            *paid,
            ConnErrorKind::Budget(ConnectionBudget::Control(ControlBudget {
                burst: 5,
                per_work: 2,
            })),
        );
        assert_eq!(passes(&mut conn, &ping()), end, "{i}");
    }
}

/// The defaults leave room for two full sets of requests that are cancelled one
/// after the other, however many a set is.
#[test]
fn resets_in_a_row_are_allowed_up_to_the_burst() {
    for (config, burst) in [
        (Config::new(), 200),
        (Config::new().try_max_concurrent_streams(300).unwrap(), 600),
        (
            Config::new().reset_budget(ResetBudget {
                burst: 7,
                per_response: 4,
            }),
            7,
        ),
    ] {
        assert!(rapid_reset(config, burst).is_empty());
        assert_eq!(rapid_reset(config, burst + 1), [Ev::ResetsSpent]);
    }
}

/// A long good history buys no more than one burst.
#[test]
fn completed_responses_pay_for_resets_up_to_the_burst() {
    for (good, resets) in [(1, 2), (2, 4), (3, 5), (50, 5)] {
        let (mut conn, _) = open(Config::new().reset_budget(ResetBudget {
            burst: 5,
            per_response: 2,
        }));
        let mut c = Client::bare();
        let mut id = 1;
        let mut cancelled = |conn: &mut ServerConn, id: &mut u32| {
            let mut wire = c.get(*id, "/").take();
            wire.extend(rst(*id));
            *id += 2;
            !run(conn, &wire).contains(&Ev::ResetsSpent)
        };
        assert!((0..5).all(|_| cancelled(&mut conn, &mut id)));
        for _ in 0..good {
            conn.ledger.completed();
        }
        assert!((0..resets).all(|_| cancelled(&mut conn, &mut id)));
        assert!(!cancelled(&mut conn, &mut id), "{good}");
    }
}

/// All that goes out for a frame that is not paid for is the `GOAWAY`.
#[test]
fn a_control_frame_without_credit_has_no_effect() {
    let mut settings = vec![];
    frame::settings_frame(
        &[Parameter::MaxFrameSize(FrameSize::new(20_000).unwrap())],
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut settings,
    )
    .unwrap();
    for wire in [ping(), settings] {
        let (mut conn, mut reader) = open(Config::new().control_budget(ControlBudget {
            burst: 0,
            per_work: 0,
        }));
        let mut c = Client::bare();
        run_ok(&mut conn, &c.post(1, &[]).data(1, &[0; 10], false).take());
        let end = [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ControlBudget {
                burst: 0,
                per_work: 0,
            },
        )))];
        assert_eq!(run(&mut conn, &wire), end);
        let code = ErrorCode::ENHANCE_YOUR_CALM;
        assert_eq!(reader.read(&mut conn), [Out::GoAway { last: 1, code }]);
        assert_eq!(conn.peer.max_frame_size.value(), 16_384);
    }
}

fn no_content(conn: &mut ServerConn, stream: u32) {
    assert_eq!(
        conn.send_headers(
            sid(stream),
            crate::status::NO_CONTENT,
            &[],
            AfterHeaders::End
        ),
        Ok(ResponsePlan::Ended)
    );
}

const fn last_is(last: u32) -> Out {
    let code = ErrorCode::NO_ERROR;
    Out::GoAway { last, code }
}

/// Whatever the reset is for that finds no credit, it has the effect that it always
/// has. The connection takes no more streams from there on, and says so once. The
/// requests that it has go on, and it is done after the last of them.
#[test]
fn without_reset_credit_the_open_requests_go_on() {
    let big = [b'a'; 400];
    let oversized = |end| {
        let reason = Rejection::OverLimit(OverLimit::header_list(300));
        let stream = 7;
        Ev::Oversized {
            stream,
            reason,
            end,
        }
    };
    let reset = |cause| Ev::Reset {
        stream: 5,
        outcome: ResetOutcome::Other(cause),
    };
    let zero = StreamError::Frame(FrameError::ZeroIncrement);
    let malformed = Ev::Rejected {
        stream: 7,
        reason: Rejection::Malformed(Malformed::MissingPseudo),
    };
    let local = |error: StreamError| (reset(ResetCause::Local(error)), Some(error.code()));
    let (zeroed, flooded) = (local(zero), local(StreamError::FlowControl));
    let peer = reset(ResetCause::Peer(ErrorCode::CANCEL));
    let protocol = Some(ErrorCode::PROTOCOL_ERROR);
    for (wire, first, effect, code) in [
        (Ok(rst(5)), true, peer, None),
        (Ok(zero_update(5)), true, zeroed.0, zeroed.1),
        (Ok(update(5, MAX_WINDOW)), true, flooded.0, flooded.1),
        (Err((&b"1"[..], true)), true, malformed, protocol),
        // It is there for the application, which answers it below.
        (Err((&big[..], true)), false, oversized(true), None),
        (Err((&big[..], false)), false, oversized(false), None),
    ] {
        let config = Config::new()
            .try_max_header_list_size(300)
            .unwrap()
            .reset_budget(ResetBudget {
                burst: 0,
                per_response: 4,
            })
            .control_budget(ControlBudget {
                burst: 3,
                per_work: 0,
            });
        let (mut conn, mut reader) = open(config);
        let mut c = Client::bare();
        let open = c.post(1, &[]).get(3, "/").get(5, "/").take();
        assert_eq!(run(&mut conn, &open).len(), 3);

        // Or else a request with this field alone.
        let last = if wire.is_err() { 7 } else { 5 };
        let wire = wire.unwrap_or_else(|(x, end)| c.headers(7, &[(b"x", x)], end).take());
        let mut expected = vec![effect];
        expected.insert(usize::from(!first), Ev::ResetsSpent);
        assert_eq!(run(&mut conn, &wire), expected);
        let mut out = vec![last_is(last)];
        out.extend(code.map(|code| Out::Rst { stream: last, code }));
        assert_eq!(reader.read(&mut conn), out);

        // What comes for later streams is ignored, and costs what it does after any
        // shutdown: here all the credit there is, and none for a body.
        let _ = c.get(9, "/").post(11, &[]).data(11, b"x", true);
        let _ = c.frame(&Frame::RstStream {
            stream: sid(9),
            code: ErrorCode::CANCEL,
        });
        assert!(run(&mut conn, &c.take()).is_empty());
        // The others can be reset as before.
        assert_eq!(run(&mut conn, &rst(3)).len(), 1);
        for stream in [5, 7] {
            if conn.streams.contains_key(&sid(stream)) {
                assert!(!conn.is_done());
                let oversized = stream == 7;
                if oversized {
                    refuse(
                        &mut conn,
                        stream,
                        wire[4] & frame::flags::END_STREAM != 0,
                        crate::FinalStatus::REQUEST_HEADER_FIELDS_TOO_LARGE,
                    );
                } else {
                    no_content(&mut conn, stream);
                }
            }
        }
        // A shutdown has nothing to add.
        conn.shutdown();
        let goaway = |out: &Out| matches!(out, Out::GoAway { .. });
        assert!(!reader.read(&mut conn).iter().any(goaway));
        let body = Ev::Data {
            stream: 1,
            data: b"body".to_vec(),
            end: true,
        };
        assert_eq!(run(&mut conn, &c.data(1, b"body", true).take()), [body]);
        assert!(!conn.is_done());
        no_content(&mut conn, 1);
        assert!(conn.is_done() && conn.poll().unwrap().is_none());
        assert!(!reader.read(&mut conn).iter().any(goaway));
        assert_eq!(conn.ping(), Probe::Queued);
    }
}

/// The request comes first and the end of the credit waits behind it, whatever the
/// application does in between.
#[test]
fn the_end_of_reset_credit_is_told_though_its_request_is_gone() {
    let config = Config::new()
        .try_max_header_list_size(300)
        .unwrap()
        .reset_budget(ResetBudget {
            burst: 0,
            per_response: 4,
        });
    let (mut conn, _) = open(config);
    let wire = Client::bare()
        .headers(1, &[(b"x", &[b'a'; 400])], true)
        .take();
    assert_eq!(conn.feed(&wire), wire.len());
    let event = conn.poll().unwrap();
    assert!(matches!(
        event,
        Some(Event::Request {
            request: Err(_),
            ..
        })
    ));
    conn.reset(sid(1), ErrorCode::CANCEL);
    conn.shrink_idle_above(0);
    assert!(conn.is_done());
    assert!(matches!(conn.poll(), Ok(Some(Event::ResetsSpent))));
    assert!(matches!(conn.poll(), Ok(None)));
}

#[test]
fn first_flight_refusals_use_control_credit_until_the_first_ack() {
    let config = Config::new()
        .try_max_concurrent_streams(1)
        .unwrap()
        .reset_budget(ResetBudget {
            burst: 0,
            per_response: 0,
        })
        .control_budget(ControlBudget {
            burst: 1,
            per_work: 0,
        });
    for acknowledge in [false, true] {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        assert_eq!(run(&mut conn, &c.get(1, "/").take()).len(), 1);
        assert_eq!(
            run(&mut conn, &c.get(3, "/").take()),
            [Ev::Rejected {
                stream: 3,
                reason: Rejection::TooManyStreams,
            }]
        );
        if acknowledge {
            run_ok(
                &mut conn,
                &c.frame(&Frame::Settings(Settings::ack())).take(),
            );
            assert_eq!(
                run(&mut conn, &c.get(5, "/").take()),
                [
                    Ev::ResetsSpent,
                    Ev::Rejected {
                        stream: 5,
                        reason: Rejection::TooManyStreams,
                    }
                ]
            );
        } else {
            assert_eq!(
                run(&mut conn, &c.get(5, "/").take()).last(),
                Some(&Ev::Error(ConnErrorKind::Budget(
                    ConnectionBudget::Control(ControlBudget {
                        burst: 1,
                        per_work: 0
                    })
                )))
            );
        }
    }
}

/// It comes before the rejection that it was spent on, also where that was found
/// first.
#[test]
fn the_end_of_reset_credit_comes_before_a_stream_too_many() {
    let config = Config::new()
        .try_max_concurrent_streams(1)
        .unwrap()
        .reset_budget(ResetBudget {
            burst: 0,
            per_response: 4,
        });
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    run_ok(
        &mut conn,
        &c.frame(&Frame::Settings(Settings::ack())).take(),
    );
    assert_eq!(run(&mut conn, &c.get(1, "/").take()).len(), 1);
    let rejected = Ev::Rejected {
        stream: 3,
        reason: Rejection::TooManyStreams,
    };
    let events = run(&mut conn, &c.get(3, "/").take());
    assert_eq!(events, [Ev::ResetsSpent, rejected]);
}

/// The word that streams end is out once, whichever comes first: the end of the
/// credit, or the ACK of the shutdown's `PING`, which stays free.
#[test]
fn a_shutdown_and_the_end_of_reset_credit_agree_on_the_last_stream() {
    let ack = Client::bare()
        .frame(&Frame::Ping {
            ack: true,
            payload: SHUTDOWN_PING,
        })
        .take();
    let config = Config::new()
        .reset_budget(ResetBudget {
            burst: 0,
            per_response: 4,
        })
        .control_budget(ControlBudget {
            burst: 0,
            per_work: 0,
        });
    let begin = || {
        let (mut conn, mut reader) = open(config);
        let mut c = Client::bare();
        run_ok(&mut conn, &c.get(1, "/").get(3, "/").take());
        conn.shutdown();
        assert_eq!(reader.read(&mut conn).len(), 2);
        (conn, reader)
    };
    let (mut conn, mut reader) = begin();
    assert!(run(&mut conn, &rst(1)).contains(&Ev::ResetsSpent));
    assert_eq!(reader.read(&mut conn), [last_is(3)]);
    // DATA for a stream that was left out, under way since before.
    // Enough of it that the connection gives credit back, but not to those.
    let late = Client::bare().data(5, &[0; 16_384], false).take();
    assert!(run(&mut conn, &late.repeat(32)).is_empty());
    assert_eq!(
        conn.ledger.last,
        Some(budget::Charge::Bounded(Bound::Window))
    );
    assert!(matches!(
        reader.read(&mut conn)[..],
        [Out::Window { stream: 0, .. }]
    ));
    let window = conn.side.excluded_window.left();
    assert!(conn.recv_window.left() > window);
    // It is over with the last stream, whatever is still unanswered.
    no_content(&mut conn, 3);
    assert!(conn.is_done());
    assert_eq!(conn.ping(), Probe::Queued);
    assert_eq!(reader.read(&mut conn).len(), 2);
    let end = conn.output_end();
    let probe = Client::bare()
        .frame(&Frame::Ping {
            ack: true,
            payload: 1u64.to_be_bytes(),
        })
        .take();
    for ack in [&probe, &ack] {
        assert!(run(&mut conn, ack).is_empty());
        assert_eq!(conn.acknowledged(), end);
        assert!(conn.is_done());
        assert!(reader.read(&mut conn).is_empty());
        assert_eq!(conn.side.excluded_window.left(), window);
    }

    let (mut conn, mut reader) = begin();
    assert!(run(&mut conn, &ack).is_empty());
    assert_eq!(reader.read(&mut conn), [last_is(3)]);
    let evs = run(&mut conn, &rst(1));
    assert!(matches!(evs[..], [Ev::Reset { .. }]), "{evs:?}");
    assert!(reader.read(&mut conn).is_empty());
}

#[test]
fn queued_probes_cannot_confirm_delivery() {
    let (mut conn, _) = open(Config::new());
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    conn.shutdown();
    assert_eq!(conn.ping(), Probe::Queued);
    let acks = [SHUTDOWN_PING, 1u64.to_be_bytes()].map(|payload| {
        Client::bare()
            .frame(&Frame::Ping { ack: true, payload })
            .take()
    });
    for ack in &acks {
        assert!(run(&mut conn, ack).is_empty());
        assert_eq!(conn.acknowledged(), OutputEnd::default());
        assert!(conn.pending_ping().is_some());
        assert!(!conn.is_cut_off());
    }
    let end = conn.output_end();
    conn.consume_output(conn.output().len() - 1).unwrap();
    assert!(run(&mut conn, &acks[1]).is_empty());
    assert!(conn.pending_ping().is_some());
    conn.consume_output(1).unwrap();
    for ack in &acks {
        assert!(run(&mut conn, ack).is_empty());
    }
    assert_eq!(conn.acknowledged(), end);
    assert!(conn.pending_ping().is_none());
    assert!(conn.is_cut_off());
}

/// Each ACK says that all before its own `PING` was read, and no more than that,
/// in whatever order they come.
#[test]
fn an_ack_confirms_the_output_before_its_ping() {
    for probe_first in [false, true] {
        let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
            burst: 0,
            per_work: 0,
        }));
        run_ok(&mut conn, &Client::bare().get(1, "/").take());
        assert_eq!(conn.acknowledged(), OutputEnd::default());
        conn.shutdown();
        let shutdown = conn.output_end();
        no_content(&mut conn, 1);
        assert_eq!(conn.ping(), Probe::Queued);
        let probe = conn.output_end();
        assert_eq!(conn.ping(), Probe::Outstanding);
        assert_eq!(conn.output_end(), probe);
        conn.consume_output(conn.output().len()).unwrap();
        assert_eq!(
            (conn.output_end(), conn.acknowledged()),
            (probe, OutputEnd::default())
        );
        let ack = |payload| {
            Client::bare()
                .frame(&Frame::Ping { ack: true, payload })
                .take()
        };
        let mut acks = [(SHUTDOWN_PING, shutdown), (1u64.to_be_bytes(), probe)];
        if probe_first {
            acks.reverse();
        }
        let mut read = OutputEnd::default();
        for (payload, at) in acks {
            assert!(run(&mut conn, &ack(payload)).is_empty());
            read = read.max(at);
            assert_eq!(conn.acknowledged(), read);
        }
        assert!(conn.is_done());
        assert!(conn.output_end() > probe, "the last GOAWAY is behind it");
    }
}

/// What ends the connection goes before what only keeps it from going on.
#[test]
fn an_error_of_the_connection_is_all_that_is_told() {
    let config = Config::new()
        .reset_budget(ResetBudget {
            burst: 0,
            per_response: 4,
        })
        .try_max_unread_answers(1)
        .unwrap();
    let mut conn = ServerConn::new(config);
    let mut c = Client::new();
    // The acknowledgment of the settings is the one answer.
    assert_eq!(run(&mut conn, &c.get(1, "/").take()).len(), 1);
    let end = [Ev::Error(ConnErrorKind::Budget(
        ConnectionBudget::UnreadAnswers {
            queued: 2,
            limit: 1,
        },
    ))];
    assert_eq!(run(&mut conn, &zero_update(1)), end);
    assert_eq!(run(&mut conn, b""), end);
}

/// One reset for each request, whatever becomes of it.
#[test]
fn an_oversized_request_costs_one_reset() {
    let too_large = crate::FinalStatus::REQUEST_HEADER_FIELDS_TOO_LARGE;
    type Ending = fn(&mut ServerConn, u32, crate::FinalStatus) -> Vec<Ev>;
    // Each with what stands for its output while that is unread: a slot, or an
    // answer.
    let ways: [(bool, (usize, usize), Ending); 8] = [
        (true, (1, 0), |conn, id, status| {
            refuse(conn, id, true, status);
            vec![]
        }),
        (false, (1, 0), |conn, id, status| {
            refuse(conn, id, false, status);
            vec![]
        }),
        (true, (1, 0), |conn, id, _| {
            conn.reset(sid(id), ErrorCode::REFUSED_STREAM);
            vec![]
        }),
        // The client gives it up: before the answer, in it, and behind it.
        (false, (0, 0), |conn, id, _| run(conn, &rst(id))),
        (true, (0, 1), |conn, id, status| {
            let sent = conn.send_headers(sid(id), status.as_status(), &[], AfterHeaders::More);
            assert_eq!(sent, Ok(ResponsePlan::Body));
            run(conn, &rst(id))
        }),
        (false, (0, 1), |conn, id, status| {
            refuse(conn, id, true, status);
            run(conn, &rst(id))
        }),
        // What follows is at fault, before the answer and in it.
        (false, (0, 1), |conn, id, _| {
            run(conn, &zero_update(u8::try_from(id).unwrap()))
        }),
        (false, (0, 1), |conn, id, status| {
            let sent = conn.send_headers(sid(id), status.as_status(), &[], AfterHeaders::More);
            assert_eq!(sent, Ok(ResponsePlan::Body));
            run(conn, &Client::bare().headers(id, &[], false).take())
        }),
    ];
    for (i, (end, held, over)) in ways.into_iter().enumerate() {
        let (mut conn, _) = open(
            Config::new()
                .try_max_header_list_size(50)
                .unwrap()
                .reset_budget(ResetBudget {
                    burst: 3,
                    per_response: 4,
                }),
        );
        let mut c = Client::bare();
        let mut n = 0;
        loop {
            let path = request("GET", "/");
            let fields: Vec<(&[u8], &[u8])> = path
                .iter()
                .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
                .collect();
            let id = 2 * n + 1;
            let wire = c.headers(id, &fields, end).take();
            if run(&mut conn, &wire).contains(&Ev::ResetsSpent) {
                break;
            }
            let evs = over(&mut conn, id, too_large);
            let ended = |ev: &Ev| matches!(ev, Ev::Error(_) | Ev::ResetsSpent);
            assert!(!evs.iter().any(ended), "{i}: {evs:?}");
            assert_eq!(conn.open_streams(), 0, "{i}");
            let unread =
                |conn: &ServerConn| (conn.side.closing.len(), conn.out.unread_answers.len());
            assert_eq!(unread(&conn), held, "{i}");
            conn.consume_output(conn.output().len()).unwrap();
            assert_eq!(unread(&conn), (0, 0), "{i}");
            n += 1;
        }
        assert_eq!(n, 3, "{i}");
    }
}

/// A client that reads a body in small steps gives each back to the stream and
/// to the connection, long after the last of it was sent. Go's does so every
/// 4 KiB, in a stream window of 4 MiB.
#[test]
fn updates_for_a_body_can_all_come_after_it() {
    const BODY: u32 = 4 << 20;
    let mut wire = Client::new();
    wire.wire.clear();
    wire.wire.extend_from_slice(crate::H2_PREFACE);
    frame::settings_frame(
        &[Parameter::InitialWindowSize(WindowSize::new(BODY).unwrap())],
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire.wire,
    )
    .unwrap();
    wire.wire.extend(update(0, 1 << 30));
    let mut conn = ServerConn::new(Config::new().try_max_output(8 << 20).unwrap());
    let evs = run(&mut conn, &wire.get(1, "/big").take());
    assert_eq!(evs.len(), 1);
    let sent = conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More);
    assert_eq!(sent, Ok(ResponsePlan::Body));
    let body = vec![0; BODY as usize];
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(&body))
            .map(SendProgress::accepted),
        Ok(body.len())
    );
    assert_eq!(conn.open_streams(), 0);
    conn.consume_output(conn.output().len()).unwrap();
    let step = [update(0, 4096), update(1, 4096)].concat();
    for _ in 0..BODY / 4096 {
        assert!(run(&mut conn, &step).is_empty());
    }
}

/// Two for each KiB begun, and then they are control frames like others. It does
/// not matter which stream they name, as long as it is not idle: one that
/// closed unused looks like any other.
#[test]
fn updates_beyond_the_body_sent_are_control_frames() {
    for stream in [0, 1, 5] {
        let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
            burst: 3,
            per_work: 0,
        }));
        let mut c = Client::bare();
        run_ok(&mut conn, &c.get(5, "/").take());
        let sent = conn.send_headers(sid(5), crate::status::OK, &[], AfterHeaders::More);
        assert_eq!(sent, Ok(ResponsePlan::Body));
        assert_eq!(
            conn.send_data(sid(5), DataOffer::End(&[0; 1025]))
                .map(SendProgress::accepted),
            Ok(1025)
        );
        conn.consume_output(conn.output().len()).unwrap();
        let end = (
            4 + 3,
            ConnErrorKind::Budget(ConnectionBudget::Control(ControlBudget {
                burst: 3,
                per_work: 0,
            })),
        );
        assert_eq!(passes(&mut conn, &update(stream, 1)), end);
    }
}

/// Both levels draw on the same credit, whichever comes first.
#[test]
fn updates_of_both_windows_share_their_credit() {
    for order in [[1, 1, 0], [0, 0, 1], [0, 1, 1]] {
        let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
            burst: 0,
            per_work: 0,
        }));
        run_ok(&mut conn, &Client::bare().get(1, "/").take());
        let sent = conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More);
        assert_eq!(sent, Ok(ResponsePlan::Body));
        assert_eq!(
            conn.send_data(sid(1), DataOffer::End(&[0; 1024]))
                .map(SendProgress::accepted),
            Ok(1024)
        );
        let [first, second, third] = order.map(|stream| update(stream, 1));
        assert!(run(&mut conn, &[first, second].concat()).is_empty());
        let end = [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ControlBudget {
                burst: 0,
                per_work: 0,
            },
        )))];
        assert_eq!(run(&mut conn, &third), end, "{order:?}");
    }
}

/// Trailers that were refused still ended the stream.
#[test]
fn nothing_follows_refused_trailers_for_free() {
    let bad = |c: &mut Client| c.headers(1, &[(b":status", b"1")], true).take();
    let after = [
        Client::bare().data(1, b"x", false).take(),
        Client::bare().headers(1, &[(b"x", b"1")], true).take(),
    ];
    for frame in after {
        let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
            burst: 0,
            per_work: 0,
        }));
        let mut c = Client::bare();
        run_ok(&mut conn, &c.post(1, &[]).take());
        let evs = run(&mut conn, &bad(&mut c));
        assert!(matches!(evs.as_slice(), [Ev::Reset { .. }]), "{evs:?}");
        let end = [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ControlBudget {
                burst: 0,
                per_work: 0,
            },
        )))];
        assert_eq!(run(&mut conn, &frame), end);
    }
}

/// A `GOAWAY` that is refused does not replace the one before it.
#[test]
fn a_refused_goaway_is_not_the_latest() {
    let goaway = |last, code| {
        Client::bare()
            .frame(&Frame::GoAway {
                last_stream: StreamId::new(last),
                code,
                debug: b"",
            })
            .take()
    };
    for (last, error) in [
        (
            3,
            ConnErrorKind::Budget(ConnectionBudget::Control(ControlBudget {
                burst: 0,
                per_work: 0,
            })),
        ),
        (7, ConnErrorKind::Protocol(Violation::GoAwayRaised)),
    ] {
        let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
            burst: 0,
            per_work: 0,
        }));
        run_ok(&mut conn, &goaway(5, ErrorCode::NO_ERROR));
        run_ok(&mut conn, &Client::bare().get(1, "/").take());
        let refused = goaway(last, ErrorCode::INTERNAL_ERROR);
        assert_eq!(run(&mut conn, &refused), [Ev::Error(error)]);
        let latest = conn.peer_goaway().unwrap();
        assert_eq!(latest.last_stream, Some(sid(5)));
        assert_eq!(latest.code, ErrorCode::NO_ERROR);
    }
}

/// What a client can have sent before it read that its stream was given up.
#[test]
fn what_is_still_to_come_of_a_stream_is_free_once() {
    let trailers = || Client::bare().headers(1, &[(b"x", b"1")], true).take();
    let data = |bytes: &[u8], end| Client::bare().data(1, bytes, end).take();
    let cases: [(&str, bool, Vec<Vec<u8>>); 9] = [
        ("body", true, vec![data(b"x", true), rst(1), rst(1)]),
        ("trailers", true, vec![trailers(), rst(1), rst(1)]),
        (
            "trailers twice",
            true,
            vec![data(b"x", false), trailers(), trailers()],
        ),
        ("an empty end", true, vec![data(b"", true), data(b"", true)]),
        ("empty data", true, vec![data(b"", false)]),
        (
            "data past the end",
            true,
            vec![data(b"x", true), data(b"x", false)],
        ),
        ("ended, with data", false, vec![data(b"x", false)]),
        ("ended, with trailers", false, vec![trailers()]),
        ("ended, with resets", false, vec![rst(1), rst(1)]),
    ];
    for refused in [false, true] {
        let config = Config::new()
            .control_budget(ControlBudget {
                burst: 0,
                per_work: 0,
            })
            .try_max_concurrent_streams(1)
            .unwrap();
        for (name, open_body, frames) in &cases {
            let (mut conn, _) = open(config);
            let mut c = Client::bare();
            if refused {
                conn.reserve_work([sid(7)]);
            }
            // Before that a refusal for the number of streams costs control credit.
            run_ok(
                &mut conn,
                &c.frame(&Frame::Settings(Settings::ack())).take(),
            );
            let request = if *open_body {
                c.post(1, &[]).take()
            } else {
                c.get(1, "/").take()
            };
            assert_eq!(run(&mut conn, &request).len(), 1);
            conn.reset(sid(1), ErrorCode::CANCEL);
            conn.consume_output(conn.output().len()).unwrap();
            let (last, free) = frames.split_last().unwrap();
            for frame in free {
                assert!(run(&mut conn, frame).is_empty(), "{name}, {refused}");
            }
            let end = [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
                ControlBudget {
                    burst: 0,
                    per_work: 0,
                },
            )))];
            assert_eq!(run(&mut conn, last), end, "{name}, {refused}");
        }
    }
}

/// The client may cancel while the end of the response is on its way, and it
/// costs nothing but the place in the output that the response has.
#[test]
fn a_reset_after_the_response_is_free_once() {
    for (end, unread) in [(true, true), (false, true), (false, false)] {
        let config = Config::new()
            .control_budget(ControlBudget {
                burst: 0,
                per_work: 0,
            })
            .reset_budget(ResetBudget {
                burst: 0,
                per_response: 0,
            });
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        let request = if end { c.get(1, "/") } else { c.post(1, &[]) };
        run_ok(&mut conn, &request.take());
        let sent = conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], AfterHeaders::End);
        assert_eq!(sent, Ok(ResponsePlan::Ended));
        if !unread {
            conn.consume_output(conn.output().len()).unwrap();
        }
        run_ok(&mut conn, &rst(1));
        assert_eq!(conn.out.unread_answers.len(), usize::from(unread));
        let end = [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ControlBudget {
                burst: 0,
                per_work: 0,
            },
        )))];
        assert_eq!(run(&mut conn, &rst(1)), end);
    }
}

#[test]
fn unread_answers_are_allowed_up_to_their_limit() {
    let free = Config::new().control_budget(ControlBudget {
        burst: u32::MAX,
        per_work: 0,
    });
    for (config, limit) in [
        (free, 1000),
        (free.try_max_concurrent_streams(200).unwrap(), 2000),
        (free.try_max_unread_answers(3).unwrap(), 3),
        (free.try_max_unread_answers(1).unwrap(), 1),
    ] {
        let (mut conn, _) = open(config);
        assert!(run(&mut conn, &ping().repeat(limit)).is_empty());
        let kind = ConnErrorKind::Budget(ConnectionBudget::UnreadAnswers {
            queued: limit + 1,
            limit: u32::try_from(limit).unwrap(),
        });
        assert_eq!(
            ConnError::new(kind).to_string(),
            format!(
                "{} answers pending in the output (limit {limit})",
                limit + 1
            )
        );
        let end = [Ev::Error(kind)];
        assert_eq!(run(&mut conn, &ping()), end);
    }
}

/// One response holds the only place, and one more counts as an answer. There is
/// no way to a third while neither has been read.
#[test]
fn abandoned_responses_are_bounded_while_unread() {
    let config = Config::new()
        .try_max_concurrent_streams(1)
        .unwrap()
        .try_max_unread_answers(1)
        .unwrap();
    let begin = |conn: &mut ServerConn, wire: &[u8], id| {
        assert!(matches!(run(conn, wire).as_slice(), [Ev::Request { .. }]));
        let sent = conn.send_headers(sid(id), crate::status::EARLY_HINTS, &[], AfterHeaders::More);
        assert_eq!(sent, Ok(ResponsePlan::Interim));
        conn.reset(sid(id), ErrorCode::CANCEL);
    };
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    begin(&mut conn, &c.get(1, "/").take(), 1);
    assert!(run(&mut conn, &rst(1)).is_empty());
    begin(&mut conn, &c.get(3, "/").take(), 3);
    assert_eq!(
        run(&mut conn, &rst(3)),
        [Ev::Error(ConnErrorKind::Budget(
            ConnectionBudget::UnreadAnswers {
                queued: 2,
                limit: 1
            }
        ))]
    );

    // Nor does giving it up here free its place.
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    begin(&mut conn, &c.get(1, "/").take(), 1);
    assert_eq!(
        run(&mut conn, &c.get(3, "/").take()),
        [Ev::Rejected {
            stream: 3,
            reason: Rejection::TooManyStreams
        }]
    );
}

/// The application can release at any time, so its updates are found too many at
/// the next frame that matters.
#[test]
fn released_credit_counts_at_the_next_data() {
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .try_connection_window(65_535)
        .unwrap()
        .try_max_unread_answers(1)
        .unwrap();
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    let _ = c.post(1, &[]);
    for _ in 0..3 {
        let _ = c.data(1, &[0; 16_384], false);
    }
    assert_eq!(run(&mut conn, &c.take()).len(), 4);
    conn.release(sid(1), 3 * 16_384);
    assert_eq!(conn.out.unread_answers.len(), 2);
    assert!(run(&mut conn, &[]).is_empty());
    assert_eq!(
        run(&mut conn, &c.data(1, b"x", false).take()),
        [Ev::Error(ConnErrorKind::Budget(
            ConnectionBudget::UnreadAnswers {
                queued: 2,
                limit: 1
            }
        ))]
    );
}

#[test]
fn a_field_block_may_be_as_large_as_its_limits() {
    let block = Client::bare().block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a"),
        (b":path", b"/"),
    ]);
    let size = u32::try_from(block.len()).unwrap();
    // The names and values, and 32 for each field.
    let list = 7 + 3 + 7 + 5 + 10 + 1 + 5 + 1 + 4 * 32;
    let request = |config: Config, empty: usize| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        let _ = c.frame(&Frame::Headers {
            stream: sid(1),
            end_stream: true,
            end_headers: false,
            priority: None,
            fragment: &block[..2],
            padding: None,
        });
        for n in 0..=empty {
            let _ = c.frame(&Frame::Continuation {
                stream: sid(1),
                end_headers: n == empty,
                fragment: if n == empty { &block[2..] } else { b"" },
            });
        }
        run(&mut conn, &c.take()).pop()
    };
    let error = |kind| Some(Ev::Error(kind));
    let fits = |config, empty| matches!(request(config, empty), Some(Ev::Request { .. }));
    assert!(fits(Config::new(), 35));
    assert_eq!(
        request(Config::new(), 36),
        error(ConnErrorKind::Budget(ConnectionBudget::Continuations {
            stream: sid(1),
            limit: ServerConfig::new().get_max_continuations()
        }))
    );
    assert!(fits(Config::new().try_max_header_block(size).unwrap(), 0));
    assert_eq!(
        request(Config::new().try_max_header_block(size - 1).unwrap(), 0),
        error(ConnErrorKind::Budget(ConnectionBudget::BlockBytes {
            stream: sid(1),
            limit: size - 1
        }))
    );
    assert!(fits(
        Config::new().try_max_header_list_size(list).unwrap(),
        0
    ));
    assert_eq!(
        request(Config::new().try_max_header_list_size(list - 1).unwrap(), 0),
        Some(Ev::Oversized {
            stream: 1,
            reason: Rejection::OverLimit(OverLimit::header_list(list - 1)),
            end: true
        })
    );
}

#[test]
fn a_single_released_byte_keeps_either_window_moving() {
    for (config, stream) in [
        (Config::new().try_connection_window(65_535).unwrap(), 0),
        (Config::new().try_stream_window(65_535).unwrap(), 1),
    ] {
        for early in [false, true] {
            let (mut conn, mut reader) = open(config);
            let mut c = Client::bare();
            let _ = c.post(1, &[]);
            for _ in 0..3 {
                let _ = c.data(1, &[0; 16_384], false);
            }
            run_ok(&mut conn, &c.take());
            if early {
                conn.release(sid(1), 1);
            }
            assert!(reader.read(&mut conn).is_empty());
            run_ok(&mut conn, &c.data(1, &[0; 16_383], false).take());
            if !early {
                conn.release(sid(1), 1);
            }
            let update = [Out::Window { stream, inc: 1 }];
            assert_eq!(reader.read(&mut conn), update);
            run_ok(&mut conn, &c.data(1, b"x", false).take());
            conn.release(sid(1), 1);
            assert_eq!(reader.read(&mut conn), update);
        }
    }
}

#[test]
fn response_ends_retire_in_wire_order_even_when_requests_finish_in_reverse() {
    for already_sent in [false, true] {
        let (mut conn, _) = open(Config::new());
        let mut c = Client::bare();
        run_ok(&mut conn, &c.post(1, &[]).get(3, "/").take());
        let end = |conn: &mut ServerConn, id| {
            assert_eq!(
                conn.send_headers(sid(id), crate::status::NO_CONTENT, &[], AfterHeaders::End),
                Ok(ResponsePlan::Ended)
            );
        };
        end(&mut conn, 1);
        let first = conn.output().len();
        end(&mut conn, 3);
        conn.consume_output(first - usize::from(!already_sent))
            .unwrap();
        run_ok(&mut conn, &c.data(1, b"", true).take());
        assert_eq!(conn.side.closing.contains(sid(1)), !already_sent);
        if !already_sent {
            conn.consume_output(1).unwrap();
        }
        assert!(!conn.side.closing.contains(sid(1)));
        assert!(conn.side.closing.contains(sid(3)));
        conn.consume_output(conn.output().len()).unwrap();
        assert_eq!(conn.side.closing.len(), 0);
    }
}

#[test]
fn a_peer_reset_retires_both_claims_on_a_local_reset() {
    for sent in [false, true] {
        let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
            burst: 0,
            per_work: 0,
        }));
        run_ok(&mut conn, &Client::bare().post(1, &[]).take());
        conn.reset(sid(1), ErrorCode::CANCEL);
        let boundary = conn.output().len();
        conn.consume_output(boundary - usize::from(!sent)).unwrap();
        assert!(conn.recently_reset(sid(1)));
        assert_eq!(conn.side.closing.contains(sid(1)), !sent);
        assert!(run(&mut conn, &rst(1)).is_empty());
        assert!(!conn.recently_reset(sid(1)));
        assert_eq!(conn.side.closing.len(), 0);
        assert_eq!(conn.out.unread_answers.len(), usize::from(!sent));
        conn.consume_output(usize::from(!sent)).unwrap();
        assert!(conn.out.unread_answers.is_empty());

        let end = [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ControlBudget {
                burst: 0,
                per_work: 0,
            },
        )))];
        assert_eq!(run(&mut conn, &rst(1)), end);
    }
}
