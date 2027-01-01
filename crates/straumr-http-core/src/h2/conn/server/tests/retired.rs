use super::*;

#[test]
fn test_stream_identifier_rules() {
    type Build = fn(&mut Client);
    let cases: [(Build, ConnErrorKind); 4] = [
        (
            |c| {
                let _ = c.get(2, "/");
            },
            ConnErrorKind::Protocol(Violation::BadStreamId {
                stream: StreamId::new(2).expect("valid stream ID"),
            }),
        ),
        (
            |c| {
                let _ = c.get(5, "/").get(3, "/");
            },
            ConnErrorKind::StreamClosed {
                stream: StreamId::new(3).expect("valid stream ID"),
            },
        ),
        (
            |c| {
                let _ = c.data(1, b"x", false);
            },
            ConnErrorKind::Protocol(Violation::IdleStream {
                kind: frame::FrameType::DATA,
                stream: StreamId::new(1).expect("valid stream ID"),
            }),
        ),
        (
            |c| {
                let _ = c.frame(&Frame::RstStream {
                    stream: sid(9),
                    code: ErrorCode::CANCEL,
                });
            },
            ConnErrorKind::Protocol(Violation::IdleStream {
                kind: frame::FrameType::RST_STREAM,
                stream: StreamId::new(9).expect("valid stream ID"),
            }),
        ),
    ];
    for (build, want) in cases {
        let (mut conn, _) = open(Config::new());
        let mut c = Client::bare();
        build(&mut c);
        let evs = run(&mut conn, &c.take());
        assert_eq!(evs.last(), Some(&Ev::Error(want)), "{evs:?}");
    }
}

/// A client that gives window back for every DATA frame, on many streams
/// at once, sends some of those updates after the streams closed. They
/// answer this side's DATA frames, and are weighed against them.
#[test]
fn test_late_window_updates_after_a_close_are_not_a_flood() {
    let late = |config: Config, updates: usize| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        for i in 0..20u32 {
            let _ = c.get(1 + 2 * i, "/");
        }
        let evs = run(&mut conn, &c.take());
        assert_eq!(evs.len(), 20);
        for i in 0..20u32 {
            let s = sid(1 + 2 * i);
            assert_eq!(
                conn.send_headers(s, crate::status::OK, &[], AfterHeaders::More),
                Ok(ResponsePlan::Body)
            );
            for n in 0..4 {
                assert_eq!(
                    conn.send_data(
                        s,
                        if n == 3 {
                            DataOffer::End(&[b'x'; 100])
                        } else {
                            DataOffer::More(&[b'x'; 100])
                        }
                    )
                    .map(SendProgress::accepted),
                    Ok(100)
                );
            }
        }
        assert_eq!(conn.open_streams(), 0);
        let mut c = Client::bare();
        for i in 0..updates {
            let stream = 1 + 2 * u32::try_from(i % 20).unwrap();
            let _ = c.frame(&Frame::WindowUpdate {
                stream: FlowTarget::Stream(sid(stream)),
                increment: Increment::new(100).unwrap(),
            });
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        evs
    };
    // One update for each DATA frame: within a strict budget.
    assert!(
        late(
            Config::new().control_budget(ControlBudget {
                burst: 10,
                per_work: 1
            }),
            80
        )
        .is_empty()
    );
    // A flood of them still ends the connection.
    assert_eq!(
        late(Config::new(), 20_000),
        [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ServerConfig::new().get_control_budget()
        )))]
    );
}

/// Nobody opens an even stream here, so none is ever closed either, whatever
/// the client opened after it.
#[test]
fn a_frame_on_an_even_stream_is_on_an_idle_one() {
    let idle = |kind| {
        ConnErrorKind::Protocol(Violation::IdleStream {
            kind,
            stream: sid(2),
        })
    };
    let cases = [
        (
            Frame::Data {
                stream: sid(2),
                end_stream: false,
                data: b"x",
                padding: None,
            },
            idle(frame::FrameType::DATA),
        ),
        (
            Frame::RstStream {
                stream: sid(2),
                code: ErrorCode::CANCEL,
            },
            idle(frame::FrameType::RST_STREAM),
        ),
        (
            Frame::WindowUpdate {
                stream: FlowTarget::Stream(sid(2)),
                increment: Increment::new(1).unwrap(),
            },
            idle(frame::FrameType::WINDOW_UPDATE),
        ),
    ];
    for (frame, want) in cases {
        let (mut conn, _) = open(Config::new());
        let wire = Client::bare().get(3, "/").frame(&frame).take();
        assert_eq!(run(&mut conn, &wire).last(), Some(&Ev::Error(want)));
    }
    let (mut conn, _) = open(Config::new());
    let wire = Client::bare().get(3, "/").get(2, "/").take();
    let even = Violation::BadStreamId { stream: sid(2) };
    assert_eq!(
        run(&mut conn, &wire).last(),
        Some(&Ev::Error(ConnErrorKind::Protocol(even)))
    );
}

/// `RST_STREAM` must not go out for a stream that was never opened, and a
/// client that gets one ends the connection.
#[test]
fn a_bad_priority_on_an_idle_stream_ends_the_connection() {
    for (payload, want) in [
        (
            &[0u8, 0, 0, 7, 0][..],
            FrameError::SelfDependency { stream: sid(7) },
        ),
        (
            &[0u8, 0, 0, 0][..],
            FrameError::BadLength {
                kind: frame::FrameType::PRIORITY,
                len: 4,
            },
        ),
    ] {
        let mut wire = vec![0, 0, u8::try_from(payload.len()).unwrap(), 2, 0, 0, 0, 0, 7];
        wire.extend_from_slice(payload);
        let (mut conn, mut reader) = open(Config::new());
        assert_eq!(
            run(&mut conn, &wire),
            [Ev::Error(ConnErrorKind::Frame(want))]
        );
        let code = want.code();
        assert_eq!(reader.read(&mut conn), [Out::GoAway { last: 0, code }]);

        // On an open stream it is an error of that stream alone.
        let (mut conn, mut reader) = open(Config::new());
        let evs = run(&mut conn, &Client::bare().get(7, "/").take());
        assert_eq!(evs.len(), 1);
        assert_eq!(
            run(&mut conn, &wire),
            [Ev::Reset {
                stream: 7,
                outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Frame(want))),
            }]
        );
        assert_eq!(reader.read(&mut conn), [Out::Rst { stream: 7, code }]);
    }
}

#[test]
fn data_on_its_way_when_its_stream_is_reset_is_no_flood() {
    let (mut conn, _) = open(Config::new().try_stream_window(65_535).unwrap());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.post(1, &[]).take());
    conn.reset(sid(1), ErrorCode::CANCEL);
    // More frames than there is credit for, and then the rest of the window.
    let wire = c.data(1, b"x", false).take().repeat(2000);
    assert!(run(&mut conn, &wire).is_empty());
    for _ in 0..3 {
        let _ = c.data(1, &[0; 16_384], false);
    }
    let left = vec![0u8; 65_535 - 2000 - 3 * 16_384];
    assert!(run(&mut conn, &c.data(1, &left, false).take()).is_empty());
    // Past it the client is at fault.
    let wire = c.data(1, b"x", false).take().repeat(1001);
    assert_eq!(
        run(&mut conn, &wire),
        [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ServerConfig::new().get_control_budget()
        )))]
    );
}

/// The client counts a stream until it reads its end or resets it, and so
/// does the server.
#[test]
fn a_slot_is_free_once_the_client_can_know_it() {
    let (mut conn, mut reader) = open(Config::new().try_max_concurrent_streams(1).unwrap());
    let mut c = Client::bare();
    let refused = |stream| {
        [Ev::Rejected {
            stream,
            reason: Rejection::TooManyStreams,
        }]
    };
    let request = |stream| {
        [Ev::Request {
            stream,
            path: "/".into(),
            end: true,
        }]
    };
    let answer = |conn: &mut ServerConn, id| {
        assert_eq!(
            conn.send_headers(sid(id), crate::status::NO_CONTENT, &[], AfterHeaders::End),
            Ok(ResponsePlan::Ended)
        );
        assert_eq!(conn.open_streams(), 0);
    };
    assert_eq!(run(&mut conn, &c.get(1, "/").take()), request(1));
    answer(&mut conn, 1);
    assert_eq!(run(&mut conn, &c.get(3, "/").take()), refused(3));
    let _ = reader.read(&mut conn);
    assert_eq!(run(&mut conn, &c.get(5, "/").take()), request(5));
    answer(&mut conn, 5);
    let _ = c.frame(&Frame::RstStream {
        stream: sid(5),
        code: ErrorCode::CANCEL,
    });
    assert_eq!(run(&mut conn, &c.get(7, "/").take()), request(7));
    // Also where this side gave the stream up.
    conn.reset(sid(7), ErrorCode::CANCEL);
    assert_eq!(run(&mut conn, &c.get(9, "/").take()), refused(9));
    let _ = reader.read(&mut conn);
    assert_eq!(run(&mut conn, &c.get(11, "/").take()), request(11));
}

/// There is nothing to reset, and the stream does not count as one that was.
#[test]
fn a_stream_error_on_a_closed_stream_resets_nothing() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    let _ = reader.read(&mut conn);
    let zero_update = [0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    assert!(run(&mut conn, &zero_update).is_empty());
    assert!(conn.output().is_empty());
    assert_eq!(
        run(&mut conn, &c.data(1, b"x", false).take()),
        [Ev::Error(ConnErrorKind::StreamClosed { stream: sid(1) })]
    );
}

#[test]
fn a_retained_job_holds_one_slot_through_the_last_write_and_a_late_reset() {
    let (mut conn, _) = open(ServerConfig::new().try_max_concurrent_streams(1).unwrap());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    conn.reserve_work([sid(1)]);
    let events = run(
        &mut conn,
        &c.frame(&Frame::RstStream {
            stream: sid(1),
            code: ErrorCode::CANCEL,
        })
        .get(3, "/")
        .take(),
    );
    assert_eq!(
        events,
        [Ev::Rejected {
            stream: 3,
            reason: Rejection::TooManyStreams
        }]
    );
    assert_eq!(conn.ledger.last, Some(budget::Charge::Control));
    conn.consume_output(conn.output().len()).unwrap();
    conn.reserve_work([]);
    assert!(matches!(
        run(&mut conn, &c.get(5, "/").take())[..],
        [Ev::Request { stream: 5, .. }]
    ));
}
