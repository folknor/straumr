use super::*;
use straumr_base::time::Reading;

#[test]
fn a_partial_head_has_its_own_deadline_across_other_replies() {
    let app = App::default();
    let info = ContextInfo::default();
    let threads = Threads::shared();
    let cfg = Config::default();
    let since = Reading::system();
    let mut conn = Conn::new(
        &crate::life::Life::default(),
        &Http2::default(),
        Start {
            terms: Some(crate::streaming::quiet::Patience::terms(&cfg)),
            app: &app,
            cfg: cfg.clone(),
            info: &info,
            threads: &threads,
            input: Vec::new(),
            since,
        },
    );
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let parts = RequestParts {
        target: RequestTarget::origin(
            Method::GET,
            Scheme::Http,
            Authority::parse("example.com").unwrap(),
            OriginForm::parse("/").unwrap(),
        )
        .unwrap(),
        fields: &[],
        marks: RequestMarks::default(),
    };
    client.send_request(&parts, AfterHeaders::End).unwrap();
    let mut begin_next = |conn: &mut Conn<'_>| {
        client.send_request(&parts, AfterHeaders::End).unwrap();
        let n = client.output().len() - 1;
        conn.input.extend(&client.output()[..n]);
        client.consume_output(n).unwrap();
    };
    begin_next(&mut conn);
    digest(&mut conn, &mut link);
    let deadline = |start| Some(Deadline::after(start, cfg.exchange.head_timeouts.head));
    assert_eq!(heads(&mut conn, &mut link, since), deadline(since));

    // Finish the first reply while the second head is still incomplete.
    assert!(conn.hear(&Context::from_waker(Waker::noop())));
    assert!(conn.fill());
    conn.engine
        .consume_output(conn.engine.output().len())
        .unwrap();
    let later = since + Duration::from_secs(1);
    assert_eq!(heads(&mut conn, &mut link, later), deadline(since));

    // In one read finish the second head and begin the third.
    begin_next(&mut conn);
    digest(&mut conn, &mut link);
    assert_eq!(heads(&mut conn, &mut link, later), deadline(later));
}

/// Somebody else could have the place of a connection that is idle, if only for a moment. The
/// next request comes as the last reply goes out, in whichever turn that is.
#[test]
fn a_connection_whose_next_head_has_begun_is_not_idle_in_between() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let first = said(&mut client);
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let next = said(&mut client);
    let (last, most) = next.split_last().unwrap();
    for round in 0..ROUNDS {
        for (then, expected) in [
            (most, ["busy", "resume"]),
            // Idle after the second.
            (&next[..], ["busy", "idle"]),
            // No request at all.
            (&PING[..], ["busy", "idle"]),
        ] {
            let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
            conn.round = round;
            let mut link = Script::open();
            link.give(&first[..]);
            link.give(then);
            assert!(run(&mut conn, &mut link).is_pending());
            assert_eq!(link.life.trial().told(), expected, "{round}");
            if then == most {
                link.give(&[*last][..]);
                assert!(run(&mut conn, &mut link).is_pending());
                assert_eq!(
                    link.life.trial().told(),
                    ["busy", "resume", "busy", "idle"],
                    "{round}"
                );
            }
        }
    }
}

/// It gives way to others after so many turns, and is not idle any more by then. The last of
/// them need not be one that looks at the times.
#[test]
fn an_idle_connection_takes_its_place_back_as_soon_as_a_head_begins() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let first = said(&mut client);
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let next = said(&mut client);
    for round in 0..ROUNDS {
        let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
        let mut link = Script::open();
        link.give(&first[..]);
        assert!(run(&mut conn, &mut link).is_pending());
        assert_eq!(link.life.trial().told(), ["busy", "idle"]);

        conn.round = round;
        for _ in 1..ROUNDS {
            let again = io::ErrorKind::Interrupted.into();
            link.reads.push_back(Err(again));
        }
        link.give(&next[..next.len() - 1]);
        assert!(run(&mut conn, &mut link).is_pending());
        assert!(link.reads.is_empty());
        assert_eq!(
            link.life.trial().told(),
            ["busy", "idle", "resume"],
            "{round}"
        );
    }
}

/// A block of fields need not come to a request. The one behind it has a time of its own, and the
/// place is told once. If there is none, the connection has been idle all along.
#[test]
fn a_block_that_was_no_request_leaves_the_place_as_it_was() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let cfg = clocked();
    for more in [false, true] {
        let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
        let mut link = Script::open();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let stream = client
            .send_request(&parts(Method::POST), AfterHeaders::More)
            .unwrap();
        link.give(said(&mut client));
        // It has its answer, and nobody waits for the rest of it.
        assert!(run(&mut conn, &mut link).is_pending());
        assert_eq!(link.life.trial().told(), ["busy", "idle"]);
        let since = hand::now();
        let deadline = |start| Deadline::after(start, cfg.exchange.head_timeouts.head);

        client.send_trailers(stream, &[]).unwrap();
        // Empty trailers are a frame header alone.
        let mut begun = said(&mut client);
        let mut rest = begun.split_off(8);
        assert_eq!(rest.len(), 1);
        let first = later(Duration::from_millis(100));
        link.give(begun);
        assert!(run(&mut conn, &mut link).is_pending());
        assert_eq!(link.life.trial().told(), ["busy", "idle", "resume"]);
        assert_eq!(conn.head_deadline(), deadline(first));

        let second = later(Duration::from_millis(100));
        if more {
            client
                .send_request(&parts(Method::GET), AfterHeaders::End)
                .unwrap();
            let next = said(&mut client);
            rest.extend_from_slice(&next[..next.len() - 1]);
        }
        link.give(rest);
        assert!(run(&mut conn, &mut link).is_pending());
        if more {
            assert_eq!(link.life.trial().told(), ["busy", "idle", "resume"]);
            assert_eq!(conn.head_deadline(), deadline(second));
        } else {
            assert_eq!(link.life.trial().told(), ["busy", "idle", "resume", "idle"]);
            assert_eq!(link.life.trial().idle(), [since, since]);
        }
    }
}

/// Trailers that are refused have been received as well.
#[test]
fn refused_trailers_leave_the_next_head_its_time() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let cfg = Config::default();
    let since = Reading::system();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, since);
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let stream = client
        .send_request(&parts(Method::POST), AfterHeaders::More)
        .unwrap();
    let mut wire = client.output().to_vec();
    client.consume_output(wire.len()).unwrap();
    // Trailers have to end the stream.
    let trailers = Frame::Headers {
        stream,
        end_stream: false,
        end_headers: true,
        priority: None,
        fragment: &[0x82],
        padding: None,
    };
    frame::encode(&trailers, 16_384, &mut wire).unwrap();
    let last = wire.pop().unwrap();
    conn.input = wire.into();
    digest(&mut conn, &mut link);
    let deadline = |start| Some(Deadline::after(start, cfg.exchange.head_timeouts.head));
    assert_eq!(heads(&mut conn, &mut link, since), deadline(since));

    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let next = client.output();
    conn.input = vec![last].into();
    conn.input.extend(&next[..next.len() - 1]);
    digest(&mut conn, &mut link);
    assert!(conn.streams.is_empty());
    let later = since + Duration::from_secs(1);
    assert_eq!(heads(&mut conn, &mut link, later), deadline(later));
}

/// Trailers for a request that was given up are received without any event.
#[test]
fn late_trailers_of_a_reset_request_leave_the_next_head_its_time() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let cfg = Config::default();
    let since = Reading::system();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, since);
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let stream = client
        .send_request(&parts(Method::POST), AfterHeaders::More)
        .unwrap();
    conn.input = client.output().to_vec().into();
    client.consume_output(client.output().len()).unwrap();
    digest(&mut conn, &mut link);
    conn.engine.reset(stream, ErrorCode::CANCEL);

    client.send_trailers(stream, &[]).unwrap();
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let wire = client.output();
    // Empty trailers are a frame header alone.
    let (begun, rest) = wire.split_at(8);
    conn.input = begun.to_vec().into();
    digest(&mut conn, &mut link);
    let deadline = |start| Some(Deadline::after(start, cfg.exchange.head_timeouts.head));
    assert_eq!(heads(&mut conn, &mut link, since), deadline(since));

    let later = since + Duration::from_secs(1);
    // Still the same block.
    assert_eq!(heads(&mut conn, &mut link, later), deadline(since));
    conn.input = rest[..rest.len() - 1].to_vec().into();
    digest(&mut conn, &mut link);
    assert!(conn.block().is_some());
    assert_eq!(heads(&mut conn, &mut link, later), deadline(later));
}

#[test]
fn h2_head_budget_includes_idle_time_without_a_separate_idle_timeout() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = Config::default();
    cfg.exchange.head_timeouts.idle = None;
    let since = Reading::system();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, since);
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    conn.input = client.output().to_vec().into();
    client.consume_output(client.output().len()).unwrap();
    digest(&mut conn, &mut link);
    let mut cx = Context::from_waker(Waker::noop());
    while conn.hear(&cx) {
        conn.fill();
    }
    conn.write(&mut link, &mut cx).unwrap();
    let deadline = Some(Deadline::after(since, cfg.exchange.head_timeouts.head));
    assert_eq!(heads(&mut conn, &mut link, since), deadline);
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    conn.input = client.output()[..client.output().len() - 1].to_vec().into();
    digest(&mut conn, &mut link);
    assert_eq!(
        heads(&mut conn, &mut link, since + Duration::from_secs(1)),
        deadline
    );
}

#[test]
fn h2_head_budget_expires_before_a_late_completion_is_dispatched() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    conn.input = client.output().to_vec().into();
    let last = conn.input.pop().unwrap();
    let mut link = Stuck(crate::streaming::drive::memory_link(), false);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(conn.poll(&mut link, &mut cx, Conn::turn).is_pending());
    hand::pass(cfg.exchange.head_timeouts.head.expect("finite test budget"));
    conn.input.extend(&[last]);
    conn.turn(&mut link, &mut cx);
    assert!(!conn.served);
    assert!(conn.last.is_some());
}

#[test]
fn h2_head_budget_ends_when_the_peer_finishes_sending() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let since = Reading::system();
    for eof in [false, true] {
        let cfg = Config::default();
        let mut conn = conn(&app, cfg, &info, &threads, since);
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        if eof {
            // A truncated second head is reported at EOF. The first reply
            // can still be in progress when the old head timer would fire.
            client
                .send_request(&parts(Method::GET), AfterHeaders::End)
                .unwrap();
            client
                .send_request(&parts(Method::GET), AfterHeaders::End)
                .unwrap();
        } else {
            client.shutdown();
        }
        conn.input = client.output().to_vec().into();
        if eof {
            conn.input.pop().unwrap();
        }
        let mut link = crate::streaming::drive::memory_link();
        digest(&mut conn, &mut link);
        if eof {
            assert!(conn.block().is_some());
            conn.end_of_input();
        }
        assert_eq!(heads(&mut conn, &mut link, since), Some(Deadline::Never));
    }
}

/// The next head is late before the connection was ever seen idle after its
/// last reply. The client still gets the time to say that it has read that.
#[test]
fn h2_a_late_head_leaves_the_last_reply_its_time() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let cfg = clocked();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let (tx, events) = std::sync::mpsc::sync_channel(4);
    let sink = crate::EventSink::new(tx);
    conn.whose.events = sink.weak();
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    for _ in 0..2 {
        client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
    }
    let wire = client.output();
    answer(&mut conn, &mut link, &wire[..wire.len() - 1]);
    assert!(conn.engine.reply_end() > OutputEnd::default() && conn.idle.is_none());

    let now = later(cfg.exchange.head_timeouts.head.expect("finite test budget"));
    conn.head_timeout(&mut link, &mut Context::from_waker(Waker::noop()), now);
    assert!(conn.last.is_none());
    assert!(matches!(settle(&mut conn, &mut link), Turn::Wait(_)));
    let end = Deadline::after(now, cfg.transport.linger_timeout);
    assert_eq!(conn.farewell, Some(end));
    // It leaves with that head unfinished, of which all has been said.
    conn.end_of_input();
    let told: Vec<_> = events.try_iter().collect();
    let [
        crate::ListenerEvent::Failure {
            cause: crate::FailureCause::Timeout,
            ..
        },
    ] = told[..]
    else {
        panic!("{told:?}");
    };
}

/// The reply comes after the time for a head is up, which stays unfinished.
#[test]
fn h2_a_late_head_lets_an_open_request_finish() {
    for stays in [false, true] {
        let (answer, answers) = async_channel::bounded::<()>(1);
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(move |_| {
                let answers = answers.clone();
                async move {
                    answers.recv().await.unwrap();
                    Response::new(FinalStatus::OK)
                }
            }),
        );
        let (info, threads) = (ContextInfo::default(), Threads::shared());
        let cfg = clocked();
        let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
        let mut cx = Context::from_waker(Waker::noop());
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let first = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        let late = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        let mut input = client.output().to_vec();
        client.consume_output(client.output().len()).unwrap();
        let last = input.pop().unwrap();
        conn.input = input.into();
        let mut link = Quiet(crate::streaming::drive::memory_link(), Vec::new());
        let mut turn = |conn: &mut Conn<'_>| conn.poll(&mut link, &mut cx, Conn::turn);
        assert!(turn(&mut conn).is_pending());

        later(cfg.exchange.head_timeouts.head.expect("finite test budget"));
        assert!(turn(&mut conn).is_pending());
        assert!(conn.draining && conn.last.is_none() && conn.farewell.is_none());
        // Nothing more has a time while the request is open.
        later(cfg.exchange.head_timeouts.head.expect("finite test budget") * 2);
        if !stays {
            conn.input.extend(&[last]);
        }
        assert!(turn(&mut conn).is_pending());
        assert!(conn.farewell.is_none());
        answer.try_send(()).unwrap();
        assert!(turn(&mut conn).is_pending());
        let end = Deadline::after(hand::now(), cfg.transport.linger_timeout);
        assert_eq!(conn.farewell, Some(end));
        assert!(!conn.has_requests());
        later(cfg.transport.linger_timeout.expect("finite test budget"));
        assert!(matches!(
            turn(&mut conn),
            Poll::Ready(Over { result: Ok(()), .. })
        ));

        let mut rest = &link.1[..];
        let (mut replied, mut refused) = (false, false);
        while !rest.is_empty() {
            rest = &rest[client.feed(rest)..];
            while let Some(event) = client.poll().unwrap() {
                match event {
                    Event::Response { stream, status, .. } => {
                        assert_eq!((stream, status.status.as_u16()), (first, 200));
                        replied = true;
                    }
                    Event::Reset { stream, outcome } => {
                        assert_eq!(stream, late);
                        assert!(
                            matches!(
                                outcome,
                                ResetOutcome::Refused | ResetOutcome::Excluded { .. }
                            ),
                            "{outcome:?}"
                        );
                        refused = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(replied);
        assert!(refused || stays);
    }
}

/// The stop or the eviction comes after the turn has asked for them, and the time is up as the
/// clock is asked next: behind a read that brings the rest of the head, or at the end of the turn.
#[test]
fn h2_a_head_is_not_late_once_the_server_does_not_wait_for_it() {
    #[derive(Clone, Copy, PartialEq)]
    enum Meanwhile {
        Nothing,
        Stopped,
        Evicted,
    }
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for meanwhile in [Meanwhile::Nothing, Meanwhile::Stopped, Meanwhile::Evicted] {
        for completed in [false, true] {
            let mut link = Script::open();
            let mut cfg = Config::default();
            let head = cfg.exchange.head_timeouts.head;
            let armed = Arc::new(AtomicBool::new(false));
            let clock = straumr_test_support::HandClock::asked({
                let armed = Arc::clone(&armed);
                let (stopped, evicted) = (
                    Arc::clone(&link.life.trial().stopped),
                    Arc::clone(&link.life.trial().evicted),
                );
                move |clock| {
                    if armed.swap(false, Ordering::SeqCst) {
                        clock.advance(head.expect("finite test budget"));
                        stopped.store(meanwhile == Meanwhile::Stopped, Ordering::SeqCst);
                        evicted.store(meanwhile == Meanwhile::Evicted, Ordering::SeqCst);
                    }
                }
            });
            cfg.transport.clocks.monotonic = Some(clock.handle());
            let mut conn = conn(&app, cfg.clone(), &info, &threads, clock.time());
            let (tx, events) = std::sync::mpsc::sync_channel(4);
            let sink = crate::EventSink::new(tx);
            conn.whose.events = sink.weak();
            let mut client = ClientConn::new(crate::h2::conn::Config::default());
            let stream = client
                .send_request(&parts(Method::GET), AfterHeaders::End)
                .unwrap();
            let mut begun = said(&mut client);
            let mut rest = begun.split_off(begun.len() - 1);
            link.give(begun);
            assert!(run(&mut conn, &mut link).is_pending());
            assert!(conn.block().is_some());

            armed.store(true, Ordering::SeqCst);
            if completed {
                link.give(std::mem::take(&mut rest));
            }
            let over = run(&mut conn, &mut link);
            assert!(!armed.load(Ordering::SeqCst) && !conn.served);
            let told: Vec<_> = events.try_iter().collect();
            if meanwhile == Meanwhile::Nothing {
                assert!(matches!(over, Poll::Ready(Over { result: Ok(()), .. })));
                let [
                    crate::ListenerEvent::Failure {
                        cause: crate::FailureCause::Timeout,
                        ..
                    },
                ] = told[..]
                else {
                    panic!("{told:?}");
                };
                continue;
            }
            assert!(told.is_empty(), "{told:?}");
            if meanwhile == Meanwhile::Evicted {
                // It has no reply to confirm.
                assert!(matches!(over, Poll::Ready(Over { result: Ok(()), .. })));
                continue;
            }

            // The goodbye of a stop, with all of its time and the PING.
            assert!(over.is_pending());
            let end = Deadline::after(clock.time(), cfg.transport.linger_timeout);
            assert_eq!(conn.farewell, Some(end));
            let refused = (stream.value(), Err(ErrorCode::REFUSED_STREAM));
            let mut seen = read(&mut client, &std::mem::take(&mut link.wrote));
            assert_eq!(
                client.peer_goaway().unwrap().last_stream,
                Some(StreamId::MAX)
            );
            rest.extend(said(&mut client));
            link.give(rest);
            let over = run(&mut conn, &mut link);
            assert!(matches!(over, Poll::Ready(Over { result: Ok(()), .. })));
            seen.extend(read(&mut client, &link.wrote));
            assert_eq!(seen, [refused]);
            assert!(!conn.served && events.try_iter().next().is_none());
        }
    }
}

#[test]
fn h2_an_idle_head_timeout_does_not_wait_for_room_for_goaway() {
    let mut app = App::default();
    let endless = |_| std::future::pending::<Response>();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(endless),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.transport.write_timeout = straumr_base::time::Timeout::Off;
    // The work on a request that its client has cancelled may still go on.
    for works in [false, true] {
        let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
        let mut cx = Context::from_waker(Waker::noop());
        let mut link = crate::streaming::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let mut short = 0;
        if works {
            let stream = client
                .send_request(&parts(Method::GET), AfterHeaders::End)
                .unwrap();
            client.reset(stream, ErrorCode::CANCEL);
            client
                .send_request(&parts(Method::GET), AfterHeaders::End)
                .unwrap();
            short = 1;
        }
        let wire = client.output();
        answer(&mut conn, &mut link, &wire[..wire.len() - short]);
        assert!(conn.engine.output().is_empty());
        let mut stuck = Stuck(link, false);
        let waits = conn.poll(&mut stuck, &mut cx, Conn::turn);
        assert!(waits.is_pending());
        assert_eq!(conn.idle.is_none(), works);

        later(cfg.exchange.head_timeouts.head.expect("finite test budget"));
        assert!(matches!(
            conn.poll(&mut stuck, &mut cx, Conn::turn),
            Poll::Ready(Over { result: Ok(()), .. })
        ));
        assert!(!conn.engine.output().is_empty());
    }
}

#[cfg(test)]
use crate::web::App;
