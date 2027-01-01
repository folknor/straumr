use super::*;
use crate::FailureCause;

#[test]
fn a_connection_that_has_ended_waits_for_room_and_tries_again_if_interrupted() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cx = Context::from_waker(Waker::noop());
    let since = straumr_base::time::Reading::system();
    let mut conn = conn(&app, Config::default(), &info, &threads, since);
    // It has read something that it will not look at any more.
    conn.input = vec![0].into();
    conn.finish(Ok(()));
    let full = &mut Stuck(crate::streaming::drive::memory_link(), false);
    assert!(matches!(conn.turn(full, &mut cx), Turn::Wait(_)));

    let interrupted = &mut Stuck(crate::streaming::drive::memory_link(), true);
    assert!(matches!(conn.turn(interrupted, &mut cx), Turn::Again));
    // The same with nothing left but to flush.
    conn.engine
        .consume_output(conn.engine.output().len())
        .unwrap();
    assert!(matches!(conn.turn(interrupted, &mut cx), Turn::Again));
    assert!(conn.engine.flush_pending());
}

#[test]
fn h2_farewell_deadline_survives_a_blocked_control_frame() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg.transport.write_timeout = straumr_base::time::Timeout::Off;
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let mut cx = Context::from_waker(Waker::noop());
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    conn.input = client.output().to_vec().into();
    digest(&mut conn, &mut link);
    conn.drain();
    conn.write(&mut link, &mut cx).unwrap();
    assert!(matches!(settle(&mut conn, &mut link), Turn::Wait(_)));
    assert!(conn.farewell.is_some());

    // The client sends a PING of its own. Its ACK cannot be written.
    client.consume_output(client.output().len()).unwrap();
    assert_eq!(client.ping(), Probe::Queued);
    conn.input = client.output().to_vec().into();
    let mut stuck = Stuck(link, false);
    assert!(conn.poll(&mut stuck, &mut cx, Conn::turn).is_pending());
    assert!(!conn.engine.output().is_empty());
    hand::pass(cfg.transport.linger_timeout.expect("finite test budget"));
    assert!(matches!(
        conn.poll(&mut stuck, &mut cx, Conn::turn),
        Poll::Ready(Over { result: Ok(()), .. })
    ));
}

#[test]
fn h2_a_goodbye_that_finds_no_room_has_no_more_time() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.transport.write_timeout = straumr_base::time::Timeout::Off;
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let mut stuck = Stuck(crate::streaming::drive::memory_link(), false);
    let mut cx = Context::from_waker(Waker::noop());
    conn.drain();
    let pending = conn.poll(&mut stuck, &mut cx, Conn::turn);
    assert!(pending.is_pending());
    later(cfg.transport.linger_timeout.expect("finite test budget"));
    assert!(matches!(
        conn.poll(&mut stuck, &mut cx, Conn::turn),
        Poll::Ready(Over { result: Ok(()), .. })
    ));
}

/// Whether it has said so before or not is what tells the two apart.
#[test]
fn h2_a_client_that_said_goodbye_may_leave_at_once() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for says_so in [false, true] {
        let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
        let mut link = crate::streaming::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        if says_so {
            client.shutdown();
        }
        answer(&mut conn, &mut link, client.output());
        assert!(!conn.engine.reply_pending());
        let gone = Failed::wire(io::ErrorKind::ConnectionReset.into());
        let over = conn.cut_off(&mut link, gone);
        assert_eq!(over.result.is_ok(), says_so);
    }
}

/// It need not have said so in HTTP/2: the end of its input says as much, once nothing
/// is owed to it. That is all it excuses, and other failures are told.
#[test]
fn h2_a_client_that_has_ended_its_input_may_be_gone() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let errors: [(fn() -> io::Error, bool); 5] = [
        (|| io::ErrorKind::ConnectionReset.into(), true),
        (|| io::ErrorKind::BrokenPipe.into(), true),
        (crate::time::expired, false),
        (
            || straumr_host::stream::over(io::ErrorKind::TimedOut.into()),
            false,
        ),
        (|| io::ErrorKind::PermissionDenied.into(), false),
    ];
    for (error, leaves) in errors {
        // The end has just been read, or the connection has closed over it.
        for finished in [false, true] {
            for owed in [false, true] {
                let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
                let mut link = crate::streaming::drive::memory_link();
                let mut client = ClientConn::new(crate::h2::conn::Config::default());
                client
                    .send_request(&parts(Method::GET), AfterHeaders::End)
                    .unwrap();
                if owed {
                    let mut buffered = Buffered(link);
                    answer(&mut conn, &mut buffered, client.output());
                    link = buffered.0;
                } else {
                    answer(&mut conn, &mut link, client.output());
                }
                conn.end_of_input();
                if finished {
                    conn.finish(Ok(()));
                }
                // The system has taken the reply, but has not said that it is out.
                assert_eq!(conn.engine.reply_pending(), owed);
                assert!(!conn.excused(&mut link));
                let over = conn.cut_off(&mut link, Failed::wire(error()));
                let ended = over.result.err().map(|failed| failed.phase);
                let expected = match (owed, leaves) {
                    (true, _) => Some(Some(Phase::Response)),
                    (false, false) => Some(Some(Phase::Linger)),
                    (false, true) => None,
                };
                assert_eq!(ended, expected, "{:?} {finished}", error());
            }
        }
    }
    // One whose answer is still to come has lost that.
    let mut app = App::default();
    let endless = |_| std::future::pending::<Response>();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(endless),
    );
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    answer(&mut conn, &mut link, client.output());
    conn.end_of_input();
    assert!(!conn.engine.reply_pending());
    let gone = Failed::wire(io::ErrorKind::ConnectionReset.into());
    let failed = conn.cut_off(&mut link, gone).result.unwrap_err();
    assert_eq!(failed.phase, Some(Phase::Handler));
}

/// It says that no more requests are taken without any warning, so the socket stays
/// until the client has read that, although it never got a reply.
#[test]
fn h2_the_end_of_reset_credit_needs_confirmation() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    conn.engine = ServerConn::new(crate::h2::conn::Config::default().reset_budget(0, 4));
    let mut link = Quiet(crate::streaming::drive::memory_link(), Vec::new());
    let mut cx = Context::from_waker(Waker::noop());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let stream = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    client.reset(stream, ErrorCode::CANCEL);
    conn.input = client.output().to_vec().into();
    client.consume_output(client.output().len()).unwrap();
    let waits = conn.poll(&mut link, &mut cx, Conn::turn);
    assert!(waits.is_pending() && conn.last.is_none());
    assert_eq!(read(&mut client, &link.1), []);
    let goaway = client.peer_goaway().unwrap();
    assert_eq!(goaway.code, ErrorCode::NO_ERROR);
    assert_eq!(goaway.last_stream, Some(stream));
    // The ACK is in there.
    conn.input = client.output().to_vec().into();
    let over = conn.poll(&mut link, &mut cx, Conn::turn);
    assert!(matches!(over, Poll::Ready(Over { result: Ok(()), .. })));
}

/// The client may still have sent something, and what goes wrong with that is nobody's business.
#[test]
fn h2_what_follows_a_failure_that_was_told_is_excused() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut link = Quiet(crate::streaming::drive::memory_link(), Vec::new());
    let mut cx = Context::from_waker(Waker::noop());
    let client = ClientConn::new(crate::h2::conn::Config::default());
    conn.input = client.output().to_vec().into();
    // DATA on stream zero.
    conn.input.extend(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 9]);
    let over = loop {
        match conn.turn(&mut link, &mut cx) {
            Turn::Again => {}
            Turn::Wait(_) => panic!("nothing is left to wait for"),
            Turn::Over(over) => break over,
        }
    };
    // The caller owns the first failure already. Cleanup cannot replace it.
    over.result.unwrap();
    let failed = link.wire().life().result().unwrap().unwrap_err();
    assert!(matches!(
        failed.cause,
        FailureCause::Http2(Http2Error::Connection(_))
    ));
    assert_eq!(
        (over.close, over.excused),
        (
            Some(Goodbye {
                unread: true,
                purpose: crate::goodbye::Purpose::ExcusedCleanup
            }),
            true
        )
    );
}

#[test]
fn h2_a_stop_after_eof_sends_the_reply_without_a_probe() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(
        &app,
        Config::default(),
        &info,
        &threads,
        straumr_base::time::Reading::system(),
    );
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let stream = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    conn.input = client.output().to_vec().into();
    client.consume_output(client.output().len()).unwrap();
    digest(&mut conn, &mut crate::streaming::drive::memory_link());
    conn.end_of_input();
    conn.drain();
    let cx = Context::from_waker(Waker::noop());
    while conn.hear(&cx) {
        conn.fill();
    }

    let wire = conn.engine.output();
    assert_eq!(client.feed(wire), wire.len());
    let mut replied = false;
    while let Some(event) = client.poll().unwrap() {
        if let Event::Response { stream: id, .. } = event {
            replied |= id == stream;
        }
    }
    assert!(replied);
    let mut rest = wire;
    while !rest.is_empty() {
        let frame::Decoded::Frame { frame, len } = frame::decode(rest, 16_384).unwrap() else {
            panic!("incomplete output");
        };
        assert!(!matches!(frame, Frame::Ping { .. }));
        rest = &rest[len..];
    }
}

/// The time of the connection runs out while the client takes no goodbye. What it did wrong is
/// told before that, once, and is what has ended the connection.
#[test]
fn h2_a_goodbye_that_nobody_takes_hides_no_failure() {
    let mut app = App::default();
    let endless = |_| std::future::pending::<Response>();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(endless),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for listener in [true, false] {
        let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
        let mut link = Script {
            life: crate::life::Life::script(true, listener),
            ..Script::default()
        };
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        link.give(said(&mut client));
        assert!(run(&mut conn, &mut link).is_pending());
        link.give(BROKEN);
        let before = link.stuck;
        assert!(run(&mut conn, &mut link).is_pending());
        assert!(link.reads.is_empty() && link.stuck > before);
        assert!(conn.told && !conn.engine.output().is_empty());

        link.life.trial().expire();
        let Poll::Ready(over) = run(&mut conn, &mut link) else {
            panic!("its time is up");
        };
        assert!(over.excused && over.close.is_none());
        assert!(over.result.is_ok());
        let mut reports = link.life.trial().reports();
        assert_eq!(reports.len(), usize::from(listener));
        let result = link.life.result().unwrap();
        let failed = if listener {
            result.unwrap();
            reports.remove(0)
        } else {
            result.unwrap_err()
        };
        assert_eq!(failed.phase, Some(Phase::Handler));
        assert!(matches!(
            failed.cause,
            FailureCause::Http2(Http2Error::Connection(_))
        ));
    }
}

/// The read was first, so it says how the connection has ended, whatever a write comes to after
/// it.
#[test]
fn h2_what_was_read_comes_before_a_failed_write() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let policies = [OnDisconnect::Ignore, OnDisconnect::EndRequest];
    for on_disconnect in policies {
        let cfg = Config {
            on_disconnect,
            ..clocked()
        };
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        let ask = said(&mut client);

        // The reply waits for room.
        let mut lost = conn(&app, cfg.clone(), &info, &threads, hand::now());
        let mut link = Script {
            life: crate::life::Life::script(true, false),
            ..Script::default()
        };
        link.give(&ask[..]);
        assert!(run(&mut lost, &mut link).is_pending());
        assert!(lost.engine.reply_pending());
        let reset = io::ErrorKind::ConnectionReset;
        link.reads.push_back(Err(reset.into()));
        link.room = Room::Broken;
        let Poll::Ready(over) = run(&mut lost, &mut link) else {
            panic!("the socket has failed");
        };
        let failed = over.result.unwrap_err();
        assert_eq!(failed.phase, Some(Phase::Response));
        let left = Cancelled::PeerDisconnected(reset);
        assert_eq!(failed.cause, FailureCause::Cancelled(left));

        // It has its reply, and has ended its input. Only the answer to a PING finds nobody.
        let mut idle = conn(&app, cfg.clone(), &info, &threads, hand::now());
        let mut link = Script::open();
        link.give(&ask[..]);
        assert!(run(&mut idle, &mut link).is_pending());
        link.room = Room::None;
        link.give(PING);
        assert!(run(&mut idle, &mut link).is_pending());
        assert!(!idle.engine.output().is_empty() && !idle.engine.reply_pending());
        link.give([]);
        link.room = Room::Broken;
        let over = run(&mut idle, &mut link);
        assert!(matches!(over, Poll::Ready(Over { result: Ok(()), .. })));
    }
}

#[test]
fn h2_a_truncated_upload_leaves_no_open_stream_after_the_reply() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::POST), AfterHeaders::More)
        .unwrap();
    conn.input = client.output().to_vec().into();
    digest(&mut conn, &mut link);
    let mail = Arc::clone(&conn.streams.values().next().unwrap().request.mail);
    conn.end_of_input();
    assert!(matches!(
        mail.state.failure(),
        Some(BodyError::Peer(HttpRule::UnexpectedEof))
    ));
    answer(&mut conn, &mut link, &[]);
    assert!(conn.engine.reply_end() > OutputEnd::default() && !conn.engine.reply_pending());
    assert_eq!(conn.engine.open_streams(), 0);
    let gone = Failed::wire(io::ErrorKind::BrokenPipe.into());
    assert!(conn.cut_off(&mut link, gone).result.is_ok());
}

/// The registry has decided, but the notification has yet to reach the link.
#[test]
fn an_idle_socket_failure_is_excused_as_soon_as_its_place_is_taken() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for evicted in [false, true] {
        let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
        let mut link = Script::open();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        link.give(client.output());
        assert!(run(&mut conn, &mut link).is_pending());
        assert!(!conn.busy_now());
        link.life.trial().evicted.store(evicted, Ordering::SeqCst);
        link.reads
            .push_back(Err(io::ErrorKind::PermissionDenied.into()));
        let Poll::Ready(over) = run(&mut conn, &mut link) else {
            panic!("the read failed");
        };
        assert_eq!(over.result.is_ok(), evicted);
    }
}

/// Both streams have reached Response, but only one waits for the application.
#[test]
fn end_reply_preserves_a_buffered_answer_beside_a_waiting_source() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async { Response::text(FinalStatus::OK, "ready") }),
    );
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            let quiet = futures_lite::stream::pending::<io::Result<Vec<u8>>>();
            crate::streaming::Reply::chunks(FinalStatus::OK, None, quiet)
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.on_disconnect = OnDisconnect::EndReply;
    let mut conn = conn(&app, cfg, &info, &threads, hand::now());
    let mut link = Script::open();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let ready = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let quiet = client
        .send_request(&parts(Method::POST), AfterHeaders::End)
        .unwrap();
    conn.input = said(&mut client).into();
    digest(&mut conn, &mut link);
    let cx = Context::from_waker(Waker::noop());
    while conn.hear(&cx) {}
    assert_eq!(conn.streams.len(), 2);
    for stream in conn.streams.values() {
        assert_eq!(stream.request.mail.phase(), Phase::Response);
    }
    conn.end_of_input();
    assert!(matches!(
        run(&mut conn, &mut link),
        Poll::Ready(Over { result: Ok(()), .. })
    ));
    let seen = read(&mut client, &link.wrote);
    assert!(seen.contains(&(ready.value(), Ok(200))));
    assert!(seen.contains(&(quiet.value(), Err(ErrorCode::CANCEL))));
    assert_eq!(conn.engine.open_streams(), 0);
}

#[cfg(test)]
use crate::web::App;
