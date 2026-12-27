use super::*;

#[test]
fn a_connection_that_has_ended_waits_for_room_and_tries_again_if_interrupted() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cx = Context::from_waker(Waker::noop());
    let since = Instant::now();
    let mut conn = conn(&app, Config::default(), &info, &threads, since);
    // It has read something that it will not look at any more.
    conn.input = vec![0];
    conn.finish(Ok(()));
    let full = &mut Stuck(crate::web::drive::memory_link(), false);
    assert!(matches!(conn.turn(full, &mut cx), Turn::Wait(_)));

    let interrupted = &mut Stuck(crate::web::drive::memory_link(), true);
    assert!(matches!(conn.turn(interrupted, &mut cx), Turn::Again));
    // The same with nothing left but to flush.
    conn.engine.consume_output(usize::MAX);
    conn.flushed = false;
    assert!(matches!(conn.turn(interrupted, &mut cx), Turn::Again));
    assert!(!conn.flushed);
}

#[test]
fn h2_farewell_deadline_survives_a_blocked_control_frame() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg.transport.write_timeout = Duration::MAX;
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let mut cx = Context::from_waker(Waker::noop());
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    conn.input = client.output().to_vec();
    digest(&mut conn, &mut link);
    conn.drain();
    conn.write(&mut link, &mut cx).unwrap();
    assert!(matches!(conn.settle(&mut link), Turn::Wait(_)));
    assert!(conn.farewell.is_some());

    // The client sends a PING of its own. Its ACK cannot be written.
    client.consume_output(usize::MAX);
    assert_eq!(client.ping(), Probe::Queued);
    conn.input = client.output().to_vec();
    let mut stuck = Stuck(link, false);
    assert!(conn.poll(&mut stuck, &mut cx, Conn::turn).is_pending());
    assert!(!conn.engine.output().is_empty());
    hand::pass(cfg.transport.linger_timeout);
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
    cfg.transport.write_timeout = Duration::MAX;
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let mut stuck = Stuck(crate::web::drive::memory_link(), false);
    let mut cx = Context::from_waker(Waker::noop());
    conn.drain();
    let pending = conn.poll(&mut stuck, &mut cx, Conn::turn);
    assert!(pending.is_pending());
    later(cfg.transport.linger_timeout);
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
        let mut link = crate::web::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client.send_request(&parts(Method::GET), true).unwrap();
        if says_so {
            client.shutdown();
        }
        answer(&mut conn, &mut link, client.output());
        assert!(!conn.reply_pending());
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
        (|| straumr_time::over(io::ErrorKind::TimedOut.into()), false),
        (|| io::ErrorKind::PermissionDenied.into(), false),
    ];
    for (error, leaves) in errors {
        // The end has just been read, or the connection has closed over it.
        for finished in [false, true] {
            for owed in [false, true] {
                let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
                let mut link = crate::web::drive::memory_link();
                let mut client = ClientConn::new(crate::h2::conn::Config::default());
                client.send_request(&parts(Method::GET), true).unwrap();
                answer(&mut conn, &mut link, client.output());
                conn.end_of_input();
                if finished {
                    conn.finish(Ok(()));
                }
                // The system has taken the reply, but has not said that it is out.
                conn.buffered_reply = owed;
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
    app.route(Method::GET, "/", BodyLimit(0), endless);
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client.send_request(&parts(Method::GET), true).unwrap();
    answer(&mut conn, &mut link, client.output());
    conn.end_of_input();
    assert!(!conn.reply_pending());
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
    let mut link = Quiet(crate::web::drive::memory_link(), Vec::new());
    let mut cx = Context::from_waker(Waker::noop());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let stream = client.send_request(&parts(Method::GET), true).unwrap();
    client.reset(stream, ErrorCode::CANCEL);
    conn.input = client.output().to_vec();
    client.consume_output(usize::MAX);
    let waits = conn.poll(&mut link, &mut cx, Conn::turn);
    assert!(waits.is_pending() && conn.last.is_none());
    assert_eq!(read(&mut client, &link.1), []);
    let goaway = client.peer_goaway().unwrap();
    assert_eq!(goaway.code, ErrorCode::NO_ERROR);
    assert_eq!(goaway.last_stream, stream);
    // The ACK is in there.
    conn.input = client.output().to_vec();
    let over = conn.poll(&mut link, &mut cx, Conn::turn);
    assert!(matches!(over, Poll::Ready(Over { result: Ok(()), .. })));
}

/// The client may still have sent something, and what goes wrong with that is nobody's business.
#[test]
fn h2_what_follows_a_failure_that_was_told_is_excused() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut link = Quiet(crate::web::drive::memory_link(), Vec::new());
    let mut cx = Context::from_waker(Waker::noop());
    let client = ClientConn::new(crate::h2::conn::Config::default());
    conn.input = client.output().to_vec();
    // DATA on stream zero.
    conn.input.extend([0, 0, 1, 0, 0, 0, 0, 0, 0, 9]);
    let over = loop {
        match conn.turn(&mut link, &mut cx) {
            Turn::Again => {}
            Turn::Wait(_) => panic!("nothing is left to wait for"),
            Turn::Over(over) => break over,
        }
    };
    let failed = over.result.unwrap_err();
    assert!(matches!(
        failed.cause,
        FailureCause::Http2(Http2Error::Connection(_))
    ));
    assert_eq!((over.close, over.excused), (Some(true), true));
}

#[test]
fn h2_a_stop_after_eof_sends_the_reply_without_a_probe() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, Config::default(), &info, &threads, Instant::now());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let stream = client.send_request(&parts(Method::GET), true).unwrap();
    conn.input = client.output().to_vec();
    client.consume_output(usize::MAX);
    digest(&mut conn, &mut crate::web::drive::memory_link());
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
