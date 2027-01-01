use super::*;
use crate::streaming::body::ReadMode;
use crate::streaming::upload::UploadState;
use crate::tuning::streaming::KEPT_UPLOADS;

/// It comes out in order and in full however the parts and the reads fall, and
/// every byte is told as taken once.
#[test]
fn a_body_is_read_in_other_parts_than_it_comes() {
    let clock = system();
    let framing = BodyFraming::Length(std::num::NonZeroU64::new(1 << 20).unwrap());
    let state = Arc::new(UploadState::duplex(framing, Deadline::Never, &clock));
    let mail = Mail::new(
        StreamId::new(1).unwrap(),
        Arc::default(),
        state,
        Arc::clone(&clock),
        straumr_base::time::Timeout::Off,
    );
    let mut body = Incoming(Arc::clone(&mail));
    let mut cx = Context::from_waker(Waker::noop());
    let (mut sent, mut got, mut taken) = (Vec::new(), Vec::new(), 0);
    let mut out = vec![0; 3 * BLOCK];
    // Reads that leave less than half of the buffer, more than that, or nothing.
    for (part, reads) in [(1, 0), (5000, 100), (9000, 2000), (0, 1), (16384, 25000)]
        .into_iter()
        .chain([
            (16384, 3),
            (16384, 7000),
            (16384, 40000),
            (2, 1),
            (3, 40000),
        ])
        .cycle()
        .take(50)
    {
        let from = sent.len();
        sent.extend((0..251u8).cycle().skip(from % 251).take(part));
        assert!(mail.deliver(&sent[from..], false));
        if reads > 0
            && let Poll::Ready(n) = body.poll_feed(&mut cx, &mut out[..reads], ReadMode::Async)
        {
            got.extend_from_slice(&out[..n.unwrap()]);
        }
        let look = mail.look();
        taken += look.taken;
        assert_eq!(taken, got.len());
        // It waits for more only once it has asked for that in vain.
        assert!(!look.wanted);
    }
    assert!(mail.deliver(&[], true));
    loop {
        let Poll::Ready(n) = body.poll_feed(&mut cx, &mut out, ReadMode::Async) else {
            panic!("all of it is there");
        };
        let n = n.unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&out[..n]);
    }
    taken += mail.look().taken;
    assert_eq!(taken, sent.len());
    assert!(got == sent, "{} of {}", got.len(), sent.len());
}

/// What is left of a body when it is let go of is told as dropped, also if the
/// buffer still has what was read. The end of the stream leaves nothing to tell.
#[test]
fn a_body_that_is_let_go_of_gives_back_the_rest() {
    let clock = system();
    let framing = BodyFraming::Length(std::num::NonZeroU64::new(100).unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    for over in [false, true] {
        let state = Arc::new(UploadState::duplex(framing, Deadline::Never, &clock));
        let mail = Mail::new(
            StreamId::new(1).unwrap(),
            Arc::default(),
            state,
            Arc::clone(&clock),
            straumr_base::time::Timeout::Off,
        );
        let mut body = Incoming(Arc::clone(&mail));
        let mut out = [0; 10];
        assert!(
            body.poll_feed(&mut cx, &mut out, ReadMode::Async)
                .is_pending()
        );
        assert!(mail.look().wanted);
        // Also if the buffer still has what was read, and nothing else.
        assert!(mail.deliver(&[0; 10], false));
        assert!(
            body.poll_feed(&mut cx, &mut out, ReadMode::Async)
                .is_ready()
        );
        assert!(!mail.look().wanted);
        assert!(
            body.poll_feed(&mut cx, &mut out, ReadMode::Async)
                .is_pending()
        );
        assert!(mail.look().wanted);
        assert!(mail.deliver(&[1; 50], false));
        assert!(
            body.poll_feed(&mut cx, &mut out, ReadMode::Async)
                .is_ready()
        );
        // The ten that were read stay in front.
        assert!(mail.deliver(&[2; 50], false));
        if over {
            mail.over();
            let read = body.poll_feed(&mut cx, &mut out, ReadMode::Async);
            assert!(matches!(read, Poll::Ready(Err(BodyError::Unavailable))));
        }
        drop(body);
        let look = mail.look();
        let dropped = if over { 0 } else { 90 };
        assert_eq!(
            (look.taken, look.dropped, look.wanted),
            (10, dropped, false)
        );
        assert!(!mail.deliver(&[3; 1], true));
    }
}

/// A connection can reject the upload between Body's open check and the
/// feed registering its reader. The wake has already happened in that case.
#[test]
fn a_failed_upload_cannot_park_a_new_reader() {
    let clock = system();
    let state = Arc::new(UploadState::duplex(
        BodyFraming::Chunked,
        Deadline::Never,
        &clock,
    ));
    let mail = Mail::new(
        StreamId::new(1).unwrap(),
        Arc::default(),
        state,
        Arc::clone(&clock),
        straumr_base::time::Timeout::Off,
    );
    let mut body = Incoming(Arc::clone(&mail));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(mail.state.open(true).unwrap());
    let error = BodyError::from(crate::BodyLimit(1).exceeded());
    let _told = mail.state.fail(error);
    mail.stir();
    assert!(matches!(
        body.poll_feed(&mut cx, &mut [0], ReadMode::Async),
        Poll::Ready(Err(BodyError::Receive(crate::ReceiveError::Peer(crate::HttpRule::OverLimit(over))))) if over.limit() == crate::LimitKind::Body
    ));
    assert!(!mail.look().wanted);
}

/// A late final block can arrive before the task woken by tick runs.
#[test]
fn an_upload_must_make_progress_before_its_deadline() {
    let clock = hand::clock();
    let pace = Duration::from_secs(2);
    for (delay, answered) in [(1, false), (2, true), (2, false)] {
        let state = Arc::new(UploadState::duplex(
            BodyFraming::Chunked,
            Deadline::Never,
            &clock,
        ));
        let mail = Mail::new(
            StreamId::new(1).unwrap(),
            Arc::default(),
            state,
            Arc::clone(&clock),
            straumr_base::time::Timeout::After(pace),
        );
        let mut body = Incoming(Arc::clone(&mail));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            body.poll_feed(&mut cx, &mut [0], ReadMode::Async)
                .is_pending()
        );
        if answered {
            assert!(mail.state.answer().is_none());
        }
        hand::pass(Duration::from_secs(delay));
        mail.tick(hand::now());
        mail.deliver(&[1; BLOCK], true);
        let read = body.poll_feed(&mut cx, &mut [0], ReadMode::Async);
        if answered || delay < 2 {
            assert!(matches!(read, Poll::Ready(Ok(1))));
        } else {
            assert!(matches!(
                read,
                Poll::Ready(Err(BodyError::Receive(crate::ReceiveError::Timeout(
                    crate::UploadLimit::Progress
                ))))
            ));
        }
    }
}

/// Five readers can consume the whole shared window without any of them
/// reading a full block. They may keep their bodies while awaiting other work.
#[test]
fn short_reads_return_shared_credit_without_another_poll() {
    let bell = Arc::new(MailBell::default());
    let mut cx = Context::from_waker(Waker::noop());
    let mut bodies = Vec::new();
    let mut buf = vec![0; 65_535 / 5];
    for number in [1, 3, 5, 7, 9] {
        let clock = system();
        let state = Arc::new(UploadState::duplex(
            BodyFraming::Chunked,
            Deadline::Never,
            &clock,
        ));
        let mail = Mail::new(
            straumr_http_core::h2::frame::StreamId::new(number).unwrap(),
            Arc::clone(&bell),
            state,
            Arc::clone(&clock),
            straumr_base::time::Timeout::Off,
        );
        assert!(mail.deliver(&buf, false));
        let mut body = Incoming(mail);
        assert!(
            matches!(body.poll_feed(&mut cx, &mut buf, ReadMode::Async), Poll::Ready(Ok(n)) if n == buf.len())
        );
        bodies.push(body);
    }
    assert_eq!(
        bell.answer(&cx),
        [1, 3, 5, 7, 9].map(|id| StreamId::new(id).unwrap())
    );
    let taken: usize = bodies.iter().map(|body| body.0.look().taken).sum();
    assert_eq!(taken, 65_535);
}

/// Nobody can read it any more, whoever still keeps it.
#[test]
fn a_body_that_has_failed_holds_no_shared_credit() {
    let clock = system();
    let state = Arc::new(UploadState::duplex(
        BodyFraming::Chunked,
        Deadline::Never,
        &clock,
    ));
    let mail = Mail::new(
        StreamId::new(1).unwrap(),
        Arc::default(),
        state,
        Arc::clone(&clock),
        straumr_base::time::Timeout::Off,
    );
    let _kept = Incoming(Arc::clone(&mail));
    assert!(mail.deliver(&[0; 10], false));
    let error = BodyError::from(crate::BodyLimit(1).exceeded());
    let _told = mail.state.fail(error);
    mail.stir();
    assert_eq!(mail.look().dropped, 10);
    assert!(!mail.deliver(&[0; 5], false));
    assert_eq!(mail.look().dropped, 0);
}

/// It is no departure of the client's, and both sides see which error it was.
#[cfg(feature = "tls")]
#[test]
fn h2_a_reader_hears_of_a_failure_of_tls() {
    use straumr_tls::tls;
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
    let forged = Failed::wire(io::Error::other(tls::Error::BadRecordMac));
    let over = conn.cut_off(&mut link, forged);
    let failed = over.result.unwrap_err();
    let class = straumr_tls::model::TlsFailure::RecordAuthentication;
    assert_eq!(failed.cause, crate::FailureCause::Tls(class));
    let Some(BodyError::Receive(crate::ReceiveError::Io(lost))) = mail.state.failure() else {
        panic!("{:?}", mail.state.failure());
    };
    for error in [&failed.into_error(), &**lost] {
        let error = tls::Error::of(error);
        assert!(matches!(error, Some(tls::Error::BadRecordMac)), "{error:?}");
    }
}

/// The rest is thrown away, whether all of it was there or not, and the reader is
/// to know why. The same if its own stream was gone before that.
#[test]
fn h2_an_unread_upload_is_lost_with_its_connection() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for (whole, cancelled) in [(false, false), (true, false), (true, true)] {
        let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
        let mut link = crate::streaming::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let stream = client
            .send_request(&parts(Method::POST), AfterHeaders::More)
            .unwrap();
        client
            .send_data(
                stream,
                if whole {
                    straumr_http_core::h2::conn::DataOffer::End(b"part")
                } else {
                    straumr_http_core::h2::conn::DataOffer::More(b"part")
                },
            )
            .map(SendProgress::accepted)
            .unwrap();
        if cancelled {
            client.reset(stream, ErrorCode::CANCEL);
        }
        conn.input = client.output().to_vec().into();
        digest(&mut conn, &mut link);
        // Without its stream it is among the others.
        let mail = {
            let known = conn.streams.values().map(|stream| &stream.request);
            let mut known = known.chain(conn.outlived.requests());
            Arc::clone(&known.next().unwrap().mail)
        };
        assert_eq!(mail.is_over(), cancelled);
        assert!(mail.state.failure().is_none());
        // The driver is dropped in the middle.
        drop(conn);
        let reason = match mail.state.failure() {
            Some(BodyError::Receive(crate::ReceiveError::Io(error))) => {
                crate::time::cancelled(error)
            }
            None => None,
            other => panic!("{other:?}"),
        };
        assert_eq!(reason, Some(Cancelled::Forced));
    }
}

/// An upload that has come in whole outlives its stream, but not without limit.
#[test]
fn h2_what_is_left_of_a_whole_upload_stays_if_there_is_room() {
    assert!(Retention::reset(0).holds(KEPT_UPLOADS + 1));
    assert!(!Retention::reset(KEPT_UPLOADS + 1).holds(1));
    assert!(Retention::reset(KEPT_UPLOADS - 1).holds(1));
    let clock = system();
    let lost = crate::time::Halt::Lost(crate::failure::Kept::new(
        io::ErrorKind::ConnectionReset.into(),
    ));
    let mut cx = Context::from_waker(Waker::noop());
    // What there is room for, what is read before, and whether the rest is lost.
    for (room, before, gone) in [
        (Retention::ConnectionLost, 0, false),
        (Retention::FirstReset, 0, false),
        (Retention::Remaining(100), 0, false),
        (Retention::Remaining(99), 0, true),
        (Retention::Remaining(99), 1, false),
        (Retention::Remaining(0), 100, false),
    ] {
        let framing = BodyFraming::Length(std::num::NonZeroU64::new(100).unwrap());
        let state = Arc::new(UploadState::duplex(framing, Deadline::Never, &clock));
        let mail = Mail::new(
            StreamId::new(1).unwrap(),
            Arc::default(),
            Arc::clone(&state),
            Arc::clone(&clock),
            straumr_base::time::Timeout::Off,
        );
        let mut body = Incoming(Arc::clone(&mail));
        let mut out = [0; 200];
        let data: Vec<u8> = (0..100).collect();
        assert!(mail.deliver(&data, true));
        if before > 0 {
            assert!(
                body.poll_feed(&mut cx, &mut out[..before], ReadMode::Async)
                    .is_ready()
            );
        }
        mail.leave(room, &lost);
        assert!(mail.is_over());
        assert_eq!(mail.held(), if gone { 0 } else { 100 - before });
        // Nobody has asked for the rest yet.
        assert!(state.failure().is_none() && !state.closed());
        for rest in [&data[before..], &[]] {
            let read = body.poll_feed(&mut cx, &mut out, ReadMode::Async);
            if gone {
                assert!(matches!(
                    read,
                    Poll::Ready(Err(BodyError::Receive(crate::ReceiveError::Io(_))))
                ));
            } else {
                assert!(matches!(read, Poll::Ready(Ok(n)) if out[..n] == *rest));
            }
        }
        assert_eq!(state.failure().is_some(), gone);
        // Unlike this, which ends the body with the work.
        mail.over();
        let read = body.poll_feed(&mut cx, &mut out, ReadMode::Async);
        assert!(matches!(read, Poll::Ready(Err(BodyError::Unavailable))));
    }
}

/// The setting is all it takes: the driver tells the engine the time, that of its clock.
#[test]
fn h2_an_adaptive_window_grows_with_an_upload() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for on in [false, true] {
        let mut conn = Conn::new(
            &crate::life::Life::default(),
            &Http2::default()
                .try_stream_window(65_535)
                .unwrap()
                .adaptive_window(on),
            Start {
                terms: Some(crate::streaming::quiet::Patience::terms(&clocked())),
                app: &app,
                cfg: clocked(),
                info: &info,
                threads: &threads,
                input: Vec::new(),
                since: hand::now(),
            },
        );
        let mut link = crate::streaming::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let mut trade = |conn: &mut Conn<'_>, client: &mut ClientConn| {
            conn.input = client.output().to_vec().into();
            client.consume_output(client.output().len()).unwrap();
            digest(conn, &mut link);
            let said = conn.engine.output().to_vec();
            conn.engine.consume_output(said.len()).unwrap();
            assert_eq!(client.feed(&said), said.len());
            while client.poll().unwrap().is_some() {}
        };
        trade(&mut conn, &mut client);
        let stream = client
            .send_request(&parts(Method::POST), AfterHeaders::More)
            .unwrap();
        let sent = client
            .send_data(
                stream,
                straumr_http_core::h2::conn::DataOffer::More(&[0; 50_000]),
            )
            .map(SendProgress::accepted);
        assert_eq!(sent, Ok(50_000));
        trade(&mut conn, &mut client);
        hand::pass(Duration::from_millis(100));
        trade(&mut conn, &mut client);
        let window = if on { 100_000 } else { 65_535 };
        assert_eq!(client.stream_send_window(stream), window - 50_000);
    }
}

/// Run the other side of the race synchronously when the upload fails, after
/// EndReply has decided whether to leave the handler running.
#[test]
fn a_disconnect_decides_the_reply_before_waking_the_handler() {
    struct Handler {
        mail: Arc<Mail>,
        woke: AtomicUsize,
    }
    impl std::task::Wake for Handler {
        fn wake(self: Arc<Self>) {
            let over = self.mail.is_over();
            self.woke.store(if over { 1 } else { 2 }, Ordering::Relaxed);
        }
    }
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for started in [false, true] {
        let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
        let mut link = crate::streaming::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client
            .send_request(&parts(Method::POST), AfterHeaders::More)
            .unwrap();
        conn.input = client.output().to_vec().into();
        digest(&mut conn, &mut link);
        let (_, stream) = conn.streams.pop_first().unwrap();
        let mail = Arc::clone(&stream.request.mail);
        let handler = Arc::new(Handler {
            mail: Arc::clone(&mail),
            woke: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&handler));
        mail.state.listen(&Context::from_waker(&waker));
        if started {
            assert!(mail.begin_reply());
        }
        let lost = crate::time::Halt::Lost(crate::failure::Kept::new(
            io::ErrorKind::ConnectionReset.into(),
        ));
        let retained = stream.abandon(&lost, OnDisconnect::EndReply, || {
            panic!("there is no whole upload")
        });
        assert_eq!(handler.woke.load(Ordering::Relaxed), 1);
        assert_eq!(retained.request.work.is_none(), started);
        assert!(!mail.begin_reply());
    }
}

/// Each look says whether the body is left alone, whatever was heard of that before, and the
/// engine makes nothing of it if it has heard the same.
#[test]
fn a_body_that_is_left_alone_leaves_its_room_to_the_others() {
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(1 << 20),
        crate::web::Handler::future(|unread| async move {
            std::future::pending::<()>().await;
            drop(unread);
            Response::new(FinalStatus::OK)
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    // So small that the client hears of every part that it has back.
    let small = Http2::default().try_connection_window(65_535).unwrap();
    conn.engine = ServerConn::new(small.limits(conn.cfg.exchange.limits));
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let cx = Context::from_waker(Waker::noop());
    conn.input = client.output().to_vec().into();
    client.consume_output(client.output().len()).unwrap();
    digest(&mut conn, &mut link);
    client.feed(conn.engine.output());
    while client.poll().unwrap().is_some() {}
    conn.engine
        .consume_output(conn.engine.output().len())
        .unwrap();
    let stream = client
        .send_request(&parts(Method::POST), AfterHeaders::More)
        .unwrap();
    conn.input = client.output().to_vec().into();
    client.consume_output(client.output().len()).unwrap();
    digest(&mut conn, &mut link);
    // That of the handler is another one, which reads nothing.
    let mut body = Incoming(Arc::clone(&conn.streams[&stream].request.mail));
    let whole = client.connection_send_window();
    let mut send = |conn: &mut Conn<'_>| {
        let offer = straumr_http_core::h2::conn::DataOffer::More(&[0; 30_000]);
        let sent = client.send_data(stream, offer);
        assert_eq!(sent.map(SendProgress::accepted), Ok(30_000));
        conn.input = client.output().to_vec().into();
        client.consume_output(client.output().len()).unwrap();
        digest(conn, &mut link);
        conn.hear(&cx);
        let said = conn.engine.output().to_vec();
        conn.engine.consume_output(said.len()).unwrap();
        client.feed(&said);
        while client.poll().unwrap().is_some() {}
        client.connection_send_window()
    };
    assert_eq!(send(&mut conn), whole - 30_000);
    body.park(true);
    for _ in 0..2 {
        assert!(body.0.look().parked);
    }
    body.0.call();
    conn.hear(&cx);
    // It rings for something else, and is still left alone.
    body.0.call();
    conn.hear(&cx);
    assert_eq!(send(&mut conn), whole);
    body.park(false);
    for _ in 0..2 {
        assert!(!body.0.look().parked);
    }
    body.0.call();
    conn.hear(&cx);
    body.0.call();
    conn.hear(&cx);
    // That came behind the others, and holds the window again.
    assert_eq!(send(&mut conn), whole - 30_000);
}

/// The client leaves one request for another in the same bytes. The work on the first goes on
/// and has the only place, so there is none for the second until that is done.
#[test]
fn work_that_goes_on_has_its_place_as_soon_as_its_stream_is_gone() {
    let (go, gate) = async_channel::bounded::<()>(1);
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(move |_| {
            let gate = gate.clone();
            async move {
                let _open = gate.recv().await;
                Response::new(FinalStatus::OK)
            }
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.on_disconnect = OnDisconnect::Ignore;
    let mut conn = conn(&app, cfg, &info, &threads, hand::now());
    conn.engine = ServerConn::new(
        Http2::default()
            .try_max_concurrent_streams(1)
            .unwrap()
            .limits(conn.cfg.exchange.limits),
    );
    let mut link = Script::open();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let first = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    link.give(said(&mut client));
    assert!(run(&mut conn, &mut link).is_pending());
    client.reset(first, ErrorCode::CANCEL);
    let ask = |client: &mut ClientConn, link: &mut Script| {
        let stream = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        link.give(said(client));
        stream
    };
    let second = ask(&mut client, &mut link);
    assert!(run(&mut conn, &mut link).is_pending());
    assert!(conn.streams.is_empty() && conn.outlived.has_work());
    let refused = (second.value(), Err(ErrorCode::REFUSED_STREAM));
    assert_eq!(read(&mut client, &link.wrote), [refused]);
    // That alone keeps the connection from being idle.
    assert!(conn.idle.is_none());

    go.try_send(()).unwrap();
    assert!(run(&mut conn, &mut link).is_pending());
    assert!(!conn.has_requests() && conn.idle.is_some());
    let last = ask(&mut client, &mut link);
    assert!(run(&mut conn, &mut link).is_pending());
    assert_eq!(conn.streams.keys().collect::<Vec<_>>(), [&last]);
}

/// Work can hold the bodies of other requests too. So all of them hear why the connection ends
/// before any work is dropped, with its stream or without.
#[test]
fn every_body_hears_of_the_end_before_any_work_goes() {
    struct Witness {
        mails: Arc<std::sync::OnceLock<Vec<Arc<Mail>>>>,
        told: std::sync::mpsc::Sender<Vec<bool>>,
    }
    impl Drop for Witness {
        fn drop(&mut self) {
            let mails = self.mails.get().unwrap().iter();
            let heard = mails.map(|mail| mail.state.failure().is_some());
            self.told.send(heard.collect()).unwrap();
        }
    }
    for over in [Some(Cancelled::Forced), None] {
        let mails = Arc::<std::sync::OnceLock<Vec<Arc<Mail>>>>::default();
        let (told, seen) = std::sync::mpsc::channel();
        let mut app = App::default();
        let given = Arc::clone(&mails);
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(9),
            crate::web::Handler::future(move |unread| {
                let witness = Witness {
                    mails: Arc::clone(&given),
                    told: told.clone(),
                };
                async move {
                    let _witness = witness;
                    std::future::pending::<()>().await;
                    drop(unread);
                    Response::new(FinalStatus::OK)
                }
            }),
        );
        let (info, threads) = (ContextInfo::default(), Threads::shared());
        let mut cfg = clocked();
        cfg.on_disconnect = OnDisconnect::Ignore;
        let mut conn = conn(&app, cfg, &info, &threads, hand::now());
        let mut link = crate::streaming::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let posts = [(); 2].map(|()| {
            let stream = client
                .send_request(&parts(Method::POST), AfterHeaders::More)
                .unwrap();
            let all = straumr_http_core::h2::conn::DataOffer::End(b"part");
            client.send_data(stream, all).unwrap();
            stream
        });
        answer(&mut conn, &mut link, &said(&mut client));
        client.reset(posts[0], ErrorCode::CANCEL);
        answer(&mut conn, &mut link, &said(&mut client));
        let known = conn.streams.values().map(|stream| &stream.request);
        let known = known.chain(conn.outlived.requests());
        let both: Vec<_> = known.map(|known| Arc::clone(&known.mail)).collect();
        assert_eq!((conn.streams.len(), both.len()), (1, 2));
        assert!(both.iter().all(|mail| mail.state.failure().is_none()));
        assert!(mails.set(both).is_ok());
        if let Some(over) = over {
            conn.clear(over);
            assert!(!conn.has_requests());
        }
        drop(conn);
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), [[true; 2]; 2]);
    }
}

#[cfg(test)]
use crate::web::App;
