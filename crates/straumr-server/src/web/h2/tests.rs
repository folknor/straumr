use super::*;
use crate::clock::{hand, system};
use crate::{BodyLimit, FinalStatus, Method, Response, h2::conn::ClientConn, web::body::Feed};
use futures_lite::future::block_on;
use straumr_http_core::{
    Authority, OriginForm,
    h2::{
        conn::{RequestMarks, RequestParts, Scheme},
        frame::{self, Frame, SettingId},
    },
};

/// Only a wait for the peer counts, and a block starts it again.
#[test]
fn a_stall_counts_the_wait_alone_and_until_the_next_block() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let budget = Duration::from_millis(100);
    let mut stall = Stall::default();
    assert_eq!(stall.end(budget), Deadline::NEVER);
    stall.watch(true, at(0));
    assert_eq!(stall.end(budget), Deadline::at(at(100)));
    // Less than a block changes nothing.
    stall.moved(BLOCK - 1);
    stall.watch(true, at(10));
    assert_eq!(stall.end(budget), Deadline::at(at(100)));
    // The application is what holds it up, and that time is not the peer's.
    stall.watch(false, at(40));
    assert_eq!(stall.end(budget), Deadline::NEVER);
    stall.watch(true, at(1000));
    assert_eq!(stall.end(budget), Deadline::at(at(1060)));
    stall.moved(1);
    stall.watch(true, at(1050));
    assert_eq!(stall.end(budget), Deadline::at(at(1150)));
    assert_eq!(stall.end(Duration::MAX), Deadline::NEVER);
}

/// It comes out in order and in full however the parts and the reads fall, and
/// every byte is told as taken once.
#[test]
fn a_body_is_read_in_other_parts_than_it_comes() {
    let clock = system();
    let framing = BodyFraming::Length(1 << 20);
    let state = Arc::new(UploadState::duplex(framing, Deadline::NEVER, &clock));
    let mail = Mail::new(1, Arc::default(), state, Arc::clone(&clock), Duration::MAX);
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
            && let Poll::Ready(n) = body.poll_feed(&mut cx, &mut out[..reads], false)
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
        let Poll::Ready(n) = body.poll_feed(&mut cx, &mut out, false) else {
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
    let framing = BodyFraming::Length(100);
    let mut cx = Context::from_waker(Waker::noop());
    for over in [false, true] {
        let state = Arc::new(UploadState::duplex(framing, Deadline::NEVER, &clock));
        let mail = Mail::new(1, Arc::default(), state, Arc::clone(&clock), Duration::MAX);
        let mut body = Incoming(Arc::clone(&mail));
        let mut out = [0; 10];
        assert!(body.poll_feed(&mut cx, &mut out, false).is_pending());
        assert!(mail.look().wanted);
        // Also if the buffer still has what was read, and nothing else.
        assert!(mail.deliver(&[0; 10], false));
        assert!(body.poll_feed(&mut cx, &mut out, false).is_ready());
        assert!(!mail.look().wanted);
        assert!(body.poll_feed(&mut cx, &mut out, false).is_pending());
        assert!(mail.look().wanted);
        assert!(mail.deliver(&[1; 50], false));
        assert!(body.poll_feed(&mut cx, &mut out, false).is_ready());
        // The ten that were read stay in front.
        assert!(mail.deliver(&[2; 50], false));
        if over {
            mail.over();
            let read = body.poll_feed(&mut cx, &mut out, false);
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

/// The preface is refused as before unless the application vouches for it.
#[test]
fn an_exchange_in_memory_speaks_what_the_input_does() {
    let mut app = App::default();
    app.route(Method::GET, "/a", BodyLimit(0), |req| async move {
        let host = req.head.view().header("host").unwrap().to_vec();
        Response::new(FinalStatus::OK).body(host)
    });
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let mut ask = |path: &str| {
        let parts = RequestParts {
            method: Method::GET,
            scheme: Scheme::Http,
            authority: Authority::parse("example.com").unwrap(),
            path: OriginForm::parse(path),
            fields: &[],
            marks: RequestMarks::default(),
        };
        client.send_request(&parts, true).unwrap()
    };
    let streams = [ask("/a"), ask("/b")];
    let input = client.output().to_vec();
    client.consume_output(input.len());

    let refused = block_on(app.exchange(&input, Config::default())).unwrap();
    assert!(refused.starts_with(b"HTTP/1.1 505 "), "{refused:?}");

    let http2 = Http2::default().with_prior_knowledge(true);
    // All of the input is there at once, and its end is nobody's departure.
    let config = Config {
        http2: Some(http2),
        on_disconnect: OnDisconnect::EndRequest,
        ..Config::default()
    };
    let mut output = &block_on(app.exchange(&input, config)).unwrap()[..];
    let (mut statuses, mut body) = (Vec::new(), Vec::new());
    while !output.is_empty() {
        let taken = client.feed(output);
        output = &output[taken..];
        while let Some(event) = client.poll().unwrap() {
            match event {
                Event::Response { stream, status, .. } => {
                    statuses.push((stream, status.status.as_u16()));
                }
                Event::Data { stream, data, .. } if stream == streams[0] => {
                    body.extend_from_slice(data);
                }
                _ => {}
            }
        }
    }
    statuses.sort_unstable_by_key(|(stream, _)| stream.value());
    assert_eq!(statuses, [(streams[0], 200), (streams[1], 404)]);
    assert_eq!(body, b"example.com");
}

/// A connection can reject the upload between Body's open check and the
/// feed registering its reader. The wake has already happened in that case.
#[test]
fn a_failed_upload_cannot_park_a_new_reader() {
    let clock = system();
    let state = Arc::new(UploadState::duplex(
        BodyFraming::Chunked,
        Deadline::NEVER,
        &clock,
    ));
    let mail = Mail::new(1, Arc::default(), state, Arc::clone(&clock), Duration::MAX);
    let mut body = Incoming(Arc::clone(&mail));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(mail.state.open(true).unwrap());
    let error = BodyError::from(crate::BodyLimit(1).exceeded());
    let _told = mail.state.fail(error);
    mail.stir();
    assert!(matches!(
        body.poll_feed(&mut cx, &mut [0], false),
        Poll::Ready(Err(BodyError::OverLimit(over))) if over.limit() == crate::LimitKind::Body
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
            Deadline::NEVER,
            &clock,
        ));
        let mail = Mail::new(1, Arc::default(), state, Arc::clone(&clock), pace);
        let mut body = Incoming(Arc::clone(&mail));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(body.poll_feed(&mut cx, &mut [0], false).is_pending());
        if answered {
            assert!(mail.state.answer().is_none());
        }
        hand::pass(Duration::from_secs(delay));
        mail.tick(hand::now());
        mail.deliver(&[1; BLOCK], true);
        let read = body.poll_feed(&mut cx, &mut [0], false);
        if answered || delay < 2 {
            assert!(matches!(read, Poll::Ready(Ok(1))));
        } else {
            assert!(matches!(
                read,
                Poll::Ready(Err(BodyError::Timeout(crate::UploadLimit::Progress)))
            ));
        }
    }
}

#[test]
fn a_write_across_a_block_boundary_counts_towards_the_next_block() {
    let start = Instant::now();
    let budget = Duration::from_secs(1);
    let mut stall = Stall::default();
    stall.moved(BLOCK - 1);
    stall.moved(BLOCK);
    stall.watch(true, start);
    stall.moved(1);
    assert_eq!(stall.end(budget), Deadline::NEVER);
}

/// Five readers can consume the whole shared window without any of them
/// reading a full block. They may keep their bodies while awaiting other work.
#[test]
fn short_reads_return_shared_credit_without_another_poll() {
    let bell = Arc::new(Bell::default());
    let mut cx = Context::from_waker(Waker::noop());
    let mut bodies = Vec::new();
    let mut buf = vec![0; 65_535 / 5];
    for number in [1, 3, 5, 7, 9] {
        let clock = system();
        let state = Arc::new(UploadState::duplex(
            BodyFraming::Chunked,
            Deadline::NEVER,
            &clock,
        ));
        let mail = Mail::new(
            number,
            Arc::clone(&bell),
            state,
            Arc::clone(&clock),
            Duration::MAX,
        );
        assert!(mail.deliver(&buf, false));
        let mut body = Incoming(mail);
        assert!(
            matches!(body.poll_feed(&mut cx, &mut buf, false), Poll::Ready(Ok(n)) if n == buf.len())
        );
        bodies.push(body);
    }
    assert_eq!(bell.answer(&cx), [1, 3, 5, 7, 9]);
    let taken: usize = bodies.iter().map(|body| body.0.look().taken).sum();
    assert_eq!(taken, 65_535);
}

#[test]
fn a_partial_head_has_its_own_deadline_across_other_replies() {
    let app = App::default();
    let info = ContextInfo::default();
    let threads = Threads::shared();
    let cfg = Config {
        idle_buffer_timeout: Duration::MAX,
        ..Config::default()
    };
    let since = Instant::now();
    let mut conn = Conn::new(Start {
        app: &app,
        cfg: cfg.clone(),
        http2: Http2::default(),
        info: &info,
        whose: Whose::default(),
        threads: &threads,
        input: Vec::new(),
        since,
    });
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let parts = RequestParts {
        method: Method::GET,
        scheme: Scheme::Http,
        authority: Authority::parse("example.com").unwrap(),
        path: OriginForm::parse("/"),
        fields: &[],
        marks: RequestMarks::default(),
    };
    client.send_request(&parts, true).unwrap();
    let mut begin_next = |conn: &mut Conn<'_>| {
        client.send_request(&parts, true).unwrap();
        let n = client.output().len() - 1;
        conn.input.extend_from_slice(&client.output()[..n]);
        client.consume_output(n);
    };
    begin_next(&mut conn);
    conn.digest(&mut link).unwrap();
    let deadline = |start| Some(Deadline::after(start, cfg.exchange.head_timeouts.head));
    assert_eq!(conn.heads(&mut link, since), deadline(since));

    // Finish the first reply while the second head is still incomplete.
    assert!(conn.hear(&Context::from_waker(Waker::noop())));
    assert!(conn.fill());
    conn.written = conn.engine.output_end();
    conn.engine.consume_output(conn.engine.output().len());
    let later = since + Duration::from_secs(1);
    assert_eq!(conn.heads(&mut link, later), deadline(since));

    // In one read finish the second head and begin the third.
    begin_next(&mut conn);
    conn.digest(&mut link).unwrap();
    assert_eq!(conn.heads(&mut link, later), deadline(later));
}

#[test]
fn a_431_also_needs_confirmation() {
    let app = App::default();
    let info = ContextInfo::default();
    let threads = Threads::shared();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let parts = RequestParts {
        method: Method::GET,
        scheme: Scheme::Http,
        authority: Authority::parse("example.com").unwrap(),
        path: OriginForm::parse("/"),
        fields: &[],
        marks: RequestMarks::default(),
    };
    client.send_request(&parts, true).unwrap();
    let mut conn = Conn::new(Start {
        app: &app,
        cfg: Config::default(),
        http2: Http2::default().try_max_header_list_size(64).unwrap(),
        info: &info,
        whose: Whose::default(),
        threads: &threads,
        input: client.output().to_vec(),
        since: Instant::now(),
    });
    conn.digest(&mut crate::web::drive::memory_link()).unwrap();
    assert!(conn.fill());
    assert_eq!(
        client.feed(conn.engine.output()),
        conn.engine.output().len()
    );
    let mut reply = None;
    while let Some(event) = client.poll().unwrap() {
        if let Event::Response { status, .. } = event {
            reply = Some(status.status.as_u16());
        }
    }
    assert_eq!(reply, Some(431));
    assert!(!conn.confirmed());
    assert_eq!(conn.owed, conn.engine.output_end());
}

fn conn<'a>(
    app: &'a App,
    cfg: Config,
    info: &'a ContextInfo,
    threads: &'a Threads,
    since: Instant,
) -> Conn<'a> {
    Conn::new(Start {
        app,
        cfg,
        http2: Http2::default(),
        info,
        whose: Whose::default(),
        threads,
        input: Vec::new(),
        since,
    })
}
fn parts(method: Method) -> RequestParts<'static> {
    RequestParts {
        method,
        scheme: Scheme::Http,
        authority: Authority::parse("example.com").unwrap(),
        path: OriginForm::parse("/"),
        fields: &[],
        marks: RequestMarks::default(),
    }
}

/// Nobody can read it any more, whoever still keeps it.
#[test]
fn a_body_that_has_failed_holds_no_shared_credit() {
    let clock = system();
    let state = Arc::new(UploadState::duplex(
        BodyFraming::Chunked,
        Deadline::NEVER,
        &clock,
    ));
    let mail = Mail::new(1, Arc::default(), state, Arc::clone(&clock), Duration::MAX);
    let _kept = Incoming(Arc::clone(&mail));
    assert!(mail.deliver(&[0; 10], false));
    let error = BodyError::from(crate::BodyLimit(1).exceeded());
    let _told = mail.state.fail(error);
    mail.stir();
    assert_eq!(mail.look().dropped, 10);
    assert!(!mail.deliver(&[0; 5], false));
    assert_eq!(mail.look().dropped, 0);
}

/// Trailers that are refused have been received as well.
#[test]
fn refused_trailers_leave_the_next_head_its_time() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let cfg = Config::default();
    let since = Instant::now();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, since);
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let stream = client.send_request(&parts(Method::POST), false).unwrap();
    let mut wire = client.output().to_vec();
    client.consume_output(wire.len());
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
    conn.input = wire;
    conn.digest(&mut link).unwrap();
    let deadline = |start| Some(Deadline::after(start, cfg.exchange.head_timeouts.head));
    assert_eq!(conn.heads(&mut link, since), deadline(since));

    client.send_request(&parts(Method::GET), true).unwrap();
    let next = client.output();
    conn.input = vec![last];
    conn.input.extend_from_slice(&next[..next.len() - 1]);
    conn.digest(&mut link).unwrap();
    assert!(conn.streams.values().all(|stream| !stream.open));
    let later = since + Duration::from_secs(1);
    assert_eq!(conn.heads(&mut link, later), deadline(later));
}

/// Trailers for a request that was given up are received without any event.
#[test]
fn late_trailers_of_a_reset_request_leave_the_next_head_its_time() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let cfg = Config::default();
    let since = Instant::now();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, since);
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let stream = client.send_request(&parts(Method::POST), false).unwrap();
    conn.input = client.output().to_vec();
    client.consume_output(usize::MAX);
    conn.digest(&mut link).unwrap();
    conn.engine.reset(stream, ErrorCode::CANCEL);

    client.send_trailers(stream, &[]).unwrap();
    client.send_request(&parts(Method::GET), true).unwrap();
    let wire = client.output();
    // Empty trailers are a frame header alone.
    let (begun, rest) = wire.split_at(8);
    conn.input = begun.to_vec();
    conn.digest(&mut link).unwrap();
    let deadline = |start| Some(Deadline::after(start, cfg.exchange.head_timeouts.head));
    assert_eq!(conn.heads(&mut link, since), deadline(since));

    let later = since + Duration::from_secs(1);
    // Still the same block.
    assert_eq!(conn.heads(&mut link, later), deadline(since));
    conn.input = rest[..rest.len() - 1].to_vec();
    conn.digest(&mut link).unwrap();
    assert!(conn.block().is_some());
    assert_eq!(conn.heads(&mut link, later), deadline(later));
}

/// Replies wait while the client has no window for the connection. That it
/// opens one for as long as no stream can use it, or for a byte, is no progress.
#[test]
fn a_window_opened_for_a_moment_does_not_renew_the_time() {
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Response::new(FinalStatus::OK).body(vec![7; 200_000])
    });
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg.transport.write_timeout = Duration::from_secs(10);
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(
        crate::h2::conn::Config::default()
            .try_stream_window(65_535)
            .unwrap()
            .try_connection_window(65_535)
            .unwrap(),
    );
    for _ in 0..2 {
        client.send_request(&parts(Method::GET), true).unwrap();
    }
    let mut step = |conn: &mut Conn<'_>, input: &[u8]| {
        let mut cx = Context::from_waker(Waker::noop());
        conn.input.extend_from_slice(input);
        loop {
            let mut moved = conn.hear(&cx);
            conn.digest(&mut link).unwrap();
            moved |= conn.fill();
            moved |= conn.write(&mut link, &mut cx).unwrap();
            if !moved {
                return conn.settle(&mut link, &mut cx);
            }
        }
    };
    let window = |size| {
        let mut wire = Vec::new();
        let settings = [(SettingId::INITIAL_WINDOW_SIZE, size)];
        frame::settings_frame(&settings, 16_384, &mut wire).unwrap();
        wire
    };
    assert!(matches!(step(&mut conn, client.output()), Turn::Wait));
    assert_eq!(conn.engine.connection_send_window(), 0);

    hand::pass(Duration::from_secs(6));
    let mut opened = window(0);
    let update = Frame::WindowUpdate {
        stream: StreamId::ZERO,
        increment: 1,
    };
    frame::encode(&update, 16_384, &mut opened).unwrap();
    assert!(matches!(step(&mut conn, &opened), Turn::Wait));
    assert_eq!(conn.engine.connection_send_window(), 1);
    assert!(matches!(step(&mut conn, &window(65_535)), Turn::Wait));
    assert_eq!(conn.engine.connection_send_window(), 0);

    hand::pass(Duration::from_secs(6));
    assert!(matches!(
        step(&mut conn, &[]),
        Turn::Over(Over { result: Err(_), .. })
    ));
}

/// The socket has no room, or every call on it is interrupted.
struct Stuck<L>(L, bool);
impl<L: Link> Stuck<L> {
    fn call<T>(&self) -> Poll<io::Result<T>> {
        if self.1 {
            Poll::Ready(Err(io::ErrorKind::Interrupted.into()))
        } else {
            Poll::Pending
        }
    }
}
impl<L: Link> Link for Stuck<L> {
    type Wire = L::Wire;
    fn wire(&mut self) -> &mut Self::Wire {
        self.0.wire()
    }
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        self.call()
    }
    fn poll_write(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.call()
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.call()
    }
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.0.poll_wait(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_stop(cx)
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_evicted(cx)
    }
    fn release(&mut self) {
        self.0.release();
    }
}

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
    assert!(matches!(conn.turn(full, &mut cx), Turn::Wait));

    let interrupted = &mut Stuck(crate::web::drive::memory_link(), true);
    assert!(matches!(conn.turn(interrupted, &mut cx), Turn::Again));
    // The same with nothing left but to flush.
    conn.engine.consume_output(usize::MAX);
    conn.flushed = false;
    assert!(matches!(conn.turn(interrupted, &mut cx), Turn::Again));
    assert!(!conn.flushed);
}

#[test]
fn h2_head_budget_includes_idle_time_without_a_separate_idle_timeout() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = Config::default();
    cfg.exchange.head_timeouts.idle = None;
    cfg.idle_buffer_timeout = Duration::MAX;
    let since = Instant::now();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, since);
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client.send_request(&parts(Method::GET), true).unwrap();
    conn.input = client.output().to_vec();
    client.consume_output(usize::MAX);
    conn.digest(&mut link).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    while conn.hear(&cx) {
        conn.fill();
    }
    conn.write(&mut link, &mut cx).unwrap();
    let deadline = Some(Deadline::after(since, cfg.exchange.head_timeouts.head));
    assert_eq!(conn.heads(&mut link, since), deadline);
    client.send_request(&parts(Method::GET), true).unwrap();
    conn.input = client.output()[..client.output().len() - 1].to_vec();
    conn.digest(&mut link).unwrap();
    assert_eq!(
        conn.heads(&mut link, since + Duration::from_secs(1)),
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
    client.send_request(&parts(Method::GET), true).unwrap();
    conn.input = client.output().to_vec();
    let last = conn.input.pop().unwrap();
    let mut link = Stuck(crate::web::drive::memory_link(), false);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        conn.poll(&mut cx, |c, cx| c.turn(&mut link, cx))
            .is_pending()
    );
    hand::pass(cfg.exchange.head_timeouts.head);
    conn.input.push(last);
    conn.turn(&mut link, &mut cx);
    assert!(!conn.served);
    assert!(conn.last.is_some());
}

#[test]
fn h2_head_budget_ends_when_the_peer_finishes_sending() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let since = Instant::now();
    for eof in [false, true] {
        let mut conn = conn(&app, Config::default(), &info, &threads, since);
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        if eof {
            // A truncated second head is reported at EOF. The first reply
            // can still be in progress when the old head timer would fire.
            client.send_request(&parts(Method::GET), true).unwrap();
            client.send_request(&parts(Method::GET), true).unwrap();
        } else {
            client.shutdown();
        }
        conn.input = client.output().to_vec();
        if eof {
            conn.input.pop().unwrap();
        }
        let mut link = crate::web::drive::memory_link();
        conn.digest(&mut link).unwrap();
        if eof {
            assert!(conn.block().is_some());
            conn.end_of_input();
        }
        assert_eq!(conn.heads(&mut link, since), Some(Deadline::NEVER));
    }
}

/// The client sends nothing more, and stays. With what was written.
struct Quiet<L>(L, Vec<u8>);
impl<L: Link> Link for Quiet<L> {
    type Wire = L::Wire;
    fn wire(&mut self) -> &mut Self::Wire {
        self.0.wire()
    }
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.1.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_flush(cx)
    }
    fn poll_wait(&mut self, _: &mut Context<'_>, end: Deadline) -> Poll<()> {
        if end.passed(hand::now()) {
            return Poll::Ready(());
        }
        Poll::Pending
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_stop(cx)
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_evicted(cx)
    }
    fn release(&mut self) {
        self.0.release();
    }
}

/// Writes are accepted into a transport buffer but have not reached the socket.
struct Buffered<L>(L);
impl<L: Link> Link for Buffered<L> {
    type Wire = L::Wire;
    fn wire(&mut self) -> &mut Self::Wire {
        self.0.wire()
    }
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.0.poll_wait(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_stop(cx)
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_evicted(cx)
    }
    fn release(&mut self) {
        self.0.release();
    }
}

#[test]
fn h2_reply_remains_busy_until_flushed() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cx = Context::from_waker(Waker::noop());
    for oversized in [false, true] {
        let mut cfg = Config::default();
        cfg.transport.write_timeout = Duration::ZERO;
        let mut conn = conn(&app, cfg.clone(), &info, &threads, Instant::now());
        if oversized {
            conn.engine = ServerConn::new(
                crate::h2::conn::Config::default()
                    .try_max_header_list_size(64)
                    .unwrap(),
            );
        }
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client.send_request(&parts(Method::GET), true).unwrap();
        conn.input = client.output().to_vec();
        let mut link = Buffered(crate::web::drive::memory_link());
        conn.digest(&mut link).unwrap();
        conn.fill();
        while conn.hear(&cx) {
            conn.fill();
        }
        assert!(conn.owed > 0);
        assert_eq!(conn.phase(), Phase::Response);
        conn.write(&mut link, &mut cx).unwrap();
        assert!(conn.engine.output().is_empty());
        assert!(!conn.flushed);
        conn.heads(&mut link, Instant::now()).unwrap();
        assert!(conn.idle.is_none());
        let Turn::Over(Over {
            result: Err(failed),
            ..
        }) = conn.settle(&mut link, &mut cx)
        else {
            panic!("expected a write timeout");
        };
        assert_eq!(failed.phase, Some(Phase::Response));
        assert_eq!(failed.cause, crate::FailureCause::Timeout);
    }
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
    conn.digest(&mut link).unwrap();
    conn.drain();
    conn.write(&mut link, &mut cx).unwrap();
    assert!(matches!(conn.settle(&mut link, &mut cx), Turn::Wait));
    assert!(conn.farewell.is_some());

    // The client sends a PING of its own. Its ACK cannot be written.
    client.consume_output(usize::MAX);
    assert_eq!(client.ping(), Probe::Queued);
    conn.input = client.output().to_vec();
    let mut stuck = Stuck(link, false);
    assert!(
        conn.poll(&mut cx, |c, cx| c.turn(&mut stuck, cx))
            .is_pending()
    );
    assert!(!conn.engine.output().is_empty());
    hand::pass(cfg.transport.linger_timeout);
    assert!(matches!(
        conn.poll(&mut cx, |c, cx| c.turn(&mut stuck, cx)),
        Poll::Ready(Over { result: Ok(()), .. })
    ));
}

fn clocked() -> Config {
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg
}
fn later(time: Duration) -> Instant {
    hand::pass(time);
    hand::now()
}
/// Take `input`, and answer all there is of it.
fn answer(conn: &mut Conn<'_>, link: &mut impl Link, input: &[u8]) {
    let mut cx = Context::from_waker(Waker::noop());
    conn.input = input.to_vec();
    conn.digest(link).unwrap();
    conn.fill();
    while conn.hear(&cx) {
        conn.fill();
    }
    conn.write(link, &mut cx).unwrap();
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
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    for _ in 0..2 {
        client.send_request(&parts(Method::GET), true).unwrap();
    }
    let wire = client.output();
    answer(&mut conn, &mut link, &wire[..wire.len() - 1]);
    assert!(conn.owed > 0 && conn.idle.is_none());

    let now = later(cfg.exchange.head_timeouts.head);
    conn.head_timeout(now);
    assert!(conn.last.is_none());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(conn.settle(&mut link, &mut cx), Turn::Wait));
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
    let pending = conn.poll(&mut cx, |c, cx| c.turn(&mut stuck, cx));
    assert!(pending.is_pending());
    later(cfg.transport.linger_timeout);
    assert!(matches!(
        conn.poll(&mut cx, |c, cx| c.turn(&mut stuck, cx)),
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

/// It is no departure of the client's, and both sides see which error it was.
#[cfg(feature = "tls")]
#[test]
fn h2_a_reader_hears_of_a_failure_of_tls() {
    use straumr_tls::tls;
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client.send_request(&parts(Method::POST), false).unwrap();
    conn.input = client.output().to_vec();
    conn.digest(&mut link).unwrap();
    let mail = Arc::clone(&conn.streams.values().next().unwrap().mail);
    let forged = Failed::wire(io::Error::other(tls::Error::BadRecordMac));
    let over = conn.cut_off(&mut link, forged);
    let failed = over.result.unwrap_err();
    let class = straumr_diagnostics::TlsFailure::RecordAuthentication;
    assert_eq!(failed.cause, crate::FailureCause::Tls(class));
    let Some(BodyError::Io(lost)) = mail.state.failure() else {
        panic!("{:?}", mail.state.failure());
    };
    for error in [&failed.error, &**lost] {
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
        let mut link = crate::web::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let stream = client.send_request(&parts(Method::POST), false).unwrap();
        client.send_data(stream, b"part", whole).unwrap();
        if cancelled {
            client.reset(stream, ErrorCode::CANCEL);
        }
        conn.input = client.output().to_vec();
        conn.digest(&mut link).unwrap();
        let mail = Arc::clone(&conn.streams.values().next().unwrap().mail);
        assert_eq!(mail.is_over(), cancelled);
        assert!(mail.state.failure().is_none());
        // The driver is dropped in the middle.
        drop(conn);
        let reason = match mail.state.failure() {
            Some(BodyError::Io(error)) => crate::time::cancelled(error),
            None => None,
            other => panic!("{other:?}"),
        };
        assert_eq!(reason, Some(Cancelled::Forced));
    }
}

/// An upload that has come in whole outlives its stream, but not without limit.
#[test]
fn h2_what_is_left_of_a_whole_upload_stays_if_there_is_room() {
    let clock = system();
    let lost = BodyError::Io(Arc::new(io::ErrorKind::ConnectionReset.into()));
    let mut cx = Context::from_waker(Waker::noop());
    // What there is room for, what is read before, and whether the rest is lost.
    for (room, before, gone) in [
        (None, 0, false),
        (Some(100), 0, false),
        (Some(99), 0, true),
        (Some(99), 1, false),
        (Some(0), 100, false),
    ] {
        let framing = BodyFraming::Length(100);
        let state = Arc::new(UploadState::duplex(framing, Deadline::NEVER, &clock));
        let mail = Mail::new(
            1,
            Arc::default(),
            Arc::clone(&state),
            Arc::clone(&clock),
            Duration::MAX,
        );
        let mut body = Incoming(Arc::clone(&mail));
        let mut out = [0; 200];
        let data: Vec<u8> = (0..100).collect();
        assert!(mail.deliver(&data, true));
        if before > 0 {
            assert!(
                body.poll_feed(&mut cx, &mut out[..before], false)
                    .is_ready()
            );
        }
        mail.leave(room, &lost);
        assert!(mail.is_over());
        assert_eq!(mail.held(), if gone { 0 } else { 100 - before });
        // Nobody has asked for the rest yet.
        assert!(state.failure().is_none() && !state.closed());
        for rest in [&data[before..], &[]] {
            let read = body.poll_feed(&mut cx, &mut out, false);
            if gone {
                assert!(matches!(read, Poll::Ready(Err(BodyError::Io(_)))));
            } else {
                assert!(matches!(read, Poll::Ready(Ok(n)) if out[..n] == *rest));
            }
        }
        assert_eq!(state.failure().is_some(), gone);
        // Unlike this, which ends the body with the work.
        mail.over();
        let read = body.poll_feed(&mut cx, &mut out, false);
        assert!(matches!(read, Poll::Ready(Err(BodyError::Unavailable))));
    }
}

/// The reply comes after the time for a head is up, which stays unfinished.
#[test]
fn h2_a_late_head_lets_an_open_request_finish() {
    for stays in [false, true] {
        let (answer, answers) = async_channel::bounded::<()>(1);
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), move |_| {
            let answers = answers.clone();
            async move {
                answers.recv().await.unwrap();
                Response::new(FinalStatus::OK)
            }
        });
        let (info, threads) = (ContextInfo::default(), Threads::shared());
        let cfg = clocked();
        let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
        let mut cx = Context::from_waker(Waker::noop());
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let first = client.send_request(&parts(Method::GET), true).unwrap();
        let late = client.send_request(&parts(Method::GET), true).unwrap();
        let mut input = client.output().to_vec();
        client.consume_output(usize::MAX);
        let last = input.pop().unwrap();
        conn.input = input;
        let mut link = Quiet(crate::web::drive::memory_link(), Vec::new());
        let mut turn = |conn: &mut Conn<'_>| conn.poll(&mut cx, |c, cx| c.turn(&mut link, cx));
        assert!(turn(&mut conn).is_pending());

        later(cfg.exchange.head_timeouts.head);
        assert!(turn(&mut conn).is_pending());
        assert!(conn.draining && conn.last.is_none() && conn.farewell.is_none());
        // Nothing more has a time while the request is open.
        later(cfg.exchange.head_timeouts.head * 2);
        if !stays {
            conn.input.push(last);
        }
        assert!(turn(&mut conn).is_pending());
        assert!(conn.farewell.is_none());
        answer.try_send(()).unwrap();
        assert!(turn(&mut conn).is_pending());
        let end = Deadline::after(hand::now(), cfg.transport.linger_timeout);
        assert_eq!(conn.farewell, Some(end));
        assert!(conn.streams.is_empty());
        later(cfg.transport.linger_timeout);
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
                    Event::Reset {
                        stream,
                        unprocessed,
                        ..
                    } => {
                        assert!(stream == late && unprocessed);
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

fn low_list_limit() -> ServerConn {
    ServerConn::new(
        crate::h2::conn::Config::default()
            .try_max_header_list_size(64)
            .unwrap(),
    )
}
/// Everything that has been said, as the client reads it: the statuses and resets.
fn read(client: &mut ClientConn, mut wire: &[u8]) -> Vec<(u32, Result<u16, ErrorCode>)> {
    let mut seen = Vec::new();
    while !wire.is_empty() {
        wire = &wire[client.feed(wire)..];
        while let Some(event) = client.poll().unwrap() {
            match event {
                Event::Response { stream, status, .. } => {
                    seen.push((stream.value(), Ok(status.status.as_u16())));
                }
                Event::Reset {
                    stream,
                    cause: ResetCause::Peer(code),
                    ..
                } => seen.push((stream.value(), Err(code))),
                _ => {}
            }
        }
    }
    seen
}

/// The answer to an oversized request is a reply like any other.
#[test]
fn h2_a_431_before_a_stop_has_the_time_of_a_reply() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let cfg = clocked();
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    conn.engine = low_list_limit();
    let mut link = crate::web::drive::memory_link();
    let mut cx = Context::from_waker(Waker::noop());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client.send_request(&parts(Method::GET), true).unwrap();
    answer(&mut conn, &mut link, client.output());
    let now = hand::now();
    assert!(matches!(conn.settle(&mut link, &mut cx), Turn::Wait));
    conn.drain();
    conn.write(&mut link, &mut cx).unwrap();
    assert!(matches!(conn.settle(&mut link, &mut cx), Turn::Wait));
    let end = Deadline::after(now, cfg.transport.write_timeout);
    assert_eq!(conn.farewell, Some(end));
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
    let waits = conn.poll(&mut cx, |c, cx| c.turn(&mut link, cx));
    assert!(waits.is_pending() && conn.last.is_none());
    assert_eq!(read(&mut client, &link.1), []);
    let goaway = client.peer_goaway().unwrap();
    assert_eq!(goaway.code, ErrorCode::NO_ERROR);
    assert_eq!(goaway.last_stream, stream);
    // The ACK is in there.
    conn.input = client.output().to_vec();
    let over = conn.poll(&mut cx, |c, cx| c.turn(&mut link, cx));
    assert!(matches!(over, Poll::Ready(Over { result: Ok(()), .. })));
}

/// It is refused like any other then, and does not keep the server. What was wrong
/// with it is told all the same, once.
#[test]
fn h2_an_oversized_request_that_comes_late_is_refused() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    // The server stops, or serves one request on each connection.
    for keep_alive in [true, false] {
        let mut cfg = clocked();
        cfg.exchange.keep_alive = keep_alive;
        let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
        conn.engine = low_list_limit();
        let (tx, events) = std::sync::mpsc::sync_channel(4);
        let sink = crate::EventSink::new(tx);
        conn.whose.events = sink.weak();
        let mut link = Quiet(crate::web::drive::memory_link(), Vec::new());
        let mut cx = Context::from_waker(Waker::noop());
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        if keep_alive {
            conn.drain();
            conn.write(&mut link, &mut cx).unwrap();
            assert!(matches!(conn.settle(&mut link, &mut cx), Turn::Wait));
            let linger = Deadline::after(hand::now(), cfg.transport.linger_timeout);
            assert_eq!(conn.farewell, Some(linger));
            later(cfg.transport.linger_timeout / 2);
        } else {
            client.send_request(&parts(Method::GET), true).unwrap();
        }
        let before = conn.farewell;
        let late = client.send_request(&parts(Method::GET), true).unwrap();
        answer(&mut conn, &mut link, client.output());
        client.consume_output(usize::MAX);
        assert_eq!(conn.farewell, before);
        assert!(conn.streams.is_empty() && conn.draining);
        let refused = (late.value(), Err(ErrorCode::REFUSED_STREAM));
        let mut seen = read(&mut client, &link.1);
        // The refusal goes out at once.
        seen.sort_by_key(|(stream, _)| *stream);
        assert_eq!(seen.pop(), Some(refused));
        let first: &[_] = if keep_alive { &[] } else { &[(1, Ok(431))] };
        assert_eq!(seen, first);
        let told: Vec<_> = events.try_iter().collect();
        assert_eq!(told.len(), 1 + first.len(), "{told:?}");
        for event in told {
            let crate::ListenerEvent::Failure {
                phase: Phase::Head,
                error,
                ..
            } = event
            else {
                panic!("{event:?}");
            };
            let error = error.get_ref().unwrap().downcast_ref::<Http2Error>();
            let Some(Http2Error::Request(straumr_http_core::h2::conn::Rejection::OverLimit(over))) =
                error
            else {
                panic!("{error:?}");
            };
            assert_eq!(over.limit(), crate::LimitKind::HeaderListSize);
        }
    }
}

/// The place of the connection is somebody else's.
struct Taken;
impl Runs for Taken {}
impl Wire for Taken {
    fn cut(&self) -> Cut {
        Cut::Dropped
    }
    async fn read(&mut self, _: &mut [u8], _: Deadline) -> io::Result<usize> {
        Ok(0)
    }
    async fn write(&mut self, _: &[u8], _: Deadline) -> io::Result<()> {
        Ok(())
    }
    async fn close(&mut self, _: Goodbye) -> Result<(), Failed> {
        Ok(())
    }
    fn head(&mut self, _: bool) -> bool {
        false
    }
}
impl Link for Taken {
    type Wire = Self;
    fn wire(&mut self) -> &mut Self {
        self
    }
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_write(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
    fn poll_wait(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<()> {
        Poll::Pending
    }
    fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
    fn poll_evicted(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
    fn release(&mut self) {}
}

/// Without a place for its work the client is told to come back, and that is all
/// there is to tell. If the connection has lost its own, the request has failed.
#[test]
fn h2_an_oversized_request_without_a_place_is_refused() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for full in [true, false] {
        let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
        conn.engine = low_list_limit();
        let (tx, events) = std::sync::mpsc::sync_channel(4);
        let sink = crate::EventSink::new(tx);
        conn.whose.events = sink.weak();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let stream = client.send_request(&parts(Method::GET), true).unwrap();
        conn.input = client.output().to_vec();
        client.consume_output(usize::MAX);
        // Synchronous work that goes on for a request that is gone.
        let busy = Arc::new(AtomicUsize::new(1));
        if full {
            conn.max_streams = 1;
            conn.left.push(Arc::clone(&busy));
            conn.digest(&mut crate::web::drive::memory_link()).unwrap();
        } else {
            conn.digest(&mut Taken).unwrap();
        }
        assert!(conn.streams.is_empty() && !conn.fill());
        assert_eq!(conn.engine.open_streams(), 0);
        let refused = (stream.value(), Err(ErrorCode::REFUSED_STREAM));
        assert_eq!(read(&mut client, conn.engine.output()), [refused]);
        let told: Vec<_> = events.try_iter().collect();
        match &told[..] {
            [
                crate::ListenerEvent::Refused {
                    refusal: Refusal::Streams,
                    ..
                },
            ] => assert!(full),
            [
                crate::ListenerEvent::Failure {
                    phase: Phase::Head, ..
                },
            ] => assert!(!full),
            other => panic!("{other:?}"),
        }
        drop(busy);
    }
}

/// Whatever it was, the answer is right for it, and the connection goes on.
#[test]
fn h2_an_oversized_request_of_an_unknown_method_gets_a_head_alone() {
    let mut app = App::default();
    app.permissive_cors();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    conn.engine = ServerConn::new(
        crate::h2::conn::Config::default()
            .try_max_header_list_size(200)
            .unwrap(),
    );
    let mut link = Quiet(crate::web::drive::memory_link(), Vec::new());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let method = Method::from_bytes(&[b'M'; 200]).unwrap();
    client.send_request(&parts(method), true).unwrap();
    client.send_request(&parts(Method::GET), true).unwrap();
    answer(&mut conn, &mut link, client.output());
    client.consume_output(usize::MAX);
    let mut wire = &link.1[..];
    let mut seen = Vec::new();
    while !wire.is_empty() {
        wire = &wire[client.feed(wire)..];
        while let Some(event) = client.poll().unwrap() {
            if let Event::Response {
                status,
                fields,
                end_stream,
                ..
            } = event
            {
                seen.push(status.status.as_u16());
                assert!(fields.get("date").is_some());
                let open = fields.get("access-control-allow-origin");
                assert_eq!(open, Some(&b"*"[..]));
                if seen.len() == 1 {
                    assert!(end_stream);
                    assert_eq!(fields.get("content-length"), None);
                }
            }
        }
    }
    assert_eq!(seen, [431, 404]);
}

/// The client gives no window for the answer, and goes on with the upload. The
/// other requests need the room that this would take. It gets the answer as it
/// makes room for it, or leaves before that.
#[test]
fn h2_a_refused_upload_takes_no_room_while_the_answer_waits() {
    const ROOM: u32 = 128 * 1024;
    let mut app = App::default();
    app.permissive_cors();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let frame = |frame: &Frame<'_>| {
        let mut wire = Vec::new();
        frame::encode(frame, 16_384, &mut wire).unwrap();
        wire
    };
    for declared in [false, true] {
        for leaves in [false, true] {
            let mut cfg = clocked();
            cfg.exchange.limits = cfg.exchange.limits.with_max_body(BodyLimit(100_000));
            let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
            let shared = Http2::default().try_connection_window(ROOM).unwrap();
            conn.engine = ServerConn::new(shared.limits(cfg.exchange.limits));
            let (tx, events) = std::sync::mpsc::sync_channel(4);
            let sink = crate::EventSink::new(tx);
            conn.whose.events = sink.weak();
            let mut link = Quiet(crate::web::drive::memory_link(), Vec::new());
            let mut client = ClientConn::new(crate::h2::conn::Config::default());
            let mut wire = client.output().to_vec();
            client.consume_output(usize::MAX);
            // The client's own SETTINGS, with a window of nothing.
            let [high, low] = SettingId::INITIAL_WINDOW_SIZE.value().to_be_bytes();
            let at = wire
                .windows(4)
                .position(|w| w == [high, low, 0, 4])
                .unwrap();
            wire[at + 2..at + 6].fill(0);
            let big = vec![b'a'; 60_000];
            let field = if declared {
                HeaderField::new(b"content-length", b"200000")
            } else {
                HeaderField::new(b"x-big", &big)
            };
            let request = RequestParts {
                fields: &[field],
                ..parts(Method::POST)
            };
            let stream = client.send_request(&request, false).unwrap();
            wire.extend_from_slice(client.output());
            client.consume_output(usize::MAX);
            answer(&mut conn, &mut link, &wire);
            assert_eq!(conn.phase(), Phase::Response);
            assert_eq!(events.try_iter().count(), 1);

            // More than all of them have room for together.
            for _ in 0..12 {
                let data = Frame::Data {
                    stream,
                    end_stream: false,
                    data: &[0; 16_384],
                    padding: None,
                };
                answer(&mut conn, &mut link, &frame(&data));
                let known = conn.streams.values().next().unwrap();
                assert!(known.open && known.pending() > 0);
                assert_eq!(known.mail.held(), 0);
            }
            // The others have it back, and this one gets nothing to go on with.
            let mut given = 0;
            let mut out = &link.1[..];
            while !out.is_empty() {
                let frame::Decoded::Frame { frame, len } = frame::decode(out, 16_384).unwrap()
                else {
                    panic!("incomplete output");
                };
                if let Frame::WindowUpdate { stream, increment } = frame {
                    assert_eq!(stream, StreamId::ZERO);
                    given += increment;
                }
                out = &out[len..];
            }
            assert_eq!(given, ROOM - 65_535 + 12 * 16_384);

            let want = if declared { 413 } else { 431 };
            if leaves {
                let gone = Frame::RstStream {
                    stream,
                    code: ErrorCode::CANCEL,
                };
                answer(&mut conn, &mut link, &frame(&gone));
                assert_eq!(read(&mut client, &link.1), [(1, Ok(want))]);
            } else {
                for increment in [3, 1000] {
                    assert!(!conn.streams.is_empty());
                    let update = Frame::WindowUpdate { stream, increment };
                    answer(&mut conn, &mut link, &frame(&update));
                }
                let reset = (1, Err(ErrorCode::NO_ERROR));
                assert_eq!(read(&mut client, &link.1), [(1, Ok(want)), reset]);
            }
            assert!(conn.streams.is_empty());
            // That it has left is no failure of the upload.
            assert_eq!(events.try_iter().count(), usize::from(leaves));
        }
    }
}

#[test]
fn h2_an_idle_head_timeout_does_not_wait_for_room_for_goaway() {
    let mut app = App::default();
    let endless = |_| std::future::pending::<Response>();
    app.route(Method::GET, "/", BodyLimit(0), endless);
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.transport.write_timeout = Duration::MAX;
    // The work on a request that its client has cancelled may still go on.
    for works in [false, true] {
        let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
        let mut cx = Context::from_waker(Waker::noop());
        let mut link = crate::web::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let mut short = 0;
        if works {
            let stream = client.send_request(&parts(Method::GET), true).unwrap();
            client.reset(stream, ErrorCode::CANCEL);
            client.send_request(&parts(Method::GET), true).unwrap();
            short = 1;
        }
        let wire = client.output();
        answer(&mut conn, &mut link, &wire[..wire.len() - short]);
        assert!(conn.engine.output().is_empty());
        let mut stuck = Stuck(link, false);
        let waits = conn.poll(&mut cx, |c, cx| c.turn(&mut stuck, cx));
        assert!(waits.is_pending());
        assert_eq!(conn.idle.is_none(), works);

        later(cfg.exchange.head_timeouts.head);
        assert!(matches!(
            conn.poll(&mut cx, |c, cx| c.turn(&mut stuck, cx)),
            Poll::Ready(Over { result: Ok(()), .. })
        ));
        assert!(!conn.engine.output().is_empty());
    }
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
    conn.digest(&mut crate::web::drive::memory_link()).unwrap();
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

/// The setting is all it takes: the driver tells the engine the time, that of its clock.
#[test]
fn h2_an_adaptive_window_grows_with_an_upload() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for on in [false, true] {
        let mut conn = Conn::new(Start {
            app: &app,
            cfg: clocked(),
            http2: Http2::default()
                .try_stream_window(65_535)
                .unwrap()
                .adaptive_window(on),
            info: &info,
            whose: Whose::default(),
            threads: &threads,
            input: Vec::new(),
            since: hand::now(),
        });
        let mut link = crate::web::drive::memory_link();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let mut trade = |conn: &mut Conn<'_>, client: &mut ClientConn| {
            conn.input = client.output().to_vec();
            client.consume_output(usize::MAX);
            conn.digest(&mut link).unwrap();
            let said = conn.engine.output().to_vec();
            conn.engine.consume_output(said.len());
            assert_eq!(client.feed(&said), said.len());
            while client.poll().unwrap().is_some() {}
        };
        trade(&mut conn, &mut client);
        let stream = client.send_request(&parts(Method::POST), false).unwrap();
        let sent = client.send_data(stream, &[0; 50_000], false);
        assert_eq!(sent, Ok(50_000));
        trade(&mut conn, &mut client);
        hand::pass(Duration::from_millis(100));
        trade(&mut conn, &mut client);
        let window = if on { 100_000 } else { 65_535 };
        assert_eq!(client.stream_send_window(stream), window - 50_000);
    }
}

#[test]
fn listener_settings_preserve_dependent_engine_defaults() {
    let requests = crate::Limits::new().with_max_body(BodyLimit(123));
    let limits = Http2::default()
        .try_max_concurrent_streams(321)
        .unwrap()
        .try_max_header_list_size(100_000)
        .unwrap()
        .limits(requests);
    assert_eq!(limits.get_request_limits().max_body(), BodyLimit(123));
    assert_eq!(limits.get_max_header_block(), 100_000);
    assert_eq!(limits.get_max_unread_answers(), 3210);
    assert!(!limits.get_auto_release());
    assert!(!limits.get_connect_protocol());
    assert_eq!(limits.get_max_output(), 2 * OUTPUT);
}
