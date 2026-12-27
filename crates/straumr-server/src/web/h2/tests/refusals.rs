use super::*;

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
    digest(&mut conn, &mut crate::web::drive::memory_link());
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

fn low_list_limit() -> ServerConn {
    ServerConn::new(
        crate::h2::conn::Config::default()
            .try_max_header_list_size(64)
            .unwrap(),
    )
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
    assert!(matches!(conn.settle(&mut link), Turn::Wait(_)));
    conn.drain();
    conn.write(&mut link, &mut cx).unwrap();
    assert!(matches!(conn.settle(&mut link), Turn::Wait(_)));
    let end = Deadline::after(now, cfg.transport.write_timeout);
    assert_eq!(conn.farewell, Some(end));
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
            assert!(matches!(conn.settle(&mut link), Turn::Wait(_)));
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
impl crate::web::drive::Runs for Taken {
    type Inline = std::convert::Infallible;
}
impl Wire for Taken {
    type Handoff = std::convert::Infallible;
    fn takes(&self, upgrade: crate::web::Upgrade) -> Result<Self::Handoff, crate::web::Upgrade> {
        Err(upgrade)
    }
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
impl Stay for Taken {
    fn alive(&self) -> Result<(), Cancelled> {
        Ok(())
    }
    fn phase(&mut self, _: Phase) {}
    fn poll_wait(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<()> {
        Poll::Pending
    }
    fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
impl Link for Taken {
    type Wire = Self;
    type Left = Self;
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
    fn poll_evicted(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
    fn release(self) -> Self {
        self
    }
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
            digest(&mut conn, &mut crate::web::drive::memory_link());
        } else {
            digest(&mut conn, &mut Taken);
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
