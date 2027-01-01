use super::*;

#[test]
fn a_431_also_needs_confirmation() {
    let app = App::default();
    let info = ContextInfo::default();
    let threads = Threads::shared();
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
    let mut conn = Conn::new(
        &crate::life::Life::default(),
        &Http2::default().try_max_header_list_size(64).unwrap(),
        Start {
            terms: Some(crate::streaming::quiet::Patience::terms(&Config::default())),
            app: &app,
            cfg: Config::default(),
            info: &info,
            threads: &threads,
            input: said(&mut client),
            since: straumr_base::time::Reading::system(),
        },
    );
    digest(&mut conn, &mut crate::streaming::drive::memory_link());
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
    assert_eq!(conn.engine.reply_end(), conn.engine.output_end());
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
    let mut link = crate::streaming::drive::memory_link();
    let mut cx = Context::from_waker(Waker::noop());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    answer(&mut conn, &mut link, client.output());
    let now = hand::now();
    assert!(matches!(settle(&mut conn, &mut link), Turn::Wait(_)));
    conn.drain();
    conn.write(&mut link, &mut cx).unwrap();
    assert!(matches!(settle(&mut conn, &mut link), Turn::Wait(_)));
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
        let mut link = Script::open();
        let mut cx = Context::from_waker(Waker::noop());
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        if keep_alive {
            conn.drain();
            conn.write(&mut link, &mut cx).unwrap();
            assert!(matches!(settle(&mut conn, &mut link), Turn::Wait(_)));
            let linger = Deadline::after(hand::now(), cfg.transport.linger_timeout);
            assert_eq!(conn.farewell, Some(linger));
            later(cfg.transport.linger_timeout.expect("finite test budget") / 2);
        } else {
            client
                .send_request(&parts(Method::GET), AfterHeaders::End)
                .unwrap();
        }
        let before = conn.farewell;
        let late = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        // Stop after writing the refusal. The next settle may itself
        // start the farewell timer on a single-request connection.
        answer(&mut conn, &mut link, client.output());
        client.consume_output(client.output().len()).unwrap();
        assert_eq!(conn.farewell, before);
        assert!(!conn.has_requests() && conn.draining);
        let refused = (late.value(), Err(ErrorCode::REFUSED_STREAM));
        let mut seen = read(&mut client, &link.wrote);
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

/// Without a place for its work the client is told to come back, and that is all
/// there is to tell. If the connection has lost its own, the request has failed.
#[test]
fn h2_an_oversized_request_without_a_place_is_refused() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    for (full, declared) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut cfg = clocked();
        cfg.exchange.limits = cfg.exchange.limits.with_max_body(BodyLimit(1));
        let mut conn = conn(&app, cfg, &info, &threads, hand::now());
        if !declared {
            conn.engine = low_list_limit();
        }
        let (tx, events) = std::sync::mpsc::sync_channel(4);
        let sink = crate::EventSink::new(tx);
        conn.whose.events = sink.weak();
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        let request = RequestParts {
            fields: &[HeaderField::new(b"content-length", b"2")],
            ..parts(Method::POST)
        };
        let stream = client.send_request(&request, AfterHeaders::More).unwrap();
        conn.input = client.output().to_vec().into();
        client.consume_output(client.output().len()).unwrap();
        // Synchronous work that goes on for a request that is gone.
        let busy = Arc::new(AtomicUsize::new(1));
        if full {
            let mut limits = Http2::default()
                .try_max_concurrent_streams(1)
                .unwrap()
                .limits(conn.cfg.exchange.limits);
            if !declared {
                limits = limits.try_max_header_list_size(64).unwrap();
            }
            conn.engine = ServerConn::new(limits);
            conn.outlived
                .leave(StreamId::new(3).unwrap(), Arc::clone(&busy));
            digest(&mut conn, &mut crate::streaming::drive::memory_link());
        } else {
            digest(
                &mut conn,
                &mut Script {
                    life: crate::life::Life::script(false, false),
                    ..Default::default()
                },
            );
        }
        assert!(!conn.has_requests() && !conn.fill());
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
    let mut link = Script::open();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let method = Method::from_bytes(&[b'M'; 200]).unwrap();
    client
        .send_request(&parts(method), AfterHeaders::End)
        .unwrap();
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    link.give(client.output());
    assert!(run(&mut conn, &mut link).is_pending());
    client.consume_output(client.output().len()).unwrap();
    let mut wire = &link.wrote[..];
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
            let mut link = Script::open();
            let mut client = ClientConn::new(crate::h2::conn::Config::default());
            let mut wire = client.output().to_vec();
            client.consume_output(client.output().len()).unwrap();
            // The client's own SETTINGS, with a window of nothing.
            let [high, low] = frame::SettingId::INITIAL_WINDOW_SIZE.value().to_be_bytes();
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
            let stream = client.send_request(&request, AfterHeaders::More).unwrap();
            wire.extend_from_slice(client.output());
            client.consume_output(client.output().len()).unwrap();
            link.give(&wire[..]);
            assert!(run(&mut conn, &mut link).is_pending());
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
                link.give(frame(&data));
                assert!(run(&mut conn, &mut link).is_pending());
                let known = conn.streams.values().next().unwrap();
                assert!(known.pending() > 0);
                assert_eq!(known.request.mail.held(), 0);
            }
            // The others have it back, and this one gets nothing to go on with.
            let mut given = 0;
            let mut out = &link.wrote[..];
            while !out.is_empty() {
                let frame::Decoded::Frame { frame, len } = frame::decode(out, 16_384).unwrap()
                else {
                    panic!("incomplete output");
                };
                if let Frame::WindowUpdate { stream, increment } = frame {
                    assert_eq!(stream, frame::FlowTarget::Connection);
                    given += increment.value();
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
                link.give(frame(&gone));
                assert!(run(&mut conn, &mut link).is_pending());
                assert_eq!(read(&mut client, &link.wrote), [(1, Ok(want))]);
            } else {
                for increment in [3, 1000] {
                    assert!(!conn.streams.is_empty());
                    let update = Frame::WindowUpdate {
                        stream: frame::FlowTarget::Stream(stream),
                        increment: frame::Increment::new(increment).unwrap(),
                    };
                    link.give(frame(&update));
                    assert!(run(&mut conn, &mut link).is_pending());
                }
                let reset = (1, Err(ErrorCode::NO_ERROR));
                assert_eq!(read(&mut client, &link.wrote), [(1, Ok(want)), reset]);
            }
            assert!(!conn.has_requests());
            // That it has left is no failure of the upload.
            assert_eq!(events.try_iter().count(), usize::from(leaves));
        }
    }
}

#[test]
fn refusal_head_failure_is_reported_before_reset() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let (tx, events) = std::sync::mpsc::sync_channel(4);
    let sink = crate::EventSink::new(tx);
    conn.whose.events = sink.weak();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let id = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    conn.engine = low_list_limit();
    conn.input = client.output().to_vec().into();
    digest(&mut conn, &mut crate::streaming::drive::memory_link());
    let mut stream = conn.streams.remove(&id).unwrap();
    stream.head = None;
    stream.block.clear();
    let invalid = Response::new(FinalStatus::BAD_REQUEST).header("bad name", "value");
    conn.refusal_head(&mut stream, invalid);
    conn.keep(stream);
    assert!(conn.fill());
    assert_eq!(
        read(&mut client, conn.engine.output()),
        [(id.value(), Err(ErrorCode::INTERNAL_ERROR))]
    );
    let told: Vec<_> = events.try_iter().collect();
    let [
        crate::ListenerEvent::Failure {
            phase: Phase::Head, ..
        },
        crate::ListenerEvent::Failure {
            phase: Phase::Response,
            cause: crate::FailureCause::Internal,
            error,
            ..
        },
    ] = &told[..]
    else {
        panic!("{told:?}")
    };
    assert!(error.get_ref().unwrap().is::<crate::UsageError>());
}

#[test]
fn final_head_supersedes_a_pending_continue() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let id = client
        .send_request(&parts(Method::POST), AfterHeaders::More)
        .unwrap();
    conn.input = client.output().to_vec().into();
    digest(&mut conn, &mut crate::streaming::drive::memory_link());
    let stream = conn.streams.get_mut(&id).unwrap();
    stream.interim = Continue::Due;
    stream.head = Some(
        ReplyHead::new(
            conn.engine.reply_to(id).unwrap(),
            &Response::new(FinalStatus::OK),
            None,
        )
        .unwrap(),
    );
    assert!(conn.fill());
    assert_eq!(
        read(&mut client, conn.engine.output()),
        [
            (id.value(), Ok(200)),
            (id.value(), Err(ErrorCode::NO_ERROR))
        ]
    );
}

#[test]
fn interim_send_failure_retains_the_engine_error() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let (tx, events) = std::sync::mpsc::sync_channel(4);
    let sink = crate::EventSink::new(tx);
    conn.whose.events = sink.weak();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let id = client
        .send_request(&parts(Method::POST), AfterHeaders::More)
        .unwrap();
    // Inject a disagreement between the driver and engine about the open streams.
    let mut peer = ServerConn::new(crate::h2::conn::Config::default());
    assert_eq!(peer.feed(client.output()), client.output().len());
    while peer.poll().unwrap().is_some() {}
    let mut stream = conn.track(
        peer.reply_to(id).unwrap(),
        BodyFraming::Chunked,
        PriorityParams::default(),
        false,
    );
    stream.interim = Continue::Due;
    conn.keep(stream);
    assert!(conn.fill());
    assert!(!conn.has_requests());
    let crate::ListenerEvent::Failure {
        phase: Phase::Response,
        cause: crate::FailureCause::Internal,
        error,
        ..
    } = events.try_recv().unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        error.get_ref().unwrap().downcast_ref::<SendError>(),
        Some(SendError::UnknownStream)
    ));
    assert!(events.try_recv().is_err());
}

#[test]
fn an_oversized_reply_is_an_application_failure() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let (tx, events) = std::sync::mpsc::sync_channel(4);
    let sink = crate::EventSink::new(tx);
    conn.whose.events = sink.weak();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let id = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    conn.input = client.output().to_vec().into();
    digest(&mut conn, &mut crate::streaming::drive::memory_link());
    let reply = Response::new(FinalStatus::OK).header("x", vec![b'a'; 300 * 1024]);
    conn.streams.get_mut(&id).unwrap().head =
        Some(ReplyHead::new(conn.engine.reply_to(id).unwrap(), &reply, None).unwrap());
    assert!(conn.fill());
    assert_eq!(
        read(&mut client, conn.engine.output()),
        [(id.value(), Err(ErrorCode::INTERNAL_ERROR))]
    );
    let crate::ListenerEvent::Failure {
        phase: Phase::Response,
        cause: crate::FailureCause::Application,
        error,
        ..
    } = events.try_recv().unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        error.get_ref().unwrap().downcast_ref::<SendError>(),
        Some(SendError::SectionTooLarge { limit: 262_144 })
    ));
}

#[test]
fn a_head_that_fills_the_output_leaves_its_trailers_for_the_next_turn() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let id = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    conn.input = client.output().to_vec().into();
    digest(&mut conn, &mut crate::streaming::drive::memory_link());
    let reply = crate::Head::new(FinalStatus::OK)
        .header("x", vec![b'~'; 160 * 1024])
        .chunked();
    let trailers = crate::streaming::reply::Trailers::new()
        .field("x-end", "yes")
        .checked()
        .unwrap();
    let stream = conn.streams.get_mut(&id).unwrap();
    stream.head = Some(ReplyHead::new(conn.engine.reply_to(id).unwrap(), &reply, None).unwrap());
    stream.end = Some(End::Whole(Some(trailers)));
    assert!(conn.fill());
    assert!(conn.engine.output_full());
    assert!(conn.engine.output().len() >= 128 * 1024);
    let stream = conn.streams.get(&id).unwrap();
    assert!(stream.head.is_none() && matches!(stream.end, Some(End::Whole(Some(_)))));
    conn.engine
        .consume_output(conn.engine.output().len())
        .unwrap();
    assert!(conn.fill());
    assert!(matches!(
        frame::decode(conn.engine.output(), 16_384).unwrap(),
        frame::Decoded::Frame {
            frame: Frame::Headers {
                stream,
                end_stream: true,
                ..
            },
            ..
        } if stream == id
    ));
}

#[cfg(test)]
use crate::web::App;
