use super::*;

/// The caller has the answer and goes on, to the target of a redirect for
/// one. The request was sent all the same.
#[test]
fn a_request_is_sent_with_its_last_byte_also_when_its_exchange_is_over() {
    let (mut w, first) = wired(h2);
    w.received(&SETTINGS).unwrap();
    let mut call = w.queue(first, Deadline::NEVER, Body::bytes(b"abc"));
    let s = &mut w.work.session;
    assert!(s.take(w.now));
    s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
        w.now
    });
    let n = s.wire.output().len();
    s.written(n - 1, w.now);
    // `:status: 303`, and the end of the stream.
    w.received(b"\0\0\x05\x01\x05\0\0\0\x01\x08\x03303")
        .unwrap();
    drop(call.answer().unwrap());
    assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
    w.work.session.written(1, w.now);
    assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
    assert!(w.work.session.departed.is_empty());
    let earlier = [Arc::clone(&call.pipe.progress)];
    let (stream, behind) = Progress::evidence(None, &earlier);
    assert_eq!((stream, behind.dispatch), (None, Dispatch::Sent));
    assert!(behind.redirected && !behind.unprocessed);
}

/// Gives up the request as its caller does who drops it.
fn give_up(call: &mut Call) {
    call.sending = Box::pin(std::future::pending());
}
fn endless() -> Body {
    Body::stream(Gated(Arc::default(), b""), None)
}

/// Its HEADERS wait in the queue, and what is still to become of them is not known
/// before the transport has taken them or the connection is over.
#[test]
fn a_request_given_up_before_it_began_learns_what_became_of_it() {
    /// The same is so of a request that waits behind it, which is still under way.
    fn wide(cfg: &Settings, now: Instant) -> http2::H2Engine {
        let mut cfg = Config::clone(cfg);
        cfg.limits.h2_streams = 2;
        h2(&Settings::new(cfg).unwrap(), now)
    }
    fn write(p: &Pumped) {
        p.script.0.lock().unwrap().writes = true;
    }
    fn fail_a_write(p: &Pumped) {
        write(p);
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
    }
    fn drop_the_task(p: &mut Pumped) {
        p.pump = Box::pin(std::future::pending());
    }
    type End = fn(&mut Pumped, &mut Call);
    let ends: [(&str, Dispatch, End); 8] = [
        ("a failed read", Dispatch::NotSent, |p, _| {
            p.script.0.lock().unwrap().ends = Some(TlsError::BadRecordMac);
        }),
        ("the peer closes", Dispatch::NotSent, |p, _| p.push(b"")),
        // The core has cleared the output by the time that it says so.
        ("a fault of the peer", Dispatch::NotSent, |p, _| {
            p.push(&BAD);
            p.run();
            write(p);
        }),
        // Here `farewell` clears it.
        ("no answer to a ping", Dispatch::NotSent, |p, _| {
            for wait in [IDLE, PING] {
                p.pass(wait);
                p.run();
            }
            write(p);
        }),
        ("no failure at all", Dispatch::NotSent, |p, other| {
            give_up(other);
            p.entry.capacity().drain(Retirement::PoolClosed);
        }),
        ("the task is dropped", Dispatch::NotSent, |p, _| {
            drop_the_task(p);
        }),
        ("a failed write", Dispatch::MaybeSent, |p, _| {
            fail_a_write(p);
        }),
        // The pump still looks whether the peer has said something.
        ("both", Dispatch::MaybeSent, |p, _| {
            fail_a_write(p);
            p.turn();
            assert!(p.script.0.lock().unwrap().broke && !p.done);
            drop_the_task(p);
        }),
    ];
    for (how, dispatch, end) in ends {
        for (body, timeout) in [
            (Body::bytes(b"abc"), false),
            (endless(), false),
            (endless(), true),
        ] {
            let (mut p, mut call) = pumped(wide, Duration::from_secs(5), body);
            p.script.0.lock().unwrap().writes = false;
            p.push(&SETTINGS);
            p.run();
            assert_eq!(evidence(&call).reused, Some(false), "it has begun");
            if timeout {
                p.pass(5);
                p.run();
                assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
            } else {
                give_up(&mut call);
            }
            let place = p.entry.reserve().unwrap();
            let mut other = queued(place, Deadline::NEVER, Body::empty());
            p.run();
            assert_eq!(evidence(&other).reused, Some(true));
            for call in [&call, &other] {
                assert_eq!(evidence(call).dispatch, Dispatch::MaybeSent, "{how}");
                assert!(!evidence(call).unprocessed, "{how}");
            }

            end(&mut p, &mut other);
            p.run();
            for call in [&call, &other] {
                assert_eq!(evidence(call).dispatch, dispatch, "{how}");
                let unsent = dispatch == Dispatch::NotSent;
                assert_eq!(evidence(call).unprocessed, unsent, "{how}");
            }
            let output = p.output();
            let told = matches!(how, "a fault of the peer" | "no answer to a ping");
            assert_eq!(output.is_empty(), !told, "{how}");
            if told {
                let kinds = frames(&output).into_iter().map(|frame| frame.0);
                let kinds: Vec<u8> = kinds.collect();
                assert_eq!(kinds.last(), Some(&7), "{how}");
                assert!(!kinds.contains(&1), "{how}");
            }
        }
    }
}

#[test]
fn a_request_begins_with_the_first_byte_of_its_own() {
    for (body, whole) in [(Body::bytes(b"abc"), true), (endless(), false)] {
        let (mut w, call, ahead) = departed(body);
        let s = &mut w.work.session;
        s.written(ahead, w.now);
        assert_eq!(s.departed.len(), 1);
        s.written(1, w.now);
        // There is nothing more to learn of a request that is not whole.
        assert_eq!(s.departed.len(), usize::from(whole));
        s.written(s.wire.output().len(), w.now);
        assert!(s.departed.is_empty());
        let sent = if whole {
            Dispatch::Sent
        } else {
            Dispatch::MaybeSent
        };
        assert_eq!(evidence(&call).dispatch, sent);
        drop(w);
        assert_eq!(evidence(&call).dispatch, sent);
    }
    for (more, dispatch) in [(0, Dispatch::NotSent), (1, Dispatch::MaybeSent)] {
        let (mut w, call, ahead) = departed(endless());
        w.work.session.written(ahead + more, w.now);
        assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
        drop(w);
        assert_eq!(evidence(&call).dispatch, dispatch);
    }
    // A transport that takes nothing has none of it.
    let (mut w, call, _) = departed(endless());
    let mut io: Box<dyn Duplex> = Box::new(futures_lite::io::Cursor::new(&mut [][..]));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let now = w.now;
    let wrote = w.work.session.write(&mut cx, &mut io, &|| now);
    assert!(matches!(wrote, Poll::Ready(Offer::Failed)));
    drop(w);
    assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
}
/// A request that was given up with all of it in the queue, and how many bytes are
/// before it.
fn departed(body: Body) -> (Wired<http2::H2Engine>, Call, usize) {
    let (mut w, first) = wired(h2);
    let mut call = w.queue(first, Deadline::NEVER, body);
    let (s, now) = (&mut w.work.session, w.now);
    let ahead = s.wire.output().len();
    assert!(s.take(now));
    s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| now);
    give_up(&mut call);
    s.tick(now).unwrap();
    assert!(s.active.is_empty() && s.departed.len() == 1);
    (w, call, ahead)
}

/// Giving it up empties the queue of an HTTP/1 connection. That says nothing of
/// what the write took that failed.
#[test]
fn a_failed_write_is_remembered_when_the_request_is_given_up() {
    for failed in [false, true] {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::bytes(b"abc"));
        {
            let mut script = p.script.0.lock().unwrap();
            script.writes = failed;
            script.breaks = failed.then(Vec::new);
        }
        assert!(!p.turn() && !p.done);
        assert_eq!(p.script.0.lock().unwrap().broke, failed);
        assert_eq!(call.place.stage(), Stage::Admitted);
        give_up(&mut call);
        p.run();
        assert!(p.done);
        let dispatch = if failed {
            Dispatch::MaybeSent
        } else {
            Dispatch::NotSent
        };
        assert_eq!(evidence(&call).dispatch, dispatch);
        assert_eq!(evidence(&call).unprocessed, !failed);
    }
}

/// Whoever gave up on the answer still learns that the peer refused, or
/// that there was a response, even if nothing of the request had gone out.
#[test]
fn what_is_known_of_a_request_does_not_wait_for_its_end() {
    // RST_STREAM with REFUSED_STREAM, and an interim head before it.
    let refusal = [0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7];
    let hints = b"\0\0\x05\x01\x04\0\0\0\x01\x08\x03103";
    for hinted in [false, true] {
        let (mut w, first) = wired(h2);
        w.received(&SETTINGS).unwrap();
        let call = w.sent(first, Body::empty());
        assert!(!evidence(&call).unprocessed);
        if hinted {
            w.received(hints).unwrap();
        }
        w.received(&refusal).unwrap();
        assert_eq!(evidence(&call).unprocessed, !hinted);
        assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
    }

    /// Looks at what the caller could see while it runs.
    struct Hook(Arc<std::sync::OnceLock<Arc<Pipe>>>);
    impl ForwardRequest for Hook {
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Hook {
        fn before_write(&mut self) -> Result<()> {
            Ok(())
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> Result<()> {
            let progress = &self.0.get().unwrap().progress;
            assert!(progress.is_answered(), "known before the hook runs");
            Err(
                Error::with_source(ErrorKind::Proxy, io::Error::other("elsewhere"))
                    .at_stage(ConnectStage::Resolve),
            )
        }
    }
    // Answers to a request that has not gone out: a final one, an interim one
    // over the limit of their number or of their bytes, and a switch that
    // nobody asked for.
    for (status, interim) in [(200, 9), (103, 0), (103, 9), (101, 9)] {
        let pipe = Arc::default();
        let hook = Box::new(Hook(Arc::clone(&pipe)));
        let (mut w, first) = wired(|_, _| {
            let mut cfg = Config::default();
            cfg.limits.interim = interim;
            cfg.limits.h1_response_head_bytes = 16;
            http1::H1Engine::new(&Settings::new(cfg).unwrap(), Some(forwards_one(hook)))
        });
        let mut call = w.queue(first, Deadline::NEVER, Body::empty());
        assert!(pipe.set(Arc::clone(&call.pipe)).is_ok());
        assert!(w.work.session.take(w.now));
        let error = w
            .received(format!("HTTP/1.1 {status} X\r\n\r\n").as_bytes())
            .unwrap_err();
        assert_eq!(error.connect_stage(), None);
        call.pipe.progress.finish(Dispatch::NotSent);
        assert!(!evidence(&call).unprocessed);
        drop(w);
        assert!(call.answer().is_err());
    }
}

/// What it asked for is settled, so the peer must not get it any more.
#[test]
fn a_request_that_was_answered_early_does_not_go_out() {
    for body in [&b""[..], b"abc"] {
        for (status, rest) in [(408, ""), (408, "n"), (200, "y")] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::bytes(body));
            p.script.0.lock().unwrap().writes = false;
            p.run();
            p.script.0.lock().unwrap().writes = true;
            let n = rest.len();
            p.push(format!("HTTP/1.1 {status} X\r\nContent-Length: {n}\r\n\r\n").as_bytes());
            p.run();
            let (head, mut reader) = call.answer().unwrap();
            assert_eq!(head.status.as_u16(), status);
            assert!(p.output().is_empty(), "{status} {rest}");
            assert_eq!(p.done, rest.is_empty(), "the rest is waited for");
            if !rest.is_empty() {
                p.push(rest.as_bytes());
                p.run();
                assert_eq!(take(&mut reader, n).unwrap(), rest.as_bytes());
            }
            assert!(p.done && p.output().is_empty());
            assert!(!evidence(&call).unprocessed);
            assert!(p.entry.reserve().is_none());
        }
    }
}

#[test]
fn a_stream_limit_lowered_after_the_reservation_is_a_full_pool() {
    let (mut w, first) = wired(h2);
    w.received(&SETTINGS).unwrap();
    let _busy = w.sent(first, Body::empty());
    w.entry.capacity().set_max(2);
    let second = w.entry.reserve().unwrap();
    // SETTINGS_MAX_CONCURRENT_STREAMS = 1.
    w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
        .unwrap();
    let mut call = w.queue(second, Deadline::NEVER, Body::empty());
    assert!(w.work.session.take(w.now));
    assert_eq!(call.refusal(), ErrorKind::PoolFull(PoolLimit::Streams));
    assert!(evidence(&call).unprocessed);
    assert_eq!(evidence(&call).reused, None);
}

#[test]
fn multiplexed_uploads_track_each_request_past_the_preface() {
    let now = Instant::now();
    let mut cfg = Config::default();
    cfg.limits.h2_streams = 40;
    let cfg = Settings::new(cfg).unwrap();
    let wire = http2::H2Engine::new(&cfg, connection(), now);
    let prefix = wire.output().len();
    let (entry, first, _line) =
        Entry::open(connection(), Protocol::Http1, wire.limit(), None, None);
    let mut pump = Session::new(wire, Arc::new(cfg), entry.capacity());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut readers = Vec::new();
    let reservations = std::iter::once(first).chain((1..40).map(|_| entry.reserve().unwrap()));
    for r in reservations {
        let request = Request::new(Method::POST, "http://example.test/")
            .unwrap()
            .body(Body::bytes(b"x"));
        let mut receive = Box::pin(r.start(
            request,
            OriginHost::from_url(Url::parse("http://example.test/").unwrap()).unwrap(),
            Deadline::NEVER,
            Deadline::after(now, Duration::from_secs(1)),
        ));
        assert!(receive.as_mut().poll(&mut cx).is_pending());
        readers.push(receive);
        assert!(pump.take(now));
    }
    assert_eq!(pump.active.len(), 40);
    assert!(entry.reserve().is_none());
    assert!(pump.uploads(&mut cx, &|| now));
    assert!(!pump.uploads(&mut cx, &|| now));
    assert!(pump.active.values().all(|x| x.upload.is_none()));
    for x in pump.active.values_mut() {
        x.written(prefix, Deadline::NEVER);
        assert!(!x.span.started);
        // Writing even the preface moves every queued upload closer
        // to the socket, so it resets each one's idle timer.
        assert_eq!(x.idle_end, Deadline::NEVER);
        assert!(!x.job.pipe().progress.upload_complete());
        x.written(1, Deadline::NEVER);
    }
    assert_eq!(pump.active.values().filter(|x| x.span.started).count(), 1);
    let first_end = pump.active.values().next().unwrap().span.end.unwrap();
    for x in pump.active.values_mut() {
        x.written(first_end, Deadline::NEVER);
    }
    assert_eq!(
        pump.active
            .values()
            .filter(|x| x.job.pipe().progress.dispatch() == Dispatch::Sent)
            .count(),
        1
    );
    for x in pump.active.values_mut() {
        x.written(
            pump.wire.output().len() - prefix - 1 - first_end,
            Deadline::NEVER,
        );
        assert_eq!(x.job.pipe().progress.dispatch(), Dispatch::Sent);
    }
}
