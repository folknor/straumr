use super::*;

/// What it asked for is settled, so the peer must not get it any more.
#[test]
fn a_request_that_was_answered_early_does_not_go_out() {
    for body in [&b""[..], b"abc"] {
        for (status, rest) in [(408, ""), (408, "n"), (200, "y")] {
            let (mut p, mut call) = pumped(h1, straumr_time::Timeout::Off, Body::bytes(body));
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
            assert!(p.entry.reserve(p.script.time()).is_none());
        }
    }
}

#[test]
fn a_stream_limit_lowered_after_the_reservation_is_a_full_pool() {
    let (mut w, first) = wired(h2);
    w.received(&SETTINGS).unwrap();
    let _busy = w.sent(first, Body::empty());
    w.entry.capacity().set_max(2);
    let second = w.entry.reserve(w.now).unwrap();
    // SETTINGS_MAX_CONCURRENT_STREAMS = 1.
    w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
        .unwrap();
    let mut call = w.queue(second, Deadline::Never, Body::empty());
    assert!(w.work.session.take(w.now));
    assert_eq!(call.refusal(), ErrorKind::PoolFull(PoolLimit::Streams));
    assert!(evidence(&call).unprocessed);
    assert_eq!(evidence(&call).reused(), None);
}

#[test]
fn multiplexed_uploads_track_each_request_past_the_preface() {
    let (mut w, first) = wired_with(h2, |cfg| {
        cfg.limits.h2_streams(crate::StreamCount(40)).unwrap();
    });
    let now = w.now;
    let entry = &w.entry;
    let pump = &mut w.work.session;
    let prefix = pump.wire.output().len();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut readers = Vec::new();
    let reservations = std::iter::once(first).chain((1..40).map(|_| entry.reserve(now).unwrap()));
    for r in reservations {
        let request = Request::new(Method::POST, "http://example.test/")
            .unwrap()
            .body(Body::bytes("x"));
        let mut receive = Box::pin(r.start(
            request,
            OriginHost::from_url(Url::parse("http://example.test/").unwrap()).unwrap(),
            Deadlines {
                connect: Deadline::Never,
                total: Deadline::after(now, Duration::from_secs(1)),
            },
        ));
        assert!(receive.as_mut().poll(&mut cx).is_pending());
        readers.push(receive);
        assert!(pump.take(now));
    }
    assert_eq!(pump.active.len(), 40);
    assert!(entry.reserve(now).is_none());
    assert!(pump.uploads(&mut cx, &|| now));
    assert!(!pump.uploads(&mut cx, &|| now));
    assert!(pump.active.values().all(|x| x.upload.is_none()));
    for x in pump.active.values_mut() {
        x.written(prefix, Deadline::Never);
        assert!(!x.span.started);
        // Writing even the preface moves every queued upload closer
        // to the socket, so it resets each one's idle timer.
        assert_eq!(x.idle_end, Deadline::Never);
        assert!(!x.job.pipe().progress.upload_complete());
        x.written(1, Deadline::Never);
    }
    assert_eq!(pump.active.values().filter(|x| x.span.started).count(), 1);
    let first_end = pump
        .active
        .values()
        .next()
        .unwrap()
        .span
        .end
        .pending()
        .unwrap();
    for x in pump.active.values_mut() {
        x.written(first_end, Deadline::Never);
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
            Deadline::Never,
        );
        assert_eq!(x.job.pipe().progress.dispatch(), Dispatch::Sent);
    }
}
