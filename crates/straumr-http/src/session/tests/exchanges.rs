use super::*;

#[test]
fn retirement_blocks_reservations_and_preserves_the_first_reason() {
    for reason in [Retirement::EvictedForHost, Retirement::ReuseDisabled] {
        let (entry, reservation, _line) =
            Entry::open(connection(), Protocol::Http1, 3, Some(reason), None);
        let cap = entry.capacity();
        assert!(
            entry
                .reserve(straumr_base::time::Reading::system())
                .is_none()
        );
        // Looking at an empty queue does not use up the one request.
        assert!(matches!(
            cap.next(straumr_base::time::Reading::system(), Ready::Anybody),
            Next::Idle
        ));
        assert!(!cap.drained() && !cap.leaving() && entry.busy());
        drop(reservation);
        assert!(cap.drained() && cap.leaving() && !entry.busy());
        assert!(
            entry
                .reserve(straumr_base::time::Reading::system())
                .is_none()
        );
        cap.drain(Retirement::Http1NonPersistent);
        let closed = cap.close(None).unwrap();
        assert_eq!(closed.end, Some(HttpConnectionEnd::Retired(reason.into())));
        assert!(cap.close(None).is_none());
    }
    let (entry, reservation, _line) = Entry::open(connection(), Protocol::Http1, 2, None, None);
    let cap = entry.capacity();
    assert!(
        entry
            .reserve(straumr_base::time::Reading::system())
            .is_some()
    );
    cap.drain(Retirement::GoAway);
    assert!(
        entry
            .reserve(straumr_base::time::Reading::system())
            .is_none()
    );
    assert!(cap.drained() && !cap.leaving(), "a request is on its way");
    drop(reservation);
    assert!(cap.leaving());
    let ending = Ending {
        failure: HttpFailure::Protocol,
        refusal: Error::new(crate::Reason::ConnectionClosed),
        explained: false,
    };
    let failed = HttpConnectionEnd::Failed {
        earlier: Some(Retirement::GoAway.into()),
        failure: HttpFailure::Protocol,
    };
    assert_eq!(cap.close(Some(ending)).unwrap().end, Some(failed));
}

#[test]
fn idle_room_follows_reuse_retirement_and_the_last_reader() {
    let room = Permits::new(1);
    let (mut w, first) = wired(h1);
    w.entry.join(room.clone(), Arc::default(), &Arc::default());
    drop(first);
    assert_eq!(room.available(), 0);
    let next = w.entry.reserve(w.now).unwrap();
    assert_eq!(room.available(), 1);
    let mut call = w.sent(next, Body::empty());
    w.received(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
    let (_, reader) = call.answer().unwrap();
    let (other, held, _line) = Entry::open(connection(), Protocol::Http1, 1, None, None);
    other.join(room.clone(), Arc::default(), &Arc::default());
    drop(held);
    assert!(other.idle());
    let woken = Arc::new(Woken::default());
    w.entry.capacity().wake.register(&Arc::clone(&woken).into());
    drop(reader);
    assert!(woken.0.load(SeqCst), "the pump counts the time from now on");
    assert!(w.entry.eviction() == waiting::Eviction::Excess && !w.entry.leaving());
    assert_eq!(room.available(), 0);
    drop(other);
    assert_eq!(room.available(), 1);
    assert!(w.entry.eviction() == waiting::Eviction::Eligible && w.entry.idle());
    assert_eq!(room.available(), 0);
    w.entry.capacity().drain(Retirement::PoolClosed);
    assert_eq!(room.available(), 1);
}

/// One that is idle beyond the limit of its origin.
fn excess() -> (Entry, Line, Permits) {
    let room = Permits::default();
    let (entry, held, line) = Entry::open(connection(), Protocol::Http1, 1, None, None);
    entry.join(room.clone(), Arc::default(), &Arc::default());
    drop(held);
    assert!(entry.eviction() == waiting::Eviction::Excess);
    (entry, line, room)
}

/// The pump may not have run by then, and whoever asks for a place sees it all the same.
#[test]
fn an_excess_connection_stays_for_a_moment_after_each_use() {
    let (entry, _line, _room) = excess();
    let (cap, idle) = (entry.capacity(), IDLE);
    let mut now = straumr_base::time::Reading::system();
    for _ in 0..3 {
        assert_eq!(
            cap.expire(now, idle),
            Expiry::At((now + EXCESS_TIME).into())
        );
        now += EXCESS_TIME - Duration::from_nanos(1);
        // Looked at in between, it has no more time than before.
        assert_ne!(cap.expire(now, idle), Expiry::Expired);
        drop(entry.reserve_at(now, Claim::Any).unwrap());
    }
    assert_eq!(
        cap.expire(now, idle),
        Expiry::At((now + EXCESS_TIME).into())
    );
    assert!(entry.reserve_at(now + EXCESS_TIME, Claim::Any).is_none());
    assert!(entry.leaving());
    let end = cap.close(None).unwrap().end;
    assert_eq!(
        end,
        Some(HttpConnectionEnd::Retired(Retirement::IdleLimit.into()))
    );
}

#[test]
fn a_permit_that_came_back_keeps_an_excess_connection() {
    for asked in [false, true] {
        let (entry, _line, room) = excess();
        let (cap, idle) = (entry.capacity(), IDLE);
        let now = straumr_base::time::Reading::system();
        cap.expire(now, idle);
        room.set_available(1);
        let late = now + EXCESS_TIME;
        if asked {
            // Its place is free, whatever the pump has seen.
            assert!(entry.reserve_at(late, Claim::Any).is_some());
            assert_eq!(room.available(), 0, "it is idle again");
        } else {
            assert_eq!(cap.expire(late, idle), Expiry::At((now + idle).into()));
            assert_eq!(room.available(), 0);
        }
        assert!(entry.idle());
    }
}

/// Being excess gives a connection no more time than any other has, and it is excess only once
/// the last reader is gone.
#[test]
fn the_time_of_an_excess_connection_begins_with_the_last_reader_and_ends_with_its_idle_time() {
    let idle = IDLE;
    for (held, end) in [
        (Duration::from_secs(5), Duration::from_secs(5) + EXCESS_TIME),
        (idle - EXCESS_TIME / 2, idle),
    ] {
        let (mut w, first) = wired(h1);
        let room = Permits::default();
        w.entry.join(room.clone(), Arc::default(), &Arc::default());
        let mut call = w.sent(first, Body::empty());
        w.received(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        let (_, reader) = call.answer().unwrap();
        let (cap, now) = (w.entry.capacity(), w.now);
        assert_eq!(cap.expire(now, idle), Expiry::At((now + idle).into()));
        assert_eq!(
            cap.expire(now + held, idle),
            Expiry::At((now + idle).into())
        );
        drop(reader);
        assert_eq!(cap.expire(now + held, idle), Expiry::At((now + end).into()));
        room.set_available(usize::from(end == idle));
        assert_eq!(cap.expire(now + end, idle), Expiry::Expired);
        let end = cap.close(None).unwrap().end;
        let reason = if room.available() == 0 {
            Retirement::IdleLimit
        } else {
            Retirement::IdleTimeout
        };
        assert_eq!(end, Some(HttpConnectionEnd::Retired(reason.into())));
    }
}

#[test]
fn the_connection_is_free_before_its_reader_sees_the_end() {
    let (mut w, mut reservation) = wired(h1);
    for _ in 0..2 {
        let mut call = w.sent(reservation, Body::empty());
        w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
            .unwrap();
        let (_, reader) = call.answer().unwrap();
        assert!(!w.released_first(&mut call, |w| w.received(b"a").unwrap()));
        assert!(
            w.entry.reserve(w.now).is_none(),
            "the response is still held"
        );
        let (body, end) = read(reader);
        assert_eq!((&body[..], end.unwrap()), (&b"a"[..], 1));
        reservation = w.entry.reserve(w.now).unwrap();
    }
}

/// The caller may drop such a response unread and send again at once, as
/// the client itself does when it follows a redirect.
#[test]
fn the_connection_is_free_before_a_head_without_content_is_told() {
    fn check<E: Engine>(
        engine: impl FnOnce(&SessionConfig, ClientConnection, straumr_base::time::Reading) -> E,
        responses: &[&[u8]],
    ) {
        let (mut w, mut reservation) = wired(engine);
        for response in responses {
            let mut call = w.sent(reservation, Body::empty());
            assert!(!w.released_first(&mut call, |w| w.received(response).unwrap()));
            let (_, reader) = call.answer().unwrap();
            assert!(
                w.entry.reserve(w.now).is_none(),
                "the response is still held"
            );
            drop(reader);
            reservation = w.entry.reserve(w.now).unwrap();
        }
    }
    check(
        h1,
        &[
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
        ],
    );
    // SETTINGS, then HEADERS with END_STREAM and `:status: 204`.
    #[cfg(feature = "h2")]
    check(
        h2,
        &[
            &[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89],
            &[0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89],
        ],
    );
}

/// Even a 204 can leave the peer's half of the stream open. Releasing
/// it on the status alone would let the reader see EOF before END_STREAM.
#[test]
#[cfg(feature = "h2")]
fn an_h2_head_without_content_can_still_leave_the_stream_open() {
    let (mut w, first) = wired(h2);
    let mut call = w.sent(first, Body::empty());
    // SETTINGS, then HEADERS with END_HEADERS and `:status: 204`.
    w.received(&SETTINGS).unwrap();
    w.received(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x89]).unwrap();
    let (_, reader) = call.answer().unwrap();
    assert_eq!(call.place.stage(), Stage::Admitted);
    assert!(!call.pipe.finished());
    // Empty DATA with END_STREAM.
    w.received(&[0, 0, 0, 0, 1, 0, 0, 0, 1]).unwrap();
    assert_eq!(call.place.stage(), Stage::Read);
    assert_eq!(read(reader).1.unwrap(), 0);
    assert!(w.entry.reserve(w.now).is_some());
}

/// The response can arrive before the pump looks at the upload again.
#[test]
fn a_body_of_known_length_ends_with_its_last_byte() {
    let long = vec![b'x'; UPLOAD_BLOCK];
    let (mut w, mut reservation) = wired(h1);
    for body in [
        Body::bytes("abc"),
        Body::bytes(long),
        Body::stream(futures_lite::io::Cursor::new(b"a"), Some(1)),
    ] {
        let mut call = w.sent(reservation, body);
        assert!(call.pipe.progress.upload_complete());
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::Sent);
        assert!(!w.released_first(&mut call, |w| {
            w.received(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        }));
        let (_, reader) = call.answer().unwrap();
        assert_eq!(read(reader).1.unwrap(), 0);
        reservation = w.entry.reserve(w.now).unwrap();
    }
    // Without a length only the reader's end is the end.
    let body = Body::stream(futures_lite::io::Cursor::new(b"a"), None);
    let call = w.sent(reservation, body);
    assert!(!call.pipe.progress.upload_complete());
}

/// The reader is done before the transport is. Until then the upload can
/// still be refused, and still be idle for too long.
#[test]
fn an_upload_goes_on_until_its_last_byte_is_written() {
    let stuck = || {
        let (mut w, first) = wired(h1);
        let call = w.queue(
            first,
            Deadline::Never,
            Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
        );
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        let head = s.wire.output().len();
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            w.now
        });
        let x = s.active.get_mut(&()).unwrap();
        assert!(x.upload.is_none());
        x.head_end = Deadline::Never;
        s.written(head, w.now);
        assert_eq!(s.wire.output().len(), UPLOAD_BLOCK);
        (w, call)
    };
    let (mut w, mut call) = stuck();
    let late = w.now + w.work.session.cfg.idle_timeout.expect("finite test budget");
    assert!(w.work.session.judge(PollInterval::at(late)).unwrap().acted);
    assert_eq!(call.refusal(), ErrorKind::IdleTimeout);

    let (mut w, mut call) = stuck();
    assert!(w.released_first(&mut call, |w| {
        w.received(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    }));
    assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
    assert!(w.work.session.wire.output().is_empty());
    assert!(!call.pipe.progress.upload_complete());
    assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
}

/// Neither for its own request nor for the one beside it.
#[test]
#[cfg(feature = "h2")]
fn a_panic_with_the_data_of_a_stream_costs_nobody_the_connection() {
    let (mut w, first) = wired_with(h2, |cfg| {
        cfg.limits.h2_streams(crate::StreamCount(2)).unwrap();
    });
    let second = w.entry.reserve(w.now).unwrap();
    let mut calls = [first, second].map(|r| w.sent(r, Body::empty()));
    w.received(&SETTINGS).unwrap();
    for stream in [1, 3] {
        w.received(&[0, 0, 1, 1, 4, 0, 0, 0, stream, 0x88]).unwrap();
    }
    calls[0].pipe.poison();
    for stream in [1, 3] {
        w.received(&[0, 0, 1, 0, 1, 0, 0, 0, stream, b'a']).unwrap();
    }
    for call in &mut calls {
        let (_, reader) = call.answer().unwrap();
        let (body, end) = read(reader);
        assert_eq!((&body[..], end.unwrap()), (&b"a"[..], 1));
    }
    assert!(w.entry.reserve(w.now).is_some());
}

/// Whether it waits for its head or for its body. Nobody else has the waker, so it is
/// dropped by whoever wakes it.
#[test]
#[cfg(feature = "h2")]
fn a_task_whose_waker_panics_costs_nobody_the_connection() {
    let (mut w, first) = wired_with(h2, |cfg| {
        cfg.limits.h2_streams(crate::StreamCount(2)).unwrap();
    });
    let second = w.entry.reserve(w.now).unwrap();
    let mut calls = [first, second].map(|r| w.sent(r, Body::empty()));
    w.received(&SETTINGS).unwrap();
    let (waker, worst) = straumr_test_support::hostile::waker();
    let polled = calls[0]
        .sending
        .as_mut()
        .poll(&mut Context::from_waker(&waker));
    assert!(polled.is_pending());
    discard(waker);
    for stream in [1, 3] {
        w.received(&[0, 0, 1, 1, 4, 0, 0, 0, stream, 0x88]).unwrap();
    }
    assert_eq!(worst.counts(), (1, 1));
    let mut readers = calls.each_mut().map(|call| call.answer().unwrap().1);
    let (waker, worst) = straumr_test_support::hostile::waker();
    let mut cx = Context::from_waker(&waker);
    assert!(
        Pin::new(&mut readers[0])
            .poll_read(&mut cx, &mut [0])
            .is_pending()
    );
    discard(waker);
    for stream in [1, 3] {
        w.received(&[0, 0, 1, 0, 1, 0, 0, 0, stream, b'a']).unwrap();
    }
    assert_eq!(worst.counts(), (1, 1));
    for reader in readers {
        let (body, end) = read(reader);
        assert_eq!((&body[..], end.unwrap()), (&b"a"[..], 1));
    }
    assert!(w.entry.reserve(w.now).is_some());
}

/// The pump has the exchange still, and nothing of the caller's task.
#[test]
#[cfg(feature = "h2")]
fn a_call_that_is_given_up_leaves_no_waker() {
    for answered in [false, true] {
        let (mut w, first) = wired(h2);
        let mut call = w.sent(first, Body::empty());
        let mut reader = None;
        let (waker, worst) = straumr_test_support::hostile::waker();
        let mut cx = Context::from_waker(&waker);
        if answered {
            w.received(&SETTINGS).unwrap();
            w.received(&H2_HEAD).unwrap();
            let reader = reader.insert(call.answer().unwrap().1);
            assert!(Pin::new(reader).poll_read(&mut cx, &mut [0]).is_pending());
        } else {
            assert!(call.sending.as_mut().poll(&mut cx).is_pending());
        }
        discard(waker);
        assert_eq!(worst.counts(), (0, 0));
        drop((reader, call));
        assert_eq!(worst.counts(), (0, 1));
        assert_eq!(w.work.session.active.len(), 1);
    }
}

/// It fails as with an error, whatever it panicked with. Nothing goes out of what it had
/// written by then.
#[test]
#[cfg(feature = "h2")]
fn a_reader_that_panics_fails_its_own_request() {
    struct Panics(Arc<std::sync::atomic::AtomicUsize>);
    impl AsyncRead for Panics {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.0.fetch_add(1, SeqCst);
            out.fill(b'~');
            std::panic::panic_any(straumr_test_support::hostile::Payload::depth(2));
        }
    }
    let asked = Arc::default();
    let panics = || Body::stream(Panics(Arc::clone(&asked)), None);
    let (w, first) = wired_with(h2, |cfg| {
        cfg.limits.h2_streams(crate::StreamCount(2)).unwrap();
    });
    let second = w.entry.reserve(w.now).unwrap();
    let mut broken = queued(first, Deadline::Never, panics());
    let mut other = queued(second, Deadline::Never, Body::bytes("abc"));
    let mut p = pump_of(w);
    p.push(&SETTINGS);
    p.run();
    assert!(!p.done);
    let error = broken.answer().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::RequestBody);
    let cause = std::error::Error::source(&error).unwrap();
    assert_eq!(cause.to_string(), crate::body::Panicked.to_string());
    assert!(format!("{error:?}").contains("Panicked"));
    let shown = straumr_base::OperatorError::new(&error, crate::known).to_string();
    assert!(shown.contains("Panicked"), "{shown}");
    assert!(matches!(
        error.body_failure(),
        Some(crate::RequestBodyFailure::Panicked)
    ));
    let output = p.output();
    assert!(!output.contains(&b'~') && output.windows(3).any(|w| w == b"abc"));
    // RST_STREAM on the first one.
    assert!(output.windows(9).any(|f| f == [0, 0, 4, 3, 0, 0, 0, 0, 1]));
    p.push(&[0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89]);
    p.run();
    assert_eq!(other.answer().unwrap().0.status.as_u16(), 204);
    assert_eq!(evidence(&other).dispatch, Dispatch::Sent);
    assert_eq!(asked.load(SeqCst), 1);

    let (mut p, mut call) = pumped(h1, straumr_base::time::Timeout::Off, panics());
    p.run();
    assert!(p.done);
    assert_eq!(call.refusal(), ErrorKind::RequestBody);
    assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
    assert_eq!((p.output().len(), asked.load(SeqCst)), (0, 2));
}

#[test]
#[cfg(feature = "h2")]
fn h2_partial_data_keeps_only_its_own_exchange_alive() {
    let (mut w, first) = wired_with(h2, |cfg| {
        cfg.limits.h2_streams(crate::StreamCount(2)).unwrap();
    });
    let second = w.entry.reserve(w.now).unwrap();
    let mut one = w.sent(first, Body::empty());
    let mut two = w.sent(second, Body::empty());
    w.received(&SETTINGS).unwrap();
    for stream in [1, 3] {
        w.received(&[0, 0, 1, 1, 4, 0, 0, 0, stream, 0x88]).unwrap();
    }
    let _first = one.answer().unwrap();
    let _second = two.answer().unwrap();
    let s = &mut w.work.session;
    let step = s.cfg.idle_timeout.expect("finite test budget") / 2;
    let mut now = w.now;
    s.received(&[0, 0, 4, 0, 1, 0], now).unwrap();
    for bytes in [&[0, 0, 1, b'a'][..], b"b", b"c"] {
        now += step;
        s.received(bytes, now).unwrap();
        s.judge(PollInterval::at(now)).unwrap();
    }
    assert_eq!(
        s.active.keys().map(|id| id.value()).collect::<Vec<_>>(),
        [1]
    );
    s.received(b"d", now + step).unwrap();
    assert!(s.active.is_empty());
}

#[test]
#[cfg(feature = "h2")]
fn h2_head_writes_are_progress_even_before_the_upload_window_opens() {
    let (mut w, first) = wired(h2);
    // SETTINGS_INITIAL_WINDOW_SIZE = 0. Only HEADERS can go out.
    w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0])
        .unwrap();
    let mut call = w.queue(first, Deadline::Never, Body::bytes("abc"));
    let s = &mut w.work.session;
    s.written(s.wire.output().len(), w.now);
    assert!(s.take(w.now));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(!s.uploads(&mut cx, &|| w.now));
    let idle = s.cfg.idle_timeout.expect("finite test budget");
    let mut now = w.now;
    for n in [1, s.wire.output().len() - 1] {
        now += idle;
        s.written(n, now);
        let x = s.active.values().next().unwrap();
        assert_eq!(x.patience().end, Deadline::after(now, idle));
        assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
    }
    // The next write, of a PING acknowledgement, buys no more time.
    now += idle;
    s.received(&PING, now).unwrap();
    s.written(s.wire.output().len(), now);
    assert!(s.judge(PollInterval::at(now)).unwrap().acted);
    assert_eq!(call.refusal(), ErrorKind::IdleTimeout);
}

#[test]
#[cfg(feature = "h2")]
fn an_h2_upload_ends_with_its_last_byte_past_a_small_window() {
    let (mut w, first) = wired(h2);
    // SETTINGS_INITIAL_WINDOW_SIZE = 3, before the stream is opened.
    w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3])
        .unwrap();
    let call = w.queue(first, Deadline::Never, Body::bytes("abcdefg"));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let s = &mut w.work.session;
    assert!(s.take(w.now));
    s.written(s.wire.output().len(), w.now);
    assert!(s.uploads(&mut cx, &|| w.now));
    assert_eq!(s.wire.output(), b"\0\0\x03\0\0\0\0\0\x01abc");
    assert!(!s.uploads(&mut cx, &|| w.now), "the window is used up");
    s.written(s.wire.output().len(), w.now);
    w.received(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9])
        .unwrap();
    let s = &mut w.work.session;
    assert!(s.uploads(&mut cx, &|| w.now));
    assert_eq!(s.wire.output(), b"\0\0\x04\0\x01\0\0\0\x01defg");
    // One byte short of the end is not the end.
    let progress = Arc::clone(&call.pipe.progress);
    let x = s.active.values_mut().next().unwrap();
    x.head_end = Deadline::Never;
    let idle = s.cfg.idle_timeout.expect("finite test budget");
    assert_eq!(x.patience().end, Deadline::after(w.now, idle));
    let later = Deadline::after(w.now, idle * 2);
    s.written(12, w.now + idle);
    let x = s.active.values().next().unwrap();
    assert_eq!(x.patience().end, later, "the write is progress");
    assert!(!progress.upload_complete());
    assert!(x.span.pending());
    s.written(1, w.now + idle);
    assert!(progress.upload_complete());
    assert_eq!(progress.dispatch(), Dispatch::Sent);
}

#[test]
#[cfg(feature = "h2")]
fn a_refused_h2_upload_is_not_complete_when_its_queue_empties() {
    let (mut w, first) = wired(h2);
    w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3])
        .unwrap();
    let call = w.queue(first, Deadline::Never, Body::bytes("abcdefg"));
    let s = &mut w.work.session;
    assert!(s.take(w.now));
    s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
        w.now
    });
    // `:status: 413`, and a body to come.
    let refusal = b"\0\0\x05\x01\x04\0\0\0\x01\x08\x03413";
    w.received(refusal).unwrap();
    let s = &mut w.work.session;
    let n = s.wire.output().len();
    let x = s.active.values_mut().next().unwrap();
    assert!(x.stop.stopped() && x.span.pending());
    s.written(n, w.now);
    let x = s.active.values().next().unwrap();
    assert!(!x.uploading());
    assert!(!call.pipe.progress.upload_complete());
    assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
}

#[test]
fn unwinding_releases_the_lease_before_publishing_task_loss() {
    let (mut w, reservation) = wired(h1);
    let mut call = w.sent(reservation, Body::empty());
    w.released_first(&mut call, |w| {
        let active = std::mem::take(&mut w.work.session.active);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _exchanges = active;
            panic!("lost pump");
        }));
        assert!(result.is_err());
    });
    assert_eq!(call.refusal(), ErrorKind::Local(LocalKind::Task));
}
