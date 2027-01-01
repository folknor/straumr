use super::*;
use straumr_base::time::Reading;

#[test]
fn idle_eof_retires_both_protocols_without_a_goaway() {
    fn check<E: Engine>((mut w, first): (Wired<E>, Reservation), answer: &[u8]) {
        let mut call = w.sent(first, Body::empty());
        w.received(answer).unwrap();
        drop(call.answer().unwrap());
        assert!(w.entry.idle());
        w.work.session.ended(w.now).unwrap();
        assert!(w.entry.reserve(w.now).is_none());
        let end = HttpConnectionEnd::Retired(Retirement::PeerClosed.into());
        assert_eq!(w.entry.capacity().close(None).unwrap().end, Some(end));
    }

    check(wired(h1), b"HTTP/1.1 204 No Content\r\n\r\n");
    #[cfg(feature = "h2")]
    {
        let answer = [&SETTINGS[..], &[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]].concat();
        check(wired(h2), &answer);
    }
}

#[test]
fn active_http1_eof_completes_a_close_delimited_body() {
    let (mut w, first) = wired(h1);
    let mut call = w.sent(first, Body::empty());
    w.received(b"HTTP/1.1 200 OK\r\n\r\nbody").unwrap();
    let (_, reader) = call.answer().unwrap();
    w.work.session.ended(w.now).unwrap();
    let (body, end) = read(reader);
    assert_eq!(end.unwrap(), 4);
    assert_eq!(body, b"body");
}

#[test]
fn a_failed_connection_is_retired_before_its_exchange_is_released() {
    // Refused before it was admitted: the connection itself is fine, and
    // the caller cannot harm it either by giving up just then.
    let (w, first) = wired(h1);
    let mut call = w.queue(first, w.now.into(), Body::empty());
    let Next::Refused(job, error) = w.entry.capacity().next(w.now, Ready::Anybody) else {
        panic!("an expired request")
    };
    assert_eq!(call.place.stage(), Stage::Free);
    assert!(poll(&mut call.sending).is_pending(), "told too early");
    assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
    assert!(w.entry.idle());
    drop(job.reject(error));
    assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
    assert!(w.entry.idle());

    // The pump is out of time for it.
    let (mut w, first) = wired(h1);
    let mut call = w.sent(first, Body::empty());
    assert!(w.released_first(&mut call, |w| {
        let late = w.now + w.work.session.cfg.head_timeout.expect("finite test budget");
        assert!(w.work.session.judge(PollInterval::at(late)).unwrap().acted);
    }));
    assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
    assert!(w.entry.reserve(w.now).is_none());

    // The response says that it is the last one.
    let (mut w, first) = wired(h1);
    let mut call = w.sent(first, Body::empty());
    assert!(w.released_first(&mut call, |w| {
        w.received(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
    }));
    drop(call.answer().unwrap());
    assert!(w.entry.reserve(w.now).is_none());

    // The pump is gone.
    let (mut w, first) = wired(h1);
    let mut call = w.sent(first, Body::empty());
    let (spare, _) = wired(h1);
    assert!(w.released_first(&mut call, |w| {
        drop(std::mem::replace(&mut w.work, spare.work));
    }));
    assert_eq!(call.refusal(), ErrorKind::Local(LocalKind::Task));
    assert!(w.entry.capacity().close(None).is_none());
}

/// Bytes behind the end condemn the connection, also when the core had no
/// room for them. The response keeps its head and does not end well.
#[test]
fn excess_behind_the_end_is_never_a_clean_end() {
    let room = {
        let (mut w, _first) = wired(h1);
        let much = vec![b'a'; 1 << 22];
        w.work.session.wire.feed(&much, false, w.now).unwrap()
    };
    assert!(room < 1 << 22);
    let head = |n: usize| format!("HTTP/1.1 200 OK\r\nContent-Length: {n:07}\r\n\r\n");
    for n in [0, 1, room - head(0).len()] {
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        let mut answer = None;
        if n > 0 {
            w.received(head(n).as_bytes()).unwrap();
            answer = Some(call.answer().unwrap());
        }
        let mut input = if n > 0 {
            Vec::new()
        } else {
            head(n).into_bytes()
        };
        input.resize(input.len() + n + 1, b'a');
        assert!(w.released_first(&mut call, |w| {
            assert_eq!(w.received(&input).unwrap_err().kind(), ErrorKind::Protocol);
        }));
        let (head, reader) = answer.unwrap_or_else(|| call.answer().unwrap());
        assert_eq!(head.status.as_u16(), 200);
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::Sent);
        let (body, end) = read(reader);
        assert_eq!(body.len(), n);
        assert_eq!(end.unwrap_err().kind(), ErrorKind::Protocol);
        assert!(w.entry.reserve(w.now).is_none());
        // The pump has the failure.
        let closed = w.entry.capacity().close(None).unwrap();
        assert_eq!((closed.end, closed.requests), (None, 1));
    }
}

/// The channel would keep these requests, and their callers waiting, for
/// as long as the pool has the entry.
#[test]
fn a_lost_pump_answers_every_queued_request() {
    let (w, first) = wired(h1);
    w.entry.capacity().set_max(3);
    let others = [(); 2].map(|()| w.entry.reserve(w.now).unwrap());
    let mut waiting = vec![w.queue(first, Deadline::Never, body_bomb())];
    for r in others {
        waiting.push(w.queue(r, Deadline::Never, Body::empty()));
    }
    let Wired { entry, work, .. } = w;
    // The first of the readers panics, which stays with it.
    drop(work);
    for mut call in waiting {
        assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
    }
    assert!(entry.capacity().close(None).is_none());
    assert_eq!(entry.counts(), (0, 0));
    // Reserved in time and sent too late: nobody would ever answer it.
    let (w, first) = wired(h1);
    let Wired {
        entry: _entry,
        work,
        now,
        ..
    } = w;
    drop(work);
    let request = Request::get("http://example.test/").build().unwrap();
    let host = OriginHost::from_url(request.url.clone()).unwrap();
    let pipe = first.pipe();
    let mut late: Sending = Box::pin(first.start(
        request,
        host,
        Deadlines {
            connect: Deadline::At(now),
            total: Deadline::At(now),
        },
    ));
    let Poll::Ready(Err(error)) = poll(&mut late) else {
        panic!("an answer")
    };
    assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
    assert_eq!(pipe.progress.dispatch(), Dispatch::NotSent);
}

/// The reader can take its time as it drops, or send again from there.
#[test]
fn a_withdrawn_request_drops_after_its_place_is_free() {
    struct Notes(Arc<Woken>, Arc<AtomicBool>);
    impl AsyncRead for Notes {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl Drop for Notes {
        fn drop(&mut self) {
            // The pump is woken once the place is free.
            self.1.store(self.0.0.load(SeqCst), SeqCst);
        }
    }
    let (w, first) = wired(h1);
    let (woken, free) = (Arc::<Woken>::default(), Arc::<AtomicBool>::default());
    let body = Body::stream(Notes(Arc::clone(&woken), Arc::clone(&free)), None);
    let call = w.queue(first, Deadline::Never, body);
    w.work.session.cap.wake.register(&Arc::clone(&woken).into());
    drop(call);
    assert!(free.load(SeqCst));
    assert!(w.entry.idle());
}

#[test]
fn a_request_given_up_before_it_is_admitted_leaves_no_trace() {
    let (mut w, mut reservation) = wired(h1);
    for unsent in [true, false] {
        let pipe = reservation.pipe();
        if unsent {
            drop(reservation);
        } else {
            drop(w.queue(reservation, Deadline::Never, Body::empty()));
        }
        assert_eq!(pipe.progress.dispatch(), Dispatch::NotSent);
        assert!(w.entry.idle());
        assert!(!w.work.session.take(w.now), "the queue is empty");
        reservation = w.entry.reserve(w.now).unwrap();
    }
    let _call = w.sent(reservation, Body::empty());
    assert_eq!(w.work.session.active.len(), 1);
}

/// Nothing here waits for the pump: the caller can send again at once.
#[test]
fn an_abandoned_h1_exchange_retires_its_connection_there_and_then() {
    for answered in [false, true] {
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        let mut reader = None;
        if answered {
            w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
                .unwrap();
            reader = Some(call.answer().unwrap());
        }
        assert!(w.entry.busy());
        let pipe = Arc::clone(&call.pipe);
        drop((reader, call));
        assert!(w.entry.leaving());
        assert_eq!(pipe.progress.dispatch(), Dispatch::Sent);
        assert_eq!(w.work.session.tick(w.now).unwrap(), None);
        let end = w.entry.capacity().close(None).unwrap().end;
        let reset = HttpConnectionEnd::Retired(Retirement::Http1Reset.into());
        assert_eq!(end, Some(reset));
    }
    // Told in time that this was all, the caller costs nobody anything.
    let (mut w, first) = wired(h1);
    let mut call = w.sent(first, Body::empty());
    w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
        .unwrap();
    drop(call.answer().unwrap());
    assert!(w.entry.idle());
}

/// The place is free at once. Whoever gets it goes out only after the old
/// stream has ended, for a peer that allows no more than one.
#[test]
#[cfg(feature = "h2")]
fn an_abandoned_h2_stream_ends_before_the_next_begins() {
    let (mut w, first) = wired(h2);
    // SETTINGS_MAX_CONCURRENT_STREAMS = 1.
    w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
        .unwrap();
    drop(w.sent(first, Body::empty()));
    assert!(w.entry.idle());
    let second = w.entry.reserve(w.now).unwrap();
    assert!(w.entry.reserve(w.now).is_none());
    let call = w.queue(second, Deadline::Never, Body::empty());
    let quiet = w.work.session.wire.output().len();
    // The pump is past its tick when all of this happens.
    let s = &mut w.work.session;
    assert!(s.take(w.now));
    assert_eq!(call.place.stage(), Stage::Waiting);
    s.tick(w.now).unwrap();
    assert!(s.active.is_empty());
    assert!(s.take(w.now));
    assert_eq!(call.place.stage(), Stage::Admitted);
    let x = s.active.values().next().unwrap();
    let out = &s.wire.output()[quiet..];
    assert_eq!(&out[..13], b"\0\0\x04\x03\0\0\0\0\x01\0\0\0\x08");
    assert_eq!((out[13 + 3], &out[13 + 5..13 + 9]), (1, &[0, 0, 0, 3][..]));
    assert!(!x.span.started());
    s.written(quiet + 13, w.now);
    assert!(!s.active.values().next().unwrap().span.started());
    s.written(1, w.now);
    assert!(s.active.values().next().unwrap().span.started());
    assert!(
        w.entry.reserve(w.now).is_none(),
        "one place, given out once"
    );
}

/// The reader of the exchange that is given up panics as it drops. The
/// request that has its place goes out all the same.
#[test]
#[cfg(feature = "h2")]
fn a_panic_ending_an_abandoned_exchange_loses_no_queued_request() {
    let (mut w, first) = wired(h2);
    drop(w.sent(first, body_bomb()));
    let second = w.entry.reserve(w.now).unwrap();
    let call = w.queue(second, Deadline::Never, Body::empty());
    let s = &mut w.work.session;
    assert!(s.take(w.now));
    s.tick(w.now).unwrap();
    assert!(s.active.is_empty());
    assert!(s.take(w.now));
    assert_eq!(call.place.stage(), Stage::Admitted);
}

/// Otherwise its last bytes would cost a frame and a write of their own, for each block.
#[test]
#[cfg(feature = "h2")]
fn a_full_upload_block_goes_into_one_h2_frame() {
    let (mut w, first) = wired(h2);
    let _call = w.queue(
        first,
        Deadline::Never,
        Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
    );
    let (s, now) = (&mut w.work.session, w.now);
    assert!(s.take(now));
    s.written(s.wire.output().len(), now);
    assert!(s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| now));
    let whole = straumr_http_core::h2::frame::HEADER_LEN + UPLOAD_BLOCK;
    assert_eq!(s.wire.output().len(), whole);
    assert!(s.active.values().all(|x| x.upload.is_none()));
}

/// The connection still has an exchange, and a peer that does not read.
#[test]
#[cfg(feature = "h2")]
fn a_request_that_cannot_go_out_is_refused_behind_a_full_queue() {
    let (mut w, first) = wired(h2);
    w.entry.capacity().set_max(2);
    let _busy = w.queue(
        first,
        Deadline::Never,
        Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
    );
    let second = w.entry.reserve(w.now).unwrap();
    let s = &mut w.work.session;
    assert!(s.take(w.now));
    s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
        w.now
    });
    assert!(s.wire.output().len() >= OUTPUT_HIGH_WATER);
    let mut call = w.queue(second, Deadline::Never, Body::empty());
    let s = &mut w.work.session;
    assert!(!s.take(w.now), "there is no room for it yet");
    s.cap.drain(Retirement::GoAway);
    assert!(s.take(w.now));
    assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
    assert_eq!(s.active.len(), 1);
}

/// The peer reads nothing, or a byte now and then, and sends enough to put
/// off the pings. The request that waits has no total to end it.
#[test]
#[cfg(feature = "h2")]
fn a_request_does_not_wait_forever_behind_a_full_queue() {
    for (drips, kind) in [
        (false, ErrorKind::IdleTimeout),
        (true, ErrorKind::HeadTimeout),
    ] {
        let (mut w, first) = wired(h2);
        w.entry.capacity().set_max(2);
        let second = w.entry.reserve(w.now).unwrap();
        let _busy = w.queue(
            first,
            Deadline::Never,
            Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
        );
        let start = w.now;
        let s = &mut w.work.session;
        s.received(&SETTINGS, start).unwrap();
        assert!(s.take(start));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            start
        });
        let mut call = w.queue(second, Deadline::Never, Body::empty());
        let s = &mut w.work.session;
        assert!(!s.take(start), "there is no room for it yet");
        let step = s.cfg.idle_timeout.expect("finite test budget") / 2;
        let limit = if drips {
            s.cfg.head_timeout
        } else {
            s.cfg.idle_timeout
        }
        .expect("finite test budget");
        let mut now = start;
        while now < start + limit {
            assert!(!s.judge(PollInterval::at(now)).unwrap().acted);
            assert!(!s.take(now));
            now = if now + step < start + limit {
                now + step
            } else {
                start + limit
            };
            s.received(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0], now)
                .unwrap();
            if drips {
                s.written(1, now);
            }
        }
        assert!(s.wire.output().len() >= OUTPUT_HIGH_WATER);
        assert!(s.judge(PollInterval::at(now)).unwrap().acted);
        assert!(s.take(now));
        let error = call.answer().err().expect("an error");
        assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
        let cause = std::error::Error::source(&error).unwrap();
        assert_eq!(cause.downcast_ref::<Error>().unwrap().kind(), kind);
        assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
        assert!(w.entry.reserve(w.now).is_none(), "nobody else is put there");
        let end = HttpConnectionEnd::Retired(Retirement::OutputStalled.into());
        assert_eq!(w.entry.capacity().close(None).unwrap().end, Some(end));
    }
}

/// A response comes in while the peer reads nothing. It is not cut off, and
/// once there is room again no old time is held against the connection.
#[test]
#[cfg(feature = "h2")]
fn a_full_queue_leaves_what_is_under_way_alone() {
    let (mut w, first) = wired(h2);
    let mut call = w.queue(
        first,
        Deadline::Never,
        Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
    );
    let start = w.now;
    let s = &mut w.work.session;
    assert!(s.take(start));
    s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
        start
    });
    s.received(&SETTINGS, start).unwrap();
    s.received(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88], start)
        .unwrap();
    let _response = call.answer().unwrap();
    assert!(!s.take(start));
    let late = start + s.cfg.idle_timeout.expect("finite test budget");
    s.received(&[0, 0, 1, 0, 0, 0, 0, 0, 1, b'a'], late)
        .unwrap();
    assert!(s.judge(PollInterval::at(late)).unwrap().acted);
    assert!(s.cap.drained());
    assert_eq!(s.active.len(), 1);

    let (mut w, first) = wired(h2);
    let _call = w.queue(
        first,
        Deadline::Never,
        Body::bytes(vec![b'x'; UPLOAD_BLOCK]),
    );
    let start = w.now;
    let s = &mut w.work.session;
    assert!(s.take(start));
    s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
        start
    });
    assert!(!s.take(start));
    let late = start + s.cfg.idle_timeout.expect("finite test budget");
    s.written(s.wire.output().len(), late);
    s.judge(PollInterval::at(late)).unwrap();
    assert!(!s.cap.drained());
}

#[test]
#[cfg(feature = "h2")]
fn goaway_and_retirement_belong_to_the_connection_that_sent_the_request() {
    let (mut w, first) = wired(h2);
    let connection = w.work.slot.connection();
    let mut call = w.sent(first, Body::empty());
    w.received(&SETTINGS).unwrap();
    // Last stream zero, NO_ERROR. The peer did not process our request.
    w.received(&GOAWAY).unwrap();
    assert_eq!(
        call.refusal(),
        ErrorKind::GoAway(straumr_http_core::h2::ErrorCode::NO_ERROR)
    );
    // The roots tests own the process observer. Check the sources of both
    // diagnostics here. The retiring capacity also supplies the pipe's ID.
    assert_eq!(w.work.session.wire.goaway_connection(), connection);
    assert_eq!(evidence(&call).connection(), Some(connection));
    let cap = w.entry.capacity();
    assert!(Arc::ptr_eq(&cap, &w.work.session.cap));
    let end = HttpConnectionEnd::Retired(Retirement::GoAway.into());
    assert_eq!(cap.close(None).unwrap().end, Some(end));
}

/// Whoever hears that the response was bad can send again at once, and is not to
/// get this connection.
#[test]
#[cfg(feature = "h2")]
fn a_connection_with_too_many_bad_responses_is_retired_before_the_caller_hears() {
    let (mut w, first) = wired(h2);
    w.received(&SETTINGS).unwrap();
    let mut next = Some(first);
    let burst = w.work.session.cfg.h2.get_reset_budget().burst;
    for n in 0..=burst {
        let place = next.take().expect("the connection takes one more");
        let mut call = w.sent(place, Body::empty());
        let [a, b, c, d] = (2 * n + 1).to_be_bytes();
        // A `:status` of two digits.
        let bad = [0, 0, 4, 1, 5, a, b, c, d, 8, 2, b'2', b'0'];
        let retired = w.released_first(&mut call, |w| w.received(&bad).unwrap());
        assert_eq!(retired, n == burst, "{n}");
        assert_eq!(call.refusal(), ErrorKind::Protocol);
        drop(call);
        next = w.entry.reserve(w.now);
    }
    assert!(next.is_none() && w.entry.leaving());
}

#[test]
#[cfg(feature = "h2")]
fn a_connection_that_can_open_no_more_streams_is_retired() {
    // The request that finds out is not told before the pool can know.
    let (mut w, first) = wired(h2);
    w.work.session.wire.use_up();
    let mut call = w.queue(first, Deadline::Never, Body::empty());
    assert!(w.released_first(&mut call, |w| assert!(w.work.session.take(w.now))));
    assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
    assert!(w.entry.leaving());
    let closed = w.entry.capacity().close(None).unwrap();
    let end = HttpConnectionEnd::Retired(Retirement::StreamsExhausted.into());
    assert_eq!((closed.end, closed.requests), (Some(end), 0));

    // The last request that can go out does, and is the last.
    let (mut w, first) = wired(|_, _, _| Last(false));
    let call = w.sent(first, Body::empty());
    assert_eq!(call.place.stage(), Stage::Admitted);
    assert!(w.entry.reserve(w.now).is_none() && w.entry.busy());
    drop(call);
    assert!(w.entry.leaving());
}

/// Takes one request and can never take another.
#[cfg(feature = "h2")]
struct Last(bool);
#[cfg(feature = "h2")]
impl Engine for Last {
    type Key = ();
    type Upload = ();
    const PROTOCOL: HttpProtocol = HttpProtocol::Http2;
    const RESET: Option<Retirement> = None;
    fn limit(&self) -> usize {
        2
    }
    fn begin_prepared(&mut self, _: JobId, _: &Prepared) -> Result<((), Option<()>)> {
        self.0 = true;
        Ok(((), None))
    }
    fn can_begin(&self) -> bool {
        !self.0
    }
    fn send(&mut self, (): (), _: &[u8], _: bool) -> Result<usize> {
        Ok(0)
    }
    fn reset(&mut self, (): ()) {}
    fn feed(&mut self, bytes: &[u8], _: bool, _: Reading) -> Result<usize> {
        Ok(bytes.len())
    }
    fn poll<'a>(&'a mut self, _: bool, _: Reading, _: &mut dyn FnMut(())) -> Result<Step<'a, ()>> {
        Ok(Step::NeedInput)
    }
    fn feed_eof(&mut self) -> Result<()> {
        Err(Error::new(crate::Reason::Truncated))
    }
    fn transmission(&self, _: Self::Key, body: bool) -> Transmission {
        let head = self.output().len();
        Transmission::Serial {
            head,
            tail: head,
            started: false,
            last: !body,
        }
    }
    fn output(&self) -> &[u8] {
        &[]
    }
    fn consume(&mut self, _: usize, _: Reading) {}
}

#[test]
fn idle_expiry_never_retires_a_reserved_connection() {
    let cfg = Arc::new(SessionConfig::from(&Config::default()));
    let timeout = cfg.idle_pool.unwrap().expect("finite test budget");
    let start = Reading::system();
    let step = Duration::from_secs(1);
    let wire = http1::H1Engine::new(&cfg, None);
    let (entry, first, _line) =
        Entry::open(connection(), HttpProtocol::Http1, wire.limit(), None, None);
    let mut s = Session::new(wire, cfg, entry.capacity(), Security::Hop(Hop::Plain));
    // Nothing to expire while the first caller holds the connection. Its
    // reservation is dropped unused, and only then does the time run.
    let until = |at: Reading| Some(Deadline::At(at));
    let never = Some(Deadline::Never);
    assert_eq!(s.tick(start + timeout * 2).unwrap(), never);
    // The pump now sleeps without a timer. Only the last lease's drop can
    // wake it to start one.
    let woken = Arc::new(Woken::default());
    s.cap.wake.register(&Arc::clone(&woken).into());
    drop(first);
    assert!(woken.0.load(SeqCst));
    let idle = start + timeout * 2;
    assert_eq!(s.tick(idle).unwrap(), until(idle + timeout));

    // Reserved and dropped between two looks: a new idle period.
    drop(entry.reserve_at(idle + step, Claim::Any).unwrap());
    let idle = idle + step;
    assert_eq!(s.tick(idle).unwrap(), until(idle + timeout));
    assert_eq!(s.tick(idle + step).unwrap(), until(idle + timeout));

    // The time is up just as a caller has the connection, and still when
    // its request is queued. The request is served.
    let late = idle + timeout;
    let just = late - Duration::from_nanos(1);
    let reservation = entry.reserve_at(just, Claim::Any).unwrap();
    assert_eq!(s.tick(late).unwrap(), never);
    let mut send = std::pin::pin!(reservation.start(
        Request::get("http://example.test/").build().unwrap(),
        OriginHost::from_url(Url::parse("http://example.test/").unwrap()).unwrap(),
        Deadlines {
            connect: Deadline::Never,
            total: Deadline::At(late + timeout)
        },
    ));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(send.as_mut().poll(&mut cx).is_pending());
    assert_eq!(s.tick(late).unwrap(), never);
    assert!(s.take(late));
    assert_eq!(s.active.len(), 1);

    // The response is complete and unread. Its body still counts against
    // the capacity, but the wire is idle and expires without its reader.
    s.written(s.wire.output().len(), late);
    s.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", late)
        .unwrap();
    assert!(s.active.is_empty());
    let Poll::Ready(Ok((_, body))) = send.as_mut().poll(&mut cx) else {
        panic!("no response head")
    };
    assert!(!entry.idle());
    assert!(entry.reserve(late).is_none());
    assert_eq!(s.tick(late).unwrap(), until(late + timeout));
    assert_eq!(s.tick(late + timeout).unwrap(), None);
    drop(body);
    assert!(entry.reserve(late).is_none());
}
