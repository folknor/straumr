use super::*;
use straumr_base::time::Timeout;

/// The callers know at once. The peer is told after them and gets a moment to
/// read it. A request whose caller was told that it was not sent is not sent.
#[test]
#[cfg(feature = "h2")]
fn a_connection_that_fails_tells_the_peer_why() {
    // The first turn writes nothing, or everything, before the fault comes.
    for written in [false, true] {
        let (mut p, mut call) = pumped(h2, straumr_base::time::Timeout::Off, Body::bytes("abc"));
        p.script.0.lock().unwrap().writes = written;
        p.push(&SETTINGS);
        p.run();
        p.push(&BAD);
        p.turn();
        assert_eq!(call.refusal(), ErrorKind::Protocol);
        let sent = if written {
            Dispatch::Sent
        } else {
            Dispatch::NotSent
        };
        assert_eq!(evidence(&call).dispatch, sent);
        assert!(p.entry.leaving() && !p.done);
        p.script.0.lock().unwrap().writes = true;
        p.run();
        let frames = frames(&p.output());
        assert_eq!(frames[0].0, 4, "SETTINGS come first");
        assert_eq!(frames.iter().any(|frame| frame.0 == 1), written);
        // FRAME_SIZE_ERROR.
        let last = (7, 0, vec![0, 0, 0, 0, 0, 0, 0, 6]);
        assert_eq!(frames.last(), Some(&last));
        // It reads on until the peer ends as well.
        p.push(&SETTINGS);
        p.run();
        assert!(!p.done && p.script.0.lock().unwrap().input.is_empty());
        p.push(b"");
        p.run();
        assert!(p.done);
    }
}

#[test]
#[cfg(feature = "h2")]
fn a_goodbye_has_an_end() {
    let failed = |writes| {
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.script.0.lock().unwrap().writes = writes;
        p.push(&BAD);
        p.run();
        assert_eq!(call.refusal(), ErrorKind::Protocol);
        assert!(!p.done);
        p
    };
    // The peer reads nothing, or does not end.
    for writes in [false, true] {
        let mut p = failed(writes);
        p.script.0.lock().unwrap().now += FAREWELL_TIME;
        p.run();
        assert!(p.done);
    }
    // It sends on and on.
    let mut p = failed(true);
    for _ in 0..FAREWELL_BYTES / READ_BLOCK {
        assert!(!p.done);
        p.push(&[0; READ_BLOCK]);
        p.run();
    }
    assert!(p.done);
    // It is gone.
    let mut p = failed(false);
    {
        let mut script = p.script.0.lock().unwrap();
        script.writes = true;
        script.breaks = Some(Vec::new());
    }
    p.run();
    assert!(p.done);
}

/// A short first read leaves less than a block for the last one.
#[test]
#[cfg(feature = "h2")]
fn farewell_reads_only_the_remaining_allowance() {
    let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
    p.push(&SETTINGS);
    p.run();
    p.push(&BAD);
    p.push(b"x");
    for _ in 0..FAREWELL_BYTES / READ_BLOCK {
        p.push(&[0; READ_BLOCK]);
    }
    p.run();
    assert_eq!(call.refusal(), ErrorKind::Protocol);
    assert!(p.done);
    let script = p.script.0.lock().unwrap();
    assert_eq!(script.input.front().map(Vec::len), Some(1));
}

#[test]
#[cfg(feature = "h2")]
fn farewell_stops_when_its_time_is_up_even_with_ready_io() {
    for stalled in [false, true] {
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.script.0.lock().unwrap().writes = false;
        p.push(&BAD);
        p.run();
        assert_eq!(call.refusal(), ErrorKind::Protocol);
        assert!(!p.done);
        let before = p.output();
        {
            let mut script = p.script.0.lock().unwrap();
            script.writes = true;
            if stalled {
                script.stall_write = FAREWELL_TIME;
            } else {
                script.now += FAREWELL_TIME;
            }
        }
        p.push(b"x");
        p.run();
        assert!(p.done);
        assert_eq!(p.output() != before, stalled);
        assert_eq!(p.closes(), 0);
        assert_eq!(p.script.0.lock().unwrap().input.len(), 1);
    }
}

#[test]
#[cfg(feature = "h2")]
fn a_ping_timeout_is_told_to_the_peer() {
    let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
    p.push(&SETTINGS);
    p.run();
    for wait in [PING_INTERVAL, PING_TIMEOUT] {
        p.pass(wait);
        p.run();
    }
    assert_eq!(call.refusal(), ErrorKind::PingTimeout);
    let (kind, _, payload) = frames(&p.output()).pop().unwrap();
    assert_eq!((kind, &payload[..8]), (7, &[0; 8][..]));
    assert_eq!(&payload[8..], b"ping timeout");
}

const NO_CONTENT: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
/// One request was answered, and nobody uses the connection.
fn pooled() -> Pumped {
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    p.push(NO_CONTENT);
    p.run();
    drop(call.answer().unwrap());
    p.run();
    assert!(p.entry.idle() && !p.done);
    p
}

#[test]
fn an_interrupted_close_is_not_retried_after_the_deadline() {
    let mut p = pooled();
    let clock = p.script.clone();
    p.script.0.lock().unwrap().at_close = Some(Box::new(move || {
        clock.0.lock().unwrap().now += FAREWELL_TIME;
    }));
    p.interrupt(Interruptions {
        close: 1,
        ..Default::default()
    });
    p.entry.capacity().drain(Retirement::PoolClosed);
    p.run();
    assert!(p.done);
    assert_eq!(p.interrupted().close, 1);
    assert_eq!(p.closes(), 0);
}

fn idle_time() -> Duration {
    Config::default()
        .idle_pool
        .unwrap()
        .timeout
        .get()
        .expect("finite test budget")
}

/// Over TLS that is what tells the peer that nothing is missing. It asks for no
/// answer to it, and is not said of a transport that has failed.
#[test]
fn every_end_closes_a_transport_that_still_works() {
    let ended = |mut p: Pumped, closes, how| {
        p.run();
        assert!(p.done, "{how}");
        assert_eq!(p.closes(), closes, "{how}");
        p.output()
    };
    let p = pooled();
    let sent = p.output();
    p.pass(idle_time());
    assert_eq!(ended(p, 1, "expired"), sent);
    for reason in [Retirement::EvictedForHost, Retirement::PoolClosed] {
        let p = pooled();
        p.entry.capacity().drain(reason);
        assert_eq!(ended(p, 1, "retired"), sent);
    }
    let p = pooled();
    p.push(b"");
    assert_eq!(ended(p, 1, "the peer was first"), sent);
    let p = pooled();
    p.push(b"x");
    assert_eq!(ended(p, 1, "HTTP/1.1 has nothing to say of a fault"), sent);
    let p = pooled();
    p.script.0.lock().unwrap().ends = Some(TlsError::BadRecordMac);
    assert_eq!(ended(p, 0, "a failed read"), sent);
    let (mut p, call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    drop(call);
    assert_eq!(ended(p, 1, "given up"), sent);
    // The answer is read all the same, and what comes behind it changes nothing.
    for behind in [&b""[..], b"x"] {
        let (p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        p.script.0.lock().unwrap().breaks = Some(vec![NO_CONTENT.to_vec(), behind.to_vec()]);
        assert!(ended(p, 0, "a failed write").is_empty());
        call.answer().unwrap();
    }

    #[cfg(feature = "h2")]
    {
        // Nothing of it goes to a peer that has ended in the middle of a frame.
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.push(&H2_HEAD[..4]);
        p.push(b"");
        let output = ended(p, 1, "cut off");
        assert!(frames(&output).iter().all(|frame| frame.0 != 7));
        assert_eq!(call.refusal(), ErrorKind::Truncated);
        let (mut p, call) = pumped(h2, Timeout::Off, Body::empty());
        p.push(&SETTINGS);
        p.push(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);
        p.run();
        drop(call);
        p.entry.capacity().drain(Retirement::PoolClosed);
        let output = ended(p, 1, "HTTP/2 retired");
        assert!(frames(&output).iter().all(|frame| frame.0 != 7));
    }
}

#[test]
fn a_goodbye_goes_on_for_a_moment_if_nobody_is_held_up() {
    let leaving = |early| {
        let mut p = pooled();
        p.script.0.lock().unwrap().early = early;
        p.entry.capacity().drain(Retirement::PoolClosed);
        p.run();
        assert_eq!((p.closes(), p.done), (1, early == 0));
        p
    };
    leaving(0);
    // It takes a second attempt, before the time is up and too late.
    let last = FAREWELL_TIME - Duration::from_nanos(1);
    for (passed, closes) in [(last, 2), (FAREWELL_TIME, 1)] {
        let mut p = leaving(1);
        p.script.0.lock().unwrap().now += passed;
        p.run();
        assert_eq!((p.closes(), p.done), (closes, true));
    }
    // Somebody needs the slot, and the time stands still.
    let mut p = leaving(usize::MAX);
    let slot = p.slots.claim().unwrap();
    assert!(!p.woken.0.load(SeqCst));
    let mut wait = std::pin::pin!(slot.wait());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    assert!(p.woken.0.load(SeqCst));
    p.run();
    assert_eq!((p.closes(), p.done), (1, true));
    assert!(slot.granted());
    // Somebody comes for it during the one attempt.
    let mut p = pooled();
    let came = Arc::new(std::sync::Mutex::new(None));
    {
        let (slots, came) = (Arc::clone(&p.slots), Arc::clone(&came));
        let mut script = p.script.0.lock().unwrap();
        script.early = usize::MAX;
        script.at_close = Some(Box::new(move || *came.lock().unwrap() = slots.claim()));
    }
    p.entry.capacity().drain(Retirement::PoolClosed);
    p.run();
    assert_eq!((p.closes(), p.done), (1, true));
    assert!(came.lock().unwrap().take().unwrap().granted());
}

#[derive(Default)]
struct Asked {
    count: std::sync::atomic::AtomicUsize,
    ready: AtomicBool,
    waker: std::sync::Mutex<Option<Waker>>,
    /// How many of those it was asked for are there.
    held: Arc<()>,
}
impl Asked {
    fn held(&self) -> usize {
        Arc::strong_count(&self.held) - 1
    }
}
/// A proxy that says when it is ready.
fn hook(asked: &Arc<Asked>) -> Box<dyn ForwardProxy> {
    struct Hook {
        asked: Arc<Asked>,
        _held: Arc<()>,
    }
    impl ForwardRequest for Hook {
        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
            self.asked.count.fetch_add(1, SeqCst);
            *self.asked.waker.lock().unwrap() = Some(cx.waker().clone());
            if self.asked.ready.load(SeqCst) {
                return Poll::Ready(());
            }
            Poll::Pending
        }
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            assert!(self.asked.ready.load(SeqCst));
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Hook {
        fn before_first_write(
            &mut self,
            _: straumr_dial::UnsentHead<'_>,
        ) -> ConnectResult<straumr_dial::BeforeWrite> {
            self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
        }
        fn before_write(&mut self) -> ConnectResult<()> {
            Ok(())
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> ConnectResult<()> {
            Ok(())
        }
    }
    let asked = Arc::clone(asked);
    forwards(move || {
        Box::new(Hook {
            asked: Arc::clone(&asked),
            _held: Arc::clone(&asked.held),
        })
    })
}

/// Another thread can queue it when the pump has just seen that there is none.
#[test]
fn a_request_that_comes_between_two_looks_waits_for_the_proxy_too() {
    let asked = Arc::<Asked>::default();
    let (mut w, first) = wired(|cfg, _, _| http1::H1Engine::new(cfg, Some(hook(&asked))));
    let mut cx = Context::from_waker(Waker::noop());
    let clock: Arc<dyn Clock> = straumr_test_support::HandClock::new();
    let now = straumr_base::time::now(clock.as_ref());
    let (ready, _) = w.work.session.poll_next(&mut cx, &clock);
    let end = Deadline::after(now, Duration::from_secs(5));
    let _call = w.queue(first, end, Body::empty());
    let s = &mut w.work.session;
    assert!(!s.begin_next(now, ready));
    assert_eq!(s.poll_next(&mut cx, &clock), (Ready::Nobody, end));
    asked.ready.store(true, SeqCst);
    let ready = Ready::Only(JobId::FIRST);
    assert_eq!(s.poll_next(&mut cx, &clock), (ready, Deadline::Never));
    assert!(s.begin_next(now, ready));
    assert_eq!(s.active.len(), 1);
}

/// What the proxy has made ready is for one request, with its own time and target. Its caller can
/// go at any moment, and another can have its place before the pump looks again.
#[test]
fn what_is_ready_for_one_request_is_never_used_for_another() {
    let asked = Arc::<Asked>::default();
    asked.ready.store(true, SeqCst);
    let (mut w, first) = wired(|cfg, _, _| http1::H1Engine::new(cfg, Some(hook(&asked))));
    let clock: Arc<dyn Clock> = straumr_test_support::HandClock::new();
    let mut cx = Context::from_waker(Waker::noop());
    let gone = w.queue(first, Deadline::Never, Body::empty());
    let (ready, _) = w.work.session.poll_next(&mut cx, &clock);
    assert_eq!((ready, asked.held()), (Ready::Only(JobId::FIRST), 1));
    drop(gone);
    let next = w.entry.reserve(w.now).unwrap();
    let _call = w.queue(next, Deadline::Never, Body::empty());
    let s = &mut w.work.session;
    assert!(!s.begin_next(w.now, ready), "that one was not asked for");
    assert_eq!(asked.held(), 1);
    s.tidy();
    assert_eq!(asked.held(), 0);
    let (ready, _) = s.poll_next(&mut cx, &clock);
    assert_eq!((ready, asked.held()), (Ready::Only(JobId::SECOND), 1));
    assert!(s.begin_next(w.now, ready));
    assert_eq!(
        (s.active.len(), asked.held()),
        (1, 1),
        "the exchange has it"
    );
}

/// It can be the turn with a password, which others wait for: also the caller that hears of the
/// refusal, in its waker, and whoever is told that the runtime is gone.
#[test]
fn nobody_hears_of_a_refusal_before_the_proxy_has_let_go() {
    struct Hears(Arc<Asked>, std::sync::OnceLock<usize>);
    impl std::task::Wake for Hears {
        fn wake(self: Arc<Self>) {
            self.1.get_or_init(|| self.0.held());
        }
    }
    #[derive(Clone, Copy, Debug)]
    enum Ends {
        Late,
        Closed,
        TakenDown,
    }
    for ends in [Ends::Late, Ends::Closed, Ends::TakenDown] {
        let asked = Arc::<Asked>::default();
        let (w, first) = wired(|cfg, _, _| http1::H1Engine::new(cfg, Some(hook(&asked))));
        let total = Duration::from_secs(5);
        let end = w.now + total;
        let mut p = pump_of(w);
        let mut call = queued(first, end.into(), Body::empty());
        p.run();
        assert_eq!(asked.held(), 1);
        let hears = Arc::new(Hears(Arc::clone(&asked), std::sync::OnceLock::new()));
        let waker = Arc::clone(&hears).into();
        let polled = call.sending.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        match ends {
            Ends::Late => p.pass(total),
            Ends::Closed => p.entry.capacity().drain(Retirement::PeerClosed),
            Ends::TakenDown => p.pump = Box::pin(std::future::pending()),
        }
        p.run();
        assert_eq!(hears.1.get(), Some(&0), "{ends:?}");
    }
}

/// The same for one that takes the place of the request that the proxy was asked for, and is too
/// late itself.
#[test]
fn a_refusal_in_the_place_of_another_request_finds_the_turn_free() {
    struct Hears(Arc<Asked>, std::sync::OnceLock<usize>);
    impl std::task::Wake for Hears {
        fn wake(self: Arc<Self>) {
            self.1.get_or_init(|| self.0.held());
        }
    }
    let asked = Arc::<Asked>::default();
    asked.ready.store(true, SeqCst);
    let (mut w, first) = wired(|cfg, _, _| http1::H1Engine::new(cfg, Some(hook(&asked))));
    let clock: Arc<dyn Clock> = straumr_test_support::HandClock::new();
    let gone = w.queue(first, Deadline::Never, Body::empty());
    let mut cx = Context::from_waker(Waker::noop());
    let (ready, _) = w.work.session.poll_next(&mut cx, &clock);
    drop(gone);
    let next = w.entry.reserve(w.now).unwrap();
    let mut call = w.queue(next, w.now.into(), Body::empty());
    let hears = Arc::new(Hears(Arc::clone(&asked), std::sync::OnceLock::new()));
    let waker = Arc::clone(&hears).into();
    let polled = call.sending.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(polled.is_pending());
    assert!(w.work.session.begin_next(w.now, ready));
    assert_eq!(hears.1.get(), Some(&0));
}

/// Each has its own, and the connection stays for the next whatever it was that ended.
#[test]
fn a_forwarding_connection_takes_one_request_after_the_other() {
    let asked = Arc::<Asked>::default();
    asked.ready.store(true, SeqCst);
    let (w, first) = wired(|cfg, _, _| http1::H1Engine::new(cfg, Some(hook(&asked))));
    let mut p = pump_of(w);
    let mut place = Some(first);
    for number in 1..=3 {
        let mut call = queued(place.take().unwrap(), Deadline::Never, Body::empty());
        p.run();
        let output = String::from_utf8(p.output()).unwrap();
        assert_eq!(output.matches("POST http://example.test/ ").count(), number);
        assert!(!output.contains("onnection: close"), "{output}");
        assert_eq!(asked.held(), 1);
        p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
        p.run();
        assert_eq!((asked.held(), p.done), (0, false), "it is told of the end");
        drop(call.answer().unwrap());
        place = p.entry.reserve(p.script.time());
    }
}

/// The proxy is asked once there is a request, which waits in the queue until then. All
/// that can end that wait does so without its caller.
#[test]
fn a_request_waits_for_a_proxy_to_be_ready() {
    #[derive(Clone, Copy, Debug)]
    enum Ends {
        Ready,
        Late,
        GivenUp,
        Closed,
    }
    for ends in [Ends::Ready, Ends::Late, Ends::GivenUp, Ends::Closed] {
        let asked = Arc::<Asked>::default();
        let (w, first) = wired(|cfg, _, _| http1::H1Engine::new(cfg, Some(hook(&asked))));
        let total = Duration::from_secs(5);
        let end = w.now + total;
        let mut p = pump_of(w);
        p.run();
        assert_eq!(asked.count.load(SeqCst), 0, "there is no request yet");
        let mut call = queued(first, end.into(), Body::empty());
        p.run();
        assert!(asked.count.load(SeqCst) > 0 && p.output().is_empty());
        assert!(!p.done && call.pipe.progress.dispatch() != Dispatch::Sent);
        assert_eq!(p.script.0.lock().unwrap().sleeps, Some(end));
        match ends {
            Ends::Ready => {
                asked.ready.store(true, SeqCst);
                asked.waker.lock().unwrap().take().unwrap().wake();
                assert!(p.woken.0.load(SeqCst), "nobody hears of it");
                p.run();
                assert!(p.output().starts_with(b"POST http://example.test/ "));
                continue;
            }
            Ends::Late => {
                p.pass(total);
                p.run();
                assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
                assert!(evidence(&call).unprocessed);
            }
            Ends::GivenUp => {
                drop(call);
                let before = asked.count.load(SeqCst);
                p.run();
                assert_eq!(asked.count.load(SeqCst), before);
                assert_eq!(asked.held(), 0, "it holds a turn");
            }
            Ends::Closed => {
                p.entry.capacity().drain(Retirement::PeerClosed);
                p.run();
                assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
                assert!(evidence(&call).unprocessed);
                assert!(p.done);
                assert_eq!(asked.held(), 0, "it holds a turn");
            }
        }
        assert!(p.output().is_empty(), "{ends:?}");
    }
}

/// What it holds can be a password that another connection waits to try. That
/// may not happen while something of the head can still go out.
#[test]
fn a_goodbye_does_not_keep_what_a_proxy_login_holds() {
    type Socket = Arc<std::sync::OnceLock<std::sync::Weak<std::sync::Mutex<Scripted>>>>;
    struct Hook {
        socket: Socket,
        /// Whether the pump still had the socket when this was dropped.
        dropped: Arc<std::sync::OnceLock<bool>>,
    }
    impl Drop for Hook {
        fn drop(&mut self) {
            // The test has one, and so does the clock while the pump runs.
            let socket = self.socket.get().unwrap().strong_count() > 1;
            self.dropped.set(socket).unwrap();
        }
    }
    impl ForwardRequest for Hook {
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Hook {
        fn before_first_write(
            &mut self,
            _: straumr_dial::UnsentHead<'_>,
        ) -> ConnectResult<straumr_dial::BeforeWrite> {
            self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
        }
        fn before_write(&mut self) -> ConnectResult<()> {
            Ok(())
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> ConnectResult<()> {
            Ok(())
        }
    }
    // How much of the head is taken, if there is a request at all, and whether the
    // task is taken down.
    for (taken, cancelled) in [
        (None, false),
        (Some(0), false),
        (Some(3), false),
        (Some(usize::MAX), false),
        (Some(3), true),
    ] {
        let (socket, dropped) = (Socket::default(), Arc::default());
        let hook = Box::new(Hook {
            socket: Arc::clone(&socket),
            dropped: Arc::clone(&dropped),
        });
        let (w, first) = wired(|cfg, _, _| http1::H1Engine::new(cfg, Some(forwards_one(hook))));
        let mut p = pump_of(w);
        assert!(socket.set(Arc::downgrade(&p.script.0)).is_ok());
        {
            let mut script = p.script.0.lock().unwrap();
            script.room = taken.unwrap_or(0);
            script.early = usize::MAX;
        }
        let call = taken.map(|_| queued(first, Deadline::Never, Body::empty()));
        p.run();
        assert!(!p.done && dropped.get().is_none());
        let output = p.output();
        // From here on it would take the rest.
        p.script.0.lock().unwrap().room = usize::MAX;
        if cancelled {
            p.pump = Box::pin(std::future::pending());
            assert_eq!(dropped.get(), Some(&false));
            continue;
        }
        drop(call);
        p.entry.capacity().drain(Retirement::PoolClosed);
        p.run();
        assert_eq!(p.closes(), 1);
        let unsent = taken.unwrap_or(0) == 0;
        assert_eq!(p.done, !unsent, "{taken:?}");
        assert_eq!(dropped.get(), Some(&unsent), "{taken:?}");
        assert_eq!(p.output(), output, "{taken:?}");
    }
}
