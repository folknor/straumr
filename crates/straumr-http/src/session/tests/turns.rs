//! Forward proxy readiness, login turns and request order.
use super::*;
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
    #[derive(Clone)]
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
        fn authorize(&mut self, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            assert!(self.asked.ready.load(SeqCst));
            Ok(PreparedForward {
                header: None,
                exchange: straumr_base::panics::Contained::new(Box::new(self.clone())),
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
            &mut self,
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
    let (mut w, first) = wired(|cfg, _, _| {
        http1::H1Engine::new(
            cfg,
            Some(straumr_base::panics::Contained::new(hook(&asked))),
        )
    });
    let mut cx = Context::from_waker(Waker::noop());
    let clock: straumr_base::Shared<dyn Clock> = straumr_test_support::HandClock::new().into();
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
    let (mut w, first) = wired(|cfg, _, _| {
        http1::H1Engine::new(
            cfg,
            Some(straumr_base::panics::Contained::new(hook(&asked))),
        )
    });
    let clock: straumr_base::Shared<dyn Clock> = straumr_test_support::HandClock::new().into();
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
        let (w, first) = wired(|cfg, _, _| {
            http1::H1Engine::new(
                cfg,
                Some(straumr_base::panics::Contained::new(hook(&asked))),
            )
        });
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
    let (mut w, first) = wired(|cfg, _, _| {
        http1::H1Engine::new(
            cfg,
            Some(straumr_base::panics::Contained::new(hook(&asked))),
        )
    });
    let clock: straumr_base::Shared<dyn Clock> = straumr_test_support::HandClock::new().into();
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
    let (w, first) = wired(|cfg, _, _| {
        http1::H1Engine::new(
            cfg,
            Some(straumr_base::panics::Contained::new(hook(&asked))),
        )
    });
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
        let (w, first) = wired(|cfg, _, _| {
            http1::H1Engine::new(
                cfg,
                Some(straumr_base::panics::Contained::new(hook(&asked))),
            )
        });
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
