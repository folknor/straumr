//! Requests that wait their turn, and what else an application waits for on the
//! blocking server: without a thread, and not past the end of the connection.
#![cfg(feature = "web")]
use std::{
    io::{ErrorKind, Read, Write},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use straumr_server::{
    BodyLimit, Cancelled, FailureCause, FinalStatus, ListenerEvent, Method, Phase, Response,
    web::{App, Concurrency, ManualQueueClock, NoPlace, Refusal, Request, blocking::Server},
};
use straumr_test_host::{Peer, read_head};
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually, patience};

use crate::support;
use support::BEYOND;

const SHORT: Duration = Duration::from_millis(150);

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
}
fn post(path: &str, head: &str, body: &str) -> String {
    let n = body.len();
    format!(
        "POST {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: {n}\r\n{head}\r\n{body}"
    )
}
fn answer(peer: &mut Peer) -> String {
    let mut out = String::new();
    peer.read_to_string(&mut out).unwrap();
    out
}
#[track_caller]
fn status(peer: &mut Peer, status: u16) -> String {
    let out = answer(peer);
    assert!(out.starts_with(&format!("HTTP/1.1 {status}")), "{out}");
    out
}

/// A handler that says when it runs, and returns once it is told to.
fn held() -> (
    impl Fn() + Clone + Send + Sync + 'static,
    Receiver<()>,
    Sender<()>,
) {
    let (entered, seen) = mpsc::channel();
    let (release, gate) = mpsc::channel::<()>();
    let gate = std::sync::Arc::new(std::sync::Mutex::new(gate));
    let hold = move || {
        entered.send(()).unwrap();
        gate.lock().unwrap().recv_timeout(patience()).unwrap();
    };
    (hold, seen, release)
}
/// Nothing more has run. The app that could have told of it is gone with its server.
#[track_caller]
fn nothing_more<T: std::fmt::Debug + PartialEq>(seen: &Receiver<T>) {
    let last = seen.recv_timeout(patience());
    assert_eq!(last, Err(RecvTimeoutError::Disconnected));
}

/// Polling acquire even once can take the last slot from a concurrent request.
/// Count registered waits instead. Each limit has its own clock, which never
/// advances, so the waits cannot expire.
fn observed_queue(capacity: usize) -> (Concurrency, ManualQueueClock) {
    let clock = ManualQueueClock::new(Instant::now());
    let limit = Concurrency::new(1).queue_clock(
        clock.clone(),
        capacity,
        straumr_base::time::Timeout::After(BEYOND),
    );
    (limit, clock)
}

#[test]
fn observing_the_last_slot_leaves_it_for_the_upload() {
    let (limit, clock) = observed_queue(1);
    let place = limit.acquire_blocking().unwrap();
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(3),
        straumr_server::web::Handler::collected_bytes(&limit, |_, body| {
            Response::new(FinalStatus::OK).body(body)
        }),
    );
    let server = crate::start(Server::new(app));
    let whole = post("/", "Expect: 100-continue\r\n", "abc");
    let (head, body) = whole.split_at(whole.len() - 3);

    // Stop a poll-once probe between joining the queue and dropping the
    // future. The upload loses its only slot even though the probe never runs.
    let mut probe = Box::pin(limit.acquire());
    assert!(futures_lite::future::block_on(futures_lite::future::poll_once(&mut probe)).is_none());
    assert_eq!(clock.pending(), 1);
    status(&mut server.send(head), 503);
    drop(probe);

    assert_eq!(clock.pending(), 0);
    let mut peer = server.send(head);
    let reply = read_head(&mut peer);
    assert!(reply.starts_with("HTTP/1.1 100"), "{reply}");
    assert_eq!(clock.pending(), 0, "the upload has yet to join the queue");
    peer.write_all(body.as_bytes()).unwrap();
    eventually("the uploaded body to wait", || clock.pending() == 1);
    drop(place);
    assert!(status(&mut peer, 200).ends_with(body));
    server.finish();
}

// They share the places of one limit, and have no thread while they wait. No
// worker is there for them either: they go on where the connection is.
straumr_test_wait::isolated_test!(routes_share_a_limit_and_wait_without_a_thread, shared_limit);

fn shared_limit() {
    const WAITING: usize = 24;
    let (limit, clock) = observed_queue(WAITING);
    let (hold, seen, release) = held();
    let mut app = App::default();
    app.max_workers(0);
    app.routes
        .layer(|req, next| async move { next.run(req).await });
    let first = hold.clone();
    app.routes.add(
        Method::GET,
        "/one",
        BodyLimit(0),
        straumr_server::web::Handler::limited(&limit, move |_| {
            first();
            Response::text(FinalStatus::OK, "one")
        }),
    );
    app.routes.add(
        Method::POST,
        "/two",
        BodyLimit(9),
        straumr_server::web::Handler::collected_bytes(&limit, move |mut req: Request, body| {
            hold();
            // The bytes are beside it, and nothing is left in it.
            assert!(futures_lite::future::block_on(req.body_is_over()));
            Response::new(FinalStatus::OK).body(body)
        }),
    );
    let mut server = Server::new(app);
    server.worker_idle_timeout = straumr_base::time::Timeout::After(Duration::from_millis(20));
    let server = crate::start(server);
    let mut running = server.send(get("/one"));
    seen.recv_timeout(patience()).unwrap();
    let mut waiting: Vec<_> = (0..WAITING)
        .map(|n| {
            server.send(&if n % 2 == 0 {
                get("/one")
            } else {
                post("/two", "", "two")
            })
        })
        .collect();
    eventually("all of them to wait", || clock.pending() == WAITING);
    // This process has only this pool, with one handler still running.
    eventually("the threads to go", || {
        straumr_test_host::live_threads(straumr_test_host::ThreadRole::Worker)
            .is_none_or(|workers| workers.initial().get() <= WAITING / 2)
    });
    status(&mut server.send(get("/one")), 503);
    // And does not ask for an upload that it has no room for.
    let head = "Expect: 100-continue\r\n";
    let mut refused = server.send(post("/two", head, "two").strip_suffix("two").unwrap());
    status(&mut refused, 503);
    for _ in 0..WAITING {
        assert!(seen.try_recv().is_err(), "two at once");
        release.send(()).unwrap();
        seen.recv_timeout(patience()).unwrap();
    }
    release.send(()).unwrap();
    assert!(status(&mut running, 200).ends_with("one"));
    for (n, peer) in waiting.iter_mut().enumerate() {
        let body = if n % 2 == 0 { "one" } else { "two" };
        assert!(status(peer, 200).ends_with(body));
    }
    server.finish();
}
trait Over {
    async fn body_is_over(&mut self) -> bool;
}
impl Over for Request {
    async fn body_is_over(&mut self) -> bool {
        use futures_lite::AsyncReadExt;
        matches!(self.reader().read(&mut [0; 4]).await, Ok(0))
    }
}

#[test]
fn a_wait_that_takes_too_long_is_a_503() {
    let start = Instant::now();
    let clock = ManualQueueClock::new(start);
    let limit = Concurrency::new(1).queue_clock(
        clock.clone(),
        9,
        straumr_base::time::Timeout::After(SHORT),
    );
    let place = limit.acquire_blocking().unwrap();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::limited(&limit, |_| Response::new(FinalStatus::NO_CONTENT)),
    );
    let server = crate::start(Server::new(app));
    let mut peers = [server.send(get("/")), server.send(get("/"))];
    eventually("both queue timers", || clock.pending() == 2);
    clock.advance_to(start + SHORT);
    for peer in &mut peers {
        status(peer, 503);
    }
    assert_eq!(clock.pending(), 0);
    drop(place);
    status(&mut server.send(get("/")), 204);
    server.finish();
}

/// A slow client has its place only once it has sent everything, and one that
/// fails to never has any.
#[test]
fn an_upload_is_received_before_the_wait() {
    // The slow one takes up room to wait.
    let limit = Concurrency::new(1).queue(1, straumr_base::time::Timeout::After(BEYOND));
    let (ran, seen) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(5),
        straumr_server::web::Handler::collected_bytes(&limit, move |_, body| {
            ran.send(body.len()).unwrap();
            Response::new(FinalStatus::OK).body(body)
        }),
    );
    let server = crate::start(Server::new(app));
    let whole = post("/", "Expect: 100-continue\r\n", "abcde");
    let (head, body) = whole.split_at(whole.len() - 5);
    let mut slow = server.send(head);
    // Somebody waits for the upload, and the other one comes in the middle of it.
    assert!(read_head(&mut slow).starts_with("HTTP/1.1 100"));
    let (begun, rest) = body.split_at(3);
    slow.write_all(begun.as_bytes()).unwrap();
    assert!(status(&mut server.send(post("/", "", "abc")), 200).ends_with("abc"));
    assert_eq!(seen.recv_timeout(patience()).unwrap(), 3);
    slow.write_all(rest.as_bytes()).unwrap();
    assert!(status(&mut slow, 200).ends_with("abcde"));
    assert_eq!(seen.recv_timeout(patience()).unwrap(), 5);

    let chunked = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    status(
        &mut server.send(format!("{chunked}6\r\nabcdef\r\n0\r\n\r\n")),
        413,
    );
    status(&mut server.send(format!("{chunked}nothex\r\n")), 400);
    status(&mut server.send(post("/", "", "abcdef")), 413);
    drop(limit.acquire_blocking().unwrap());
    server.finish();
    nothing_more(&seen);
}

/// The place is taken without a worker, which only the call itself needs.
#[cfg(feature = "tokio")]
#[test]
fn whoever_waits_on_tokio_takes_no_worker_and_may_leave() {
    let limit = Concurrency::new(1).queue(2, straumr_base::time::Timeout::After(BEYOND));
    let mut app = App::default();
    app.max_workers(1);
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(9),
        straumr_server::web::Handler::collected_bytes(&limit, |_, body| {
            Response::new(FinalStatus::OK).body(body)
        }),
    );
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| Response::new(FinalStatus::NO_CONTENT)),
    );
    // Without a timer of its own.
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let ask = |method, body: &str| {
        let request = Request::build(method, "/").header("host", "a");
        app.call(request.body(body).unwrap())
    };
    rt.block_on(async {
        let place = limit.acquire().await.unwrap();
        let mut waits = Box::pin(ask(Method::POST, "abc"));
        let mut leaves = Box::pin(ask(Method::POST, "abc"));
        for turn in [&mut leaves, &mut waits] {
            assert!(futures_lite::future::poll_once(turn).await.is_none());
        }
        // Both are in the queue, and that is all it takes.
        let full = limit.acquire().await.unwrap_err();
        assert!(matches!(full, NoPlace::Full));
        assert_eq!(ask(Method::GET, "").await.response().status(), 204);
        drop(leaves);
        drop(place);
        let reply = waits.await;
        assert_eq!(reply.response().status(), 200);
        assert_eq!(reply.body_bytes(), Some(&b"abc"[..]));
    });
}

/// Whoever has left waits no longer: the only place to wait is free again, and
/// nothing is done for it.
#[test]
fn a_client_that_leaves_gives_up_its_place_in_the_queue() {
    use straumr_server::web::OnDisconnect;
    let (limit, clock) = observed_queue(1);
    let place = limit.acquire_blocking().unwrap();
    let (ran, seen) = mpsc::channel();
    let mut app = App::default();
    let sent = ran.clone();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::limited(&limit, move |_| {
            sent.send("sync").unwrap();
            Response::new(FinalStatus::NO_CONTENT)
        }),
    );
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(9),
        straumr_server::web::Handler::collected_bytes(&limit, move |_, _| {
            ran.send("collected").unwrap();
            Response::new(FinalStatus::NO_CONTENT)
        }),
    );
    let mut server = Server::new(app);
    server.config.on_disconnect = OnDisconnect::EndRequest;
    let server = crate::start(server);
    let waits_for = |count| {
        eventually(&format!("{count} queued"), || clock.pending() == count);
    };
    for request in [get("/"), post("/", "", "abc"), get("/")] {
        let peer = server.send(&request);
        waits_for(1);
        drop(peer);
        waits_for(0);
    }
    let mut last = server.send(post("/", "", "abc"));
    waits_for(1);
    drop(place);
    status(&mut last, 204);
    assert_eq!(seen.recv_timeout(patience()).unwrap(), "collected");
    server.finish();
    nothing_more(&seen);
}

/// Sends when it is dropped, and may panic then.
struct Dropped(Sender<()>, bool);
impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.send(()).unwrap();
        assert!(!self.1, "test destructor panic");
    }
}

/// One that knows nothing of any limit. It has no thread, and the server ends it
/// with the connection: at the end of its time, or of the drain time.
#[test]
fn an_async_handler_that_never_ends_goes_with_its_connection() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        Time,
        Drain,
        Abort,
        Panic,
    }
    for (end, body) in [End::Time, End::Drain, End::Abort, End::Panic]
        .into_iter()
        .flat_map(|end| [(end, false), (end, true)])
    {
        let (entered, seen) = mpsc::channel();
        let (tx, dropped) = mpsc::channel();
        let mut app = App::default();
        for method in [Method::GET, Method::POST] {
            let (entered, tx) = (entered.clone(), tx.clone());
            app.routes.add(
                method,
                "/",
                BodyLimit(9),
                straumr_server::web::Handler::future(move |mut req| {
                    let guard = Dropped(tx.clone(), end == End::Panic);
                    let entered = entered.clone();
                    async move {
                        let _guard = guard;
                        assert!(body || req.body_is_over().await);
                        entered.send(()).unwrap();
                        std::future::pending::<Response>().await
                    }
                }),
            );
        }
        let (tx, events) = mpsc::sync_channel(8);
        let mut server = Server::new(app).with_events(tx);
        server.admission.drain_timeout = straumr_base::time::Timeout::After(SHORT);
        server.worker_idle_timeout = straumr_base::time::Timeout::After(Duration::from_millis(20));
        let clock = HandClock::new();
        if end == End::Time {
            server.config.transport.connection_timeout = straumr_base::time::Timeout::After(SHORT);
            server.config.transport.clocks.monotonic = Some(clock.handle());
        }
        let server = crate::start(server);
        let start = Instant::now();
        let mut peer = server.send(&if body { post("/", "", "abc") } else { get("/") });
        seen.recv_timeout(patience()).unwrap();
        match end {
            End::Time => clock.advance(SHORT),
            End::Drain | End::Panic => server.stop.shutdown(),
            End::Abort => server.stop.abort(),
        }
        dropped.recv_timeout(patience()).expect("it is still there");
        if matches!(end, End::Drain | End::Panic) {
            assert!(start.elapsed() >= SHORT);
        }
        let mut rest = Vec::new();
        let read = peer.read_to_end(&mut rest);
        assert!(rest.is_empty(), "{end:?} {body} {read:?}");
        // The serving thread is not the one that panics.
        if end == End::Time {
            server.finish();
        } else {
            server.ended();
        }
        let mut events = support::without_the_end(events);
        // It is told once.
        assert_eq!(events.len(), 1, "{end:?} {body}: {events:?}");
        let event = events.remove(0);
        let told = match &event {
            ListenerEvent::Failure { phase, cause, .. } => Some((*phase, *cause)),
            _ => None,
        };
        let cancelled = |phase, reason| Some((phase, FailureCause::Cancelled(reason)));
        match end {
            End::Time => assert_eq!(
                told,
                cancelled(Phase::Connection, Cancelled::ConnectionDeadline)
            ),
            End::Drain => assert_eq!(told, cancelled(Phase::Handler, Cancelled::DrainExpired)),
            End::Abort => assert_eq!(told, cancelled(Phase::Handler, Cancelled::Forced)),
            End::Panic => assert!(matches!(event, ListenerEvent::Panicked { .. })),
        }
    }
}

/// Woken from anywhere, any number of times, also before it has let go of its
/// thread. Synchronous code after that still runs in place.
#[test]
fn an_async_wait_goes_on_when_it_is_woken() {
    let mut app = App::default();
    app.max_workers(0);
    let (workers, spawned) = mpsc::channel();
    app.routes.layer(move |req, next| {
        let workers = workers.clone();
        async move {
            for wait in 0..20 {
                let (worker, rx) = async_channel(wait);
                workers.send(worker).unwrap();
                rx.await;
            }
            next.run(req).await
        }
    });
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(9),
        straumr_server::web::Handler::blocking(|req: Request| {
            let body = req.body().blocking().collect(BodyLimit(9)).unwrap();
            Response::new(FinalStatus::OK).body(body)
        }),
    );
    let server = crate::start(Server::new(app));
    let mut peers: Vec<_> = (0..16).map(|_| server.send(post("/", "", "abc"))).collect();
    for peer in &mut peers {
        assert!(status(peer, 200).ends_with("abc"));
    }
    server.finish();
    // Joining inside the layer would block the poller under test.
    for worker in spawned.try_iter() {
        straumr_test_wait::joined("waker", patience(), worker);
    }
}
/// A wait that another thread ends, at once or a little later.
fn async_channel(wait: u64) -> (JoinHandle<()>, impl Future<Output = ()> + Send) {
    use std::{
        sync::{Arc, Mutex},
        task::{Poll, Waker},
    };
    #[derive(Default)]
    struct Shared {
        done: bool,
        waker: Option<Waker>,
    }
    let shared = Arc::<Mutex<Shared>>::default();
    let ours = Arc::clone(&shared);
    let thread = thread::spawn(move || {
        // real-time: the moments of a race with whoever waits, all of them right.
        thread::sleep(Duration::from_micros(wait % 4 * 100));
        let mut shared = ours.lock().unwrap();
        shared.done = true;
        // Under a lock, which whoever is woken needs.
        if let Some(waker) = shared.waker.take() {
            waker.wake_by_ref();
            waker.wake();
        }
    });
    let done = std::future::poll_fn(move |cx| {
        let mut shared = shared.lock().unwrap();
        if shared.done {
            return Poll::Ready(());
        }
        shared.waker = Some(cx.waker().clone());
        Poll::Pending
    });
    (thread, done)
}

/// The kind of a refusal that a handler passes on is not taken for a failure.
#[test]
fn a_handler_without_a_place_answers_503() {
    let limit = Concurrency::new(0);
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            let place = limit.acquire_blocking()?;
            drop(place);
            std::io::Result::Ok(Response::new(FinalStatus::NO_CONTENT))
        }),
    );
    let request = Request::build(Method::GET, "/").header("host", "a");
    let reply = app.call_blocking(request.body("").unwrap());
    assert_eq!(reply.response().status(), 503);
    assert_eq!(
        reply.outcome().failure().map(std::io::Error::kind),
        None::<ErrorKind>
    );
    let refusal = reply.outcome().refusal().unwrap();
    assert!(matches!(refusal, Refusal::Place(NoPlace::Full)));
}
