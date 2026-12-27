//! What a server tells of the requests that it has no room for. The client gets an
//! answer each time, so nothing else says that there were any.
#![cfg(all(feature = "web", feature = "tokio"))]
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use straumr_server::{
    BodyLimit, FinalStatus, ListenerEvent, Method, Response,
    web::{self, App, Concurrency, NoPlace, Refusal, Reply, Request, runtime},
};
use straumr_test_support::Peer;

mod lifecycle;
use lifecycle::{End, split};

const TIME: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Its connections have threads of their own, which run synchronous code.
    Threads,
    /// Has a worker for that, or none.
    Tokio,
}
const BOTH: [Kind; 2] = [Kind::Threads, Kind::Tokio];

/// What the counters of a server say: the refused requests and the lost events.
type Counts = Box<dyn Fn() -> (u64, u64)>;

/// Serve `app` while `client` runs. The events go to a channel with so much room, or
/// nowhere.
fn serve(
    kind: Kind,
    app: App,
    room: Option<usize>,
    client: impl FnOnce(SocketAddr),
) -> (Vec<ListenerEvent>, (u64, u64)) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, events) = mpsc::sync_channel(room.unwrap_or(1));
    let tx = room.map(|_| tx);
    let (stop, join, counts): (Box<dyn FnOnce()>, _, Counts) = match kind {
        Kind::Threads => {
            let mut server = web::blocking::Server::new(app).tcp(listener);
            if let Some(tx) = tx {
                server = server.with_events(tx);
            }
            let (stop, stats) = (server.shutdown_handle(), server.shutdown_handle());
            let join = thread::spawn(move || assert_eq!(server.serve().unwrap(), 0));
            let counts = move || (stats.refused(), stats.dropped_events());
            (Box::new(move || stop.shutdown()), join, Box::new(counts))
        }
        Kind::Tokio => {
            let mut server = runtime::Server::new(app);
            if let Some(tx) = tx {
                server = server.with_events(tx);
            }
            let stats = server.admission_stats();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            listener.set_nonblocking(true).unwrap();
            let join = thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let served = runtime.block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let stop = async { stopped.await.unwrap() };
                    server.tcp(listener, stop).await
                });
                served.unwrap();
            });
            let counts = move || (stats.refused(), stats.dropped_events());
            (
                Box::new(move || stop.send(()).unwrap()),
                join,
                Box::new(counts),
            )
        }
    };
    client(addr);
    stop();
    join.join().unwrap();
    let events: Vec<_> = events.iter().collect();
    // With little room the end of the server can be lost as well.
    let (rest, end) = split(events);
    if room.is_some_and(|room| room > 2) {
        assert_eq!(end, [End::Stopping, End::Drained]);
    }
    (rest, counts())
}

/// The status of each answer, all of one connection.
fn ask(addr: SocketAddr, paths: &[&str]) -> Vec<u16> {
    let mut peer = Peer::connect(addr, TIME);
    for (n, path) in paths.iter().enumerate() {
        let last = if n + 1 == paths.len() {
            "Connection: close\r\n"
        } else {
            ""
        };
        let request = format!("GET {path} HTTP/1.1\r\nHost: a\r\n{last}\r\n");
        peer.write_all(request.as_bytes()).unwrap();
    }
    let mut out = String::new();
    peer.read_to_string(&mut out).unwrap();
    let statuses = out.split("HTTP/1.1 ").skip(1);
    statuses.map(|rest| rest[..3].parse().unwrap()).collect()
}

fn ok() -> Response {
    Response::new(FinalStatus::OK)
}
fn written() -> Reply {
    Reply::writer(ok(), None, |out| out.write_all(b"ok"))
}
fn nested() -> Request {
    let request = Request::build(Method::GET, "/place").header("host", "a");
    request.body("").unwrap()
}

/// There is no place under its limit, and no worker either.
fn app() -> App {
    let none = Concurrency::new(0);
    let mut app = App::default();
    app.max_workers(0);
    app.sync_route(Method::GET, "/place", BodyLimit(0), &none, |_| ok());
    app.blocking_route(Method::GET, "/worker", BodyLimit(0), |_| ok());
    app.route(Method::GET, "/writer", BodyLimit(0), |_| async {
        written()
    });
    let limit = none.clone();
    app.route(Method::GET, "/passed-on", BodyLimit(0), move |_| {
        let limit = limit.clone();
        async move {
            drop(limit.acquire().await?);
            std::io::Result::Ok(ok())
        }
    });
    app.route(Method::GET, "/dealt-with", BodyLimit(0), move |_| {
        let limit = none.clone();
        async move {
            assert!(matches!(limit.acquire().await, Err(NoPlace::Full)));
            ok()
        }
    });
    app.route(Method::GET, "/own", BodyLimit(0), |_| async {
        Response::new(FinalStatus::SERVICE_UNAVAILABLE)
    });
    app
}

/// The reasons in the order they were told, which `total` is that of.
fn refusals(events: &[ListenerEvent]) -> Vec<String> {
    let told = events.iter().map(|event| match event {
        ListenerEvent::Refused { refusal, total, .. } => (format!("{refusal:?}"), *total),
        other => panic!("{other:?}"),
    });
    let (told, totals): (Vec<_>, Vec<_>) = told.unzip();
    let expected: Vec<_> = (1..=told.len() as u64).collect();
    assert_eq!(totals, expected);
    told
}

#[test]
fn whatever_finds_no_room_is_told_with_the_reason() {
    for kind in BOTH {
        let paths = ["/place", "/passed-on", "/worker", "/writer"];
        let (events, counts) = serve(kind, app(), Some(8), |addr| {
            // The blocking server has threads of its own for synchronous code.
            let worker = if kind == Kind::Tokio { 503 } else { 200 };
            assert_eq!(ask(addr, &paths), [503, 503, worker, worker], "{kind:?}");
        });
        let mut expected = vec!["Place(Full)"; 2];
        if kind == Kind::Tokio {
            expected.extend(["Worker(Full)"; 2]);
        }
        assert_eq!(refusals(&events), expected, "{kind:?}");
        assert_eq!(counts, (expected.len() as u64, 0), "{kind:?}");
    }
}

/// These are no refusals of the server's: one that the application has found another
/// answer to, and a 503 for a reason of its own.
#[test]
fn an_application_that_copes_is_not_told_on() {
    for kind in BOTH {
        let mut app = app();
        app.layer(|req, next| async move {
            let reply = next.run(req).await;
            assert!(reply.refusal().is_none());
            reply
        });
        let (events, counts) = serve(kind, app, Some(8), |addr| {
            assert_eq!(ask(addr, &["/dealt-with", "/own"]), [200, 503]);
        });
        assert!(events.is_empty(), "{kind:?} {events:?}");
        assert_eq!(counts, (0, 0), "{kind:?}");
    }
}

/// A layer knows it from a 503 of the application's own, and can answer as it likes. It
/// is told nevertheless.
#[test]
fn a_layer_that_answers_for_the_server_does_not_hide_a_refusal() {
    for kind in BOTH {
        let mut app = app();
        app.layer(|req, next| async move {
            let reply = next.run(req).await;
            match reply.refusal() {
                Some(Refusal::Place(NoPlace::Full)) => {
                    assert!(reply.error().is_none());
                    Response::new(FinalStatus::TOO_MANY_REQUESTS).into()
                }
                _ => reply,
            }
        });
        let (events, counts) = serve(kind, app, Some(8), |addr| {
            // Each request counts, also on one connection.
            assert_eq!(ask(addr, &["/place", "/own", "/place"]), [429, 503, 429]);
        });
        assert_eq!(refusals(&events), ["Place(Full)"; 2], "{kind:?}");
        assert_eq!(counts, (2, 0), "{kind:?}");
    }
}

/// The page of a layer needs a worker as well, and has none. It is still one request,
/// and what it was refused for first counts.
#[test]
fn a_request_that_is_refused_twice_is_told_once() {
    for kind in BOTH {
        let mut app = app();
        app.layer(|req, next| async move {
            let reply = next.run(req).await;
            if reply.refusal().is_some() {
                return written();
            }
            reply
        });
        let (events, counts) = serve(kind, app, Some(8), |addr| {
            let status = if kind == Kind::Tokio { 503 } else { 200 };
            assert_eq!(ask(addr, &["/place"]), [status], "{kind:?}");
        });
        assert_eq!(refusals(&events), ["Place(Full)"], "{kind:?}");
        assert_eq!(counts, (1, 0), "{kind:?}");
    }
}

/// A call that the application makes for itself is its own affair, unless it answers a
/// client with what came of it.
#[test]
fn a_nested_call_counts_only_if_its_reply_is_used() {
    for kind in BOTH {
        let inner = Arc::new(app());
        let mut app = App::default();
        for (path, used) in [("/thrown-away", false), ("/used", true)] {
            let inner = Arc::clone(&inner);
            app.route(Method::GET, path, BodyLimit(0), move |_| {
                let inner = Arc::clone(&inner);
                async move {
                    let reply = inner.call(nested()).await;
                    assert!(reply.refusal().is_some());
                    if used { reply } else { ok().into() }
                }
            });
        }
        let (events, counts) = serve(kind, app, Some(8), |addr| {
            assert_eq!(ask(addr, &["/thrown-away", "/used"]), [200, 503]);
        });
        assert_eq!(refusals(&events), ["Place(Full)"], "{kind:?}");
        assert_eq!(counts, (1, 0), "{kind:?}");
    }
}

/// The count does not depend on whether anybody hears the events.
#[test]
fn refusals_are_counted_without_a_channel_and_beyond_its_room() {
    // That the server listens, three refusals, and that it stops and has drained.
    for (kind, room, told, lost) in [
        (Kind::Threads, None, 0, 0),
        (Kind::Tokio, None, 0, 0),
        (Kind::Threads, Some(2), 1, 4),
        (Kind::Tokio, Some(2), 1, 4),
        (Kind::Threads, Some(0), 0, 6),
        (Kind::Tokio, Some(0), 0, 6),
    ] {
        let (events, counts) = serve(kind, app(), room, |addr| {
            assert_eq!(ask(addr, &["/place"; 3]), [503; 3]);
        });
        assert_eq!(refusals(&events).len(), told, "{kind:?} {room:?}");
        assert_eq!(counts, (3, lost), "{kind:?} {room:?}");
    }
}
