//! The system gives the process no thread, so a connection cannot begin.
//!
//! The limit holds for the whole process, so this file has only the one test.
#![cfg(all(target_os = "linux", feature = "web"))]
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use std::{
    io::ErrorKind,
    net::SocketAddr,
    sync::{
        Mutex,
        mpsc::{self, Receiver},
    },
    thread,
};
use straumr_diagnostics::{Event, ServerPhase, set_observer};
use straumr_server::{
    BodyError, FailureCause, FinalStatus, ListenerEvent, Phase, Response, ServerStats,
    blocking::{self, Decision},
    web::{self, App},
};
use straumr_test_support::{Peer, patience, read_head};

mod support;
use support::{Running, loopback, until_open, until_over};

/// No thread starts for as long as this is there. Those that run stay.
struct NoThreads(Rlimit);
impl NoThreads {
    /// None if the limit does not hold for whoever runs this, as for root.
    fn begin() -> Option<Self> {
        let before = getrlimit(Resource::Nproc);
        let none = Rlimit {
            current: Some(0),
            maximum: before.maximum,
        };
        let limit = Self(before);
        setrlimit(Resource::Nproc, none).unwrap();
        let refused = thread::Builder::new().spawn(|| ()).err()?;
        assert_eq!(refused.kind(), ErrorKind::WouldBlock, "{refused:?}");
        Some(limit)
    }
}
impl Drop for NoThreads {
    fn drop(&mut self) {
        setrlimit(Resource::Nproc, self.0).unwrap();
    }
}

/// How many connections had a place as each of these was told.
static TOLD: Mutex<Vec<(&str, u32)>> = Mutex::new(Vec::new());
/// The server that is asked for that.
static ASKED: Mutex<Option<ServerStats>> = Mutex::new(None);

fn observe(event: Event) {
    let what = match event {
        Event::ThreadStartFailed { name: "worker", .. } => "thread",
        Event::ServerFailed {
            phase: ServerPhase::Spawn,
            ..
        } => "connection",
        _ => return,
    };
    if let Some(stats) = &*ASKED.lock().unwrap() {
        let open = stats.connections().open;
        TOLD.lock().unwrap().push((what, open));
    }
}

fn refuses(events: &Receiver<ListenerEvent>, stats: &ServerStats, addr: SocketAddr) {
    let listening = events.recv_timeout(patience()).unwrap();
    assert!(matches!(listening, ListenerEvent::Listening { .. }));
    let Some(limit) = NoThreads::begin() else {
        straumr_test_support::skipped("the limit on threads does not hold for this user");
        return;
    };
    *ASKED.lock().unwrap() = Some(stats.clone());
    let mut peer = Peer::connect(addr, patience());
    let none = support::next(events);
    assert!(matches!(none, ListenerEvent::NoThread { .. }), "{none:?}");
    let refused = support::next(events);
    let ListenerEvent::Failure {
        phase: Phase::Spawn,
        cause: FailureCause::Internal,
        ..
    } = refused
    else {
        panic!("{refused:?}");
    };
    // It hears of that, and its place is free.
    assert_eq!(until_over(&mut peer), b"");
    until_open(stats, 0, 0);
    *ASKED.lock().unwrap() = None;
    let told = std::mem::take(&mut *TOLD.lock().unwrap());
    assert_eq!(told, [("thread", 1), ("connection", 1)]);

    drop(limit);
    let mut next = Peer::connect(addr, patience());
    std::io::Write::write_all(&mut next, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    assert!(read_head(&mut next).starts_with("HTTP/1.1 "));
}

/// Whoever sees the place come free finds the failure told by then.
#[test]
fn a_connection_without_a_thread_is_told_of_while_it_has_its_place() {
    type Answer = Decision<fn(Result<Vec<u8>, BodyError>) -> Response>;
    set_observer(observe).unwrap();

    let (listener, addr) = loopback();
    let (tx, events) = mpsc::sync_channel(8);
    let server = web::blocking::Server::new(App::default())
        .tcp(listener)
        .with_events(tx);
    let stats = server.shutdown_handle().stats();
    let server = Running::serving(addr, server);
    refuses(&events, &stats, addr);
    server.finish();

    let (listener, addr) = loopback();
    let (tx, events) = mpsc::sync_channel(8);
    let server = blocking::Server::from_listener(listener, blocking::Config::default())
        .unwrap()
        .with_events(tx);
    let stop = server.shutdown_handle();
    let stats = stop.stats();
    let server = Running::on_thread(addr, stop, move || {
        let served = server
            .serve(|_| -> Answer { Decision::Respond(Response::new(FinalStatus::NO_CONTENT)) });
        served.unwrap()
    });
    refuses(&events, &stats, addr);
    server.finish();
}
