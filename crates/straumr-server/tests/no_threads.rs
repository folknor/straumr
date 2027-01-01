//! The system gives the process no thread, so a connection cannot begin.
//!
//! The limit applies to the child process.
#![cfg(target_os = "linux")]
use std::{
    net::SocketAddr,
    sync::{
        Mutex,
        mpsc::{self, Receiver},
    },
};
use straumr_diagnostics::set_observer;
use straumr_server::model::ServerPhase;
use straumr_server::telemetry::Event;
use straumr_server::{
    FailureCause, FinalStatus, ListenerEvent, Phase, ReceiveError, Response, ServerStats,
    blocking::{self, Decision},
    web::{self, App},
};
use straumr_test_host::{Peer, read_head};
use straumr_test_support::limits::Limit;
use straumr_test_support::patience;

#[expect(
    dead_code,
    reason = "isolated binary uses part of the fixtures checked in suite"
)]
mod support;
use support::{Running, loopback, until_open, until_over};

/// How many connections had a place as each of these was told.
static TOLD: Mutex<Vec<(&str, u32)>> = Mutex::new(Vec::new());
/// The server that is asked for that.
static ASKED: Mutex<Option<ServerStats>> = Mutex::new(None);

fn observe(event: &straumr_diagnostics::EventRef<'_>) {
    let what = match (event.get(), event.get()) {
        (
            Some(straumr_host::telemetry::Event::ThreadStartFailed {
                role: straumr_host::ThreadRole::Worker,
                ..
            }),
            _,
        ) => "thread",
        (
            _,
            Some(Event::ServerFailed {
                phase: ServerPhase::Spawn,
                ..
            }),
        ) => "connection",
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
    let Some(limit) = Limit::no_threads() else {
        straumr_test_support::skipped("the limit on threads does not hold for this user");
        return;
    };
    *ASKED.lock().unwrap() = Some(stats.clone());
    let mut peer = Peer::loopback(addr);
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
    let mut next = Peer::loopback(addr);
    std::io::Write::write_all(&mut next, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    assert!(read_head(&mut next).starts_with("HTTP/1.1 "));
}

// Whoever sees the place come free finds the failure told by then.
straumr_test_support::isolated_test!(
    a_connection_without_a_thread_is_told_of_while_it_has_its_place,
    run_a_connection_without_a_thread_is_told_of_while_it_has_its_place
);

fn run_a_connection_without_a_thread_is_told_of_while_it_has_its_place() {
    type Answer = Decision<fn(Result<Vec<u8>, ReceiveError>) -> Response>;
    set_observer(|e| observe(&e)).unwrap();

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
        served.unwrap().survivors()
    });
    refuses(&events, &stats, addr);
    server.finish();
}
