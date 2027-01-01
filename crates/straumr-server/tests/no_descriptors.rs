//! The process may open nothing more, so no server can accept, and none can start.
//!
//! The limit holds for the whole process, so the tests set it in a child.
#![cfg(all(target_os = "linux", feature = "web", feature = "tokio"))]
#[path = "support/bind.rs"]
mod bind;
use crate::bind::Loopback as _;
use std::{
    net::{SocketAddr, TcpListener},
    sync::mpsc::{self, Receiver},
    thread,
    time::Duration,
};
use straumr_server::{
    ListenerEvent, ServerStats, Streak, blocking,
    web::{self, App, runtime},
};
use straumr_test_support::limits::without_descriptors;
use straumr_test_support::patience;

#[expect(
    dead_code,
    reason = "isolated binary uses part of the fixtures checked in suite"
)]
mod support;
use support::until_open;

fn recovers(
    events: &Receiver<ListenerEvent>,
    stats: &ServerStats,
    addr: SocketAddr,
    number: usize,
) {
    let next = || events.recv_timeout(patience()).unwrap();
    assert!(matches!(next(), ListenerEvent::Listening { .. }));
    let socket = || {
        use socket2::{Domain, Socket, Type};
        Socket::new(Domain::IPV4, Type::STREAM, None).unwrap()
    };
    // Twice, since the end of a streak lets the next one begin.
    for _ in 0..2 {
        let peer = socket();
        without_descriptors(|| {
            peer.connect(&addr.into()).unwrap();
            let failed = next();
            assert!(
                matches!(failed, ListenerEvent::AcceptRetry { listener, .. } if listener.0 == number),
                "{failed:?}"
            );
            // It tries again and says no more of it.
            // real-time: the pauses between are the system's, and nothing tells of a try.
            let more = events.recv_timeout(Duration::from_millis(100));
            assert!(more.is_err(), "{more:?}");
        });
        match next() {
            ListenerEvent::Recovered {
                from: Streak::Accept { listener },
                since_first_failure,
            } => {
                assert_eq!(listener.0, number);
                assert!(since_first_failure >= Duration::from_millis(100));
            }
            other => panic!("{other:?}"),
        }
        // It is told of before the peer has its place.
        until_open(stats, 1, 0);
        drop(peer);
        until_open(stats, 0, 0);
    }
    // There is nothing to recover from.
    let peer = socket();
    peer.connect(&addr.into()).unwrap();
    until_open(stats, 1, 0);
    let more = events.try_recv();
    assert!(more.is_err(), "{more:?}");
}

straumr_test_support::isolated_test!(
    a_server_says_that_it_accepts_again_and_nothing_if_it_never_did,
    exercise
);

fn exercise() {
    let bound = || {
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    };

    let (listener, addr) = bound();
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = web::blocking::Server::new(App::default())
        .tcp(listener)
        .with_events(tx);
    server.listener = straumr_server::ListenerId(4);
    let stop = server.shutdown_handle();
    let serving = thread::spawn(move || server.serve().unwrap());
    recovers(&events, &stop.stats(), addr, 4);
    stop.shutdown();
    straumr_test_support::joined("server", patience(), serving);

    let (listener, addr) = bound();
    listener.set_nonblocking(true).unwrap();
    let (tx, events) = mpsc::sync_channel(8);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut server = runtime::Server::new(App::default()).with_events(tx);
        server.listener = straumr_server::ListenerId(5);
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let stats = server.stats();
        let done = tokio::task::spawn_blocking(move || recovers(&events, &stats, addr, 5));
        let done = async { done.await.unwrap() };
        server.tcp(listener, done).await.unwrap();
    });

    // What wakes its accept loop is a socket too.
    let (web, _) = bound();
    let (small, _) = bound();
    let ((tx, of_web), (other, of_small)) = (mpsc::sync_channel(8), mpsc::sync_channel(8));
    let web = web::blocking::Server::new(App::default())
        .tcp(web)
        .with_events(tx);
    let small = blocking::Server::from_listener(small, blocking::Config::default()).unwrap();
    let small = small.with_events(other);
    without_descriptors(|| {
        use straumr_server::{BodyError, Response, blocking::Decision};
        type Answer = Decision<fn(Result<Vec<u8>, BodyError>) -> Response>;
        web.serve().unwrap_err();
        let served = small.serve(|_| -> Answer { unreachable!("nobody is served") });
        served.unwrap_err();
    });
    for events in [of_web, of_small] {
        assert_eq!(events.iter().count(), 0);
    }

    a_handler_finds_that_its_client_has_left();
}

/// What the socket and an answer would wake it by is a descriptor too.
fn a_handler_finds_that_its_client_has_left() {
    use std::io::Write;
    use straumr_server::{BodyError, Cancelled, blocking::*};
    let clock = straumr_test_support::HandClock::new();
    let mut config = Config {
        ..Config::default()
    };
    config.transport.clocks.monotonic = Some(clock.handle());
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let (addr, stop) = (server.local_addr().unwrap(), server.shutdown_handle());
    let (enter, entered) = mpsc::sync_channel(0);
    let (tell, told) = mpsc::channel();
    let serving = thread::spawn(move || {
        server.serve_with_context(
            straumr_server::blocking::Monitoring::Disconnect(Default::default()),
            move |_, _| {
                let (enter, tell) = (enter.clone(), tell.clone());
                Decision::ReadBody(move |_: Result<Vec<u8>, BodyError>, ctx: &Context<'_>| {
                    let (reply, replied) = reply_channel::<()>();
                    enter.send(reply).unwrap();
                    let waited = ctx.wait(&replied, ctx.now() + support::BEYOND);
                    tell.send(
                        waited
                            .as_ref()
                            .map(|over| matches!(over, Wait::Ready(())))
                            .map_err(|e| *e),
                    )
                    .unwrap();
                    waited.map(|_| straumr_server::Response::new(straumr_server::FinalStatus::OK))
                })
            },
        )
    });
    for leaves in [false, true] {
        let mut peer = straumr_test_support::Peer::loopback(addr);
        peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap();
        until_open(&stop.stats(), 1, 0);
        without_descriptors(|| {
            let reply = entered.recv_timeout(patience()).unwrap();
            // It has looked by then, and has no descriptor to wait with.
            straumr_test_support::eventually("a wait", || {
                clock.waiting(straumr_test_support::Wait::One(support::BEYOND))
            });
            if leaves {
                peer.shutdown(std::net::Shutdown::Write).unwrap();
            } else {
                reply.send(()).unwrap();
            }
            let ended = told.recv_timeout(patience()).unwrap();
            let left = matches!(
                ended,
                Err(Cancelled::InputEnded | Cancelled::PeerDisconnected(_))
            );
            assert_eq!((left, ended == Ok(true)), (leaves, !leaves));
        });
        drop(peer);
        until_open(&stop.stats(), 0, 0);
    }
    stop.shutdown();
    assert_eq!(
        straumr_test_support::joined("server", patience(), serving)
            .unwrap()
            .survivors(),
        0
    );
}
