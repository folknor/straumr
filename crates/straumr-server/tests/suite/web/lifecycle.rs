use super::fails;
use crate::support::{self, Running};
use straumr_server::{BodyLimit, Response, web::*};
#[test]
fn blocking_web_handler_panic_reports_connection_identity() {
    use std::{io::Write as _, sync::mpsc};
    use straumr_server::{ListenerEvent, Phase};

    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { fails() }),
    );
    let (tx, rx) = mpsc::sync_channel(4);
    let running = Running::start(blocking::Server::new(app).with_events(tx));
    let mut conn = running.connect();
    let peer_addr = conn.local_addr().unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .unwrap();
    let result = support::next(&rx);
    running.finish();
    assert!(matches!(
        result,
        ListenerEvent::Panicked {
            info:straumr_server::ConnectionInfo{id:Some(_),peer: Peer::Tcp(peer),..},phase: Phase::Handler,
            ..
        } if peer == peer_addr
    ));
}

#[test]
fn blocking_shutdown_counts_the_accepted_peer_waiting_for_admission() {
    use std::sync::mpsc;
    use straumr_server::ListenerEvent;

    let (started, ready) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            started.send(()).unwrap();
            released.lock().unwrap().recv().unwrap();
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let (events, received) = mpsc::sync_channel(16);
    let mut server = blocking::Server::new(app).with_events(events);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout = straumr_base::time::Timeout::After(support::BEYOND);
    let running = Running::start(server);
    let stats = running.stop.stats();
    let _active = running.send(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    ready
        .recv_timeout(straumr_test_support::patience())
        .unwrap();
    let _queued = running.connect();
    let _extra = running.connect();
    let rejected = support::next(&received);
    running.stop();
    release.send(()).unwrap();
    assert_eq!(running.ended(), 0);
    let ListenerEvent::Rejected {
        info: straumr_server::ConnectionInfo {
            id: Some(extra), ..
        },
        total: 1,
        ..
    } = rejected
    else {
        panic!("{rejected:?}")
    };
    assert_eq!(stats.rejected(), 2);
    assert!(matches!(
        received.try_recv().unwrap(),
        ListenerEvent::Rejected { info:straumr_server::ConnectionInfo{id:Some(queued),..}, total: 2, .. } if queued < extra
    ));
}
