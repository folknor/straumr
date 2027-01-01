//! The callback listener needs neither web driver to serve and evict a peer.
use crate::support;
use std::io::{Read, Write};
use straumr_server::{
    FinalStatus, ListenerEvent, Response, Timeout,
    blocking::{Config, Decision, Server},
};
use straumr_test_support::{Peer, read_head};

fn makes_room<S: Read + Write>(setup: impl Fn(Server) -> Server, connect: impl Fn(Peer) -> S) {
    for partial in [false, true] {
        let mut config = Config::default();
        config.exchange.keep_alive = true;
        config.admission.max_connections = 1;
        config.admission.head_grace = Timeout::After(std::time::Duration::ZERO);
        let (listener, addr) = support::loopback();
        let (tx, events) = std::sync::mpsc::sync_channel(32);
        let server = setup(Server::from_listener(listener, config).unwrap()).with_events(tx);
        let stop = server.shutdown_handle();
        let stats = stop.stats();
        let running = support::Running::on_thread(addr, stop, move || {
            server
                .serve(|_| -> Decision {
                    Decision::Respond(Response::new(FinalStatus::NO_CONTENT))
                })
                .unwrap()
                .survivors()
        });
        let mut first = connect(running.connect());
        first
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        assert!(read_head(&mut first).starts_with("HTTP/1.1 204 "));
        support::until_open(&stats, 1, 1);
        if partial {
            first.write_all(b"GET / HTTP/1.1\r\nHo").unwrap();
            support::until_open(&stats, 1, 0);
        }
        let mut next = connect(running.connect());
        next.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        assert!(read_head(&mut next).starts_with("HTTP/1.1 204 "));
        assert!(support::until_over(&mut first).is_empty());
        assert!(support::until_over(&mut next).is_empty());
        running.finish();
        let events = support::without_the_end(events.try_iter());
        assert!(
            matches!(&events[..],[ListenerEvent::Evicted{ids}] if ids.len()==1),
            "{events:?}"
        );
    }
}
#[test]
fn callback_eviction() {
    makes_room(std::convert::identity, std::convert::identity);
}

#[cfg(feature = "tls")]
#[test]
fn callback_tls_eviction() {
    use straumr_server::tls::{Acceptor, Identity};
    use straumr_tls::{
        TlsStream,
        tls::{ClientPolicy, Connection},
    };
    let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
    let client = support::trusting(ClientPolicy::public(), &identity)
        .build()
        .unwrap();
    let acceptor = Acceptor::new(identity).unwrap();
    makes_room(
        |server| server.with_tls(acceptor.clone()),
        |socket| TlsStream::new(socket, Connection::client(&client).unwrap()).unwrap(),
    );
}
