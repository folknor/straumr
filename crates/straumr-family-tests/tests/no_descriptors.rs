//! The process may open nothing more, so no client can make a socket. Every one of them
//! says that this host has failed, and in the same words. It says nothing about a proxy,
//! so the route behind that is not tried.
//!
//! The limit holds for the whole process, so the test runs in a child.
#![cfg(target_os = "linux")]

use std::{io::Write, net::TcpListener, sync::Arc, thread};
use straumr_dial::socket;
use straumr_http::{BlockingClient, Client, Config, ConnectStage, ErrorKind, LocalKind, Request};
use straumr_proxy::{
    DialStep, DialTarget, HttpConnector, Proxy, ProxyConnector, Resolver, Route,
    RouteError as Error, Target,
};
use straumr_test_base::limits::without_descriptors;
use straumr_test_host::Peer;
use straumr_test_wait::patience;
use straumr_ws::{ClientHandshake, DialError, Dialer};

/// Nobody is asked, so it does not matter that nobody listens there.
const NOBODY: &str = "127.0.0.1:9";
const LOCAL: ErrorKind = ErrorKind::Local(LocalKind::Socket);

/// Through a proxy, and directly if that is of no use.
fn proxied() -> ProxyConnector {
    let proxy = Proxy::parse(&format!("http://{NOBODY}")).unwrap();
    ProxyConnector::new(Resolver::routes(vec![Route::Proxy(proxy), Route::Direct]))
}

/// The reactor behind the blocking drivers opens what it needs with the first request.
fn start_the_reactor() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let served = thread::spawn(move || {
        let mut peer = Peer::accept_within(&listener, patience());
        straumr_test_host::read_head(&mut peer);
        let answer = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        peer.write_all(answer).unwrap();
    });
    let request = Request::get(&format!("http://{address}/")).build().unwrap();
    let response = BlockingClient::try_new(Config::default())
        .unwrap()
        .send(request);
    assert_eq!(response.unwrap().status, 204);
    straumr_test_wait::joined("served", patience(), served);
}

fn is_local(error: &Error) -> bool {
    matches!(
        error,
        Error::Dial {
            target: DialTarget::Proxy,
            step: DialStep::Connect,
            source, ..
        } if matches!(source.error(),socket::DialError::Local(_))
    )
}

straumr_test_wait::isolated_test!(a_host_without_descriptors_blames_itself, exercise);

fn exercise() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Nofile);
    let unwind = std::panic::catch_unwind(|| without_descriptors(|| panic!("leave")));
    assert_eq!(unwind.unwrap_err().downcast_ref::<&str>(), Some(&"leave"));
    assert_eq!(getrlimit(Resource::Nofile), before);
    start_the_reactor();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let get = || Request::get(&format!("http://{NOBODY}/")).build().unwrap();
    let through = || Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(proxied()))),
        ..Config::default()
    };
    let target = Target::new("smtp", "o.test", 25).unwrap();

    without_descriptors(|| {
        let direct = [
            BlockingClient::try_new(Config::default())
                .unwrap()
                .send(get())
                .err(),
            runtime.block_on(async {
                Client::try_tokio(Config::default())
                    .unwrap()
                    .send(get())
                    .await
                    .err()
            }),
        ];
        for error in direct.map(Option::unwrap) {
            assert_eq!(error.kind(), LOCAL, "{error:?}");
            assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
            let source = std::error::Error::source(&error).unwrap();
            let dialled = source.downcast_ref::<socket::DialError>();
            assert!(
                matches!(dialled, Some(socket::DialError::Local(_))),
                "{error:?}"
            );
        }
        let error = BlockingClient::try_new(through())
            .unwrap()
            .send(get())
            .err()
            .unwrap();
        assert_eq!(error.kind(), LOCAL, "{error:?}");

        // However often it is asked: the proxy is not marked as down.
        let connector = proxied();
        for _ in 0..2 {
            let error = connector.connect_blocking(&target).err().unwrap();
            assert!(
                is_local(error.route_error().unwrap()),
                "{:?}",
                error.error()
            );
            assert!(error.others().is_empty());
        }

        let url = format!("ws://{NOBODY}/");
        let handshake = ClientHandshake::template();
        let connector = Arc::new(HttpConnector::new(proxied()));
        for dialer in [Dialer::new(), Dialer::new().with_connector(connector)] {
            let errors = [
                straumr_ws::blocking::dial(&url, &handshake, &dialer).err(),
                runtime.block_on(async {
                    straumr_ws::tokio::dial(&url, &handshake, &dialer)
                        .await
                        .err()
                }),
            ];
            for error in errors.map(Option::unwrap) {
                assert!(
                    matches!(&error.reason, DialError::Connect(why) if ErrorKind::from(why.kind()) == LOCAL),
                    "{error:?}"
                );
            }
        }
    });
}
