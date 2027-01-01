use super::*;

/// Both listeners name TLS, and the reason is there.
#[cfg(feature = "tls")]
#[test]
fn a_refused_handshake_is_a_failure_of_tls() {
    use straumr_server::tls::{Acceptor, Identity, straumr_tls::tls};
    use straumr_tls::model::TlsFailure;
    let acceptor = Acceptor::new(Identity::self_signed_loopback(&["localhost"]).unwrap()).unwrap();
    // No TLS at all, and a client that has left.
    let greetings: [(&[u8], FailureCause); 2] = [
        (
            b"GET / HTTP/1.1\r\n\r\n",
            FailureCause::Tls(TlsFailure::NotTls),
        ),
        (b"", FailureCause::Transport),
    ];
    for (greeting, cause) in greetings {
        for hooked in [None, Some(false), Some(true)] {
            let listener = TcpListener::loopback();
            let addr = listener.local_addr().unwrap();
            let (tx, events) = mpsc::sync_channel(8);
            let greet = move || {
                let mut peer = connect(addr);
                peer.write_all(greeting).unwrap();
                peer.shutdown(Shutdown::Write).unwrap();
                let _alert = peer.read_to_end(&mut Vec::new());
                let event = support::next(&events);
                failures(vec![event]).pop().unwrap()
            };
            let failed = if let Some(hooked) = hooked {
                listener.set_nonblocking(true).unwrap();
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let server = runtime::Server::new(App::default()).with_events(tx);
                    let (stop, stopped) = tokio::sync::oneshot::channel();
                    let client = tokio::task::spawn_blocking(move || {
                        let failed = greet();
                        stop.send(()).unwrap();
                        failed
                    });
                    let stopped = async { stopped.await.unwrap() };
                    let acceptor = acceptor.clone();
                    if hooked {
                        let accept = move |socket, opening: runtime::Opening| {
                            let acceptor = acceptor.clone();
                            async move { opening.accept_tls(&acceptor, socket).await }
                        };
                        let served = server.tcp_with(listener, stopped, accept);
                        served.await.unwrap();
                    } else {
                        server.tls(listener, acceptor, stopped).await.unwrap();
                    }
                    client.await.unwrap()
                })
            } else {
                let server = web::blocking::Server::new(App::default())
                    .tls(listener, acceptor.clone())
                    .with_events(tx);
                let stop = server.shutdown_handle();
                let serving = thread::spawn(move || server.serve().unwrap());
                let failed = greet();
                stop.shutdown();
                straumr_test_support::joined("server", straumr_test_support::patience(), serving);
                failed
            };
            assert_eq!(
                (failed.0, failed.1),
                (Phase::Handshake, cause),
                "{hooked:?}: {:?}",
                failed.2
            );
            if matches!(cause, FailureCause::Tls(_)) {
                assert!(tls::Error::of(&failed.2).is_some());
            }
        }
    }
}
