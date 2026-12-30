use super::*;

/// Both listeners name TLS, and the reason is there.
#[cfg(feature = "tls")]
#[test]
fn a_refused_handshake_is_a_failure_of_tls() {
    use straumr_diagnostics::TlsFailure;
    use straumr_server::tls::{Acceptor, Identity, straumr_tls::tls};
    let acceptor = Acceptor::new(Identity::self_signed(&["localhost"]).unwrap()).unwrap();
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
                        let accept = move |socket| {
                            let acceptor = acceptor.clone();
                            async move { Ok(acceptor.accept_async(socket).await?.0) }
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

#[cfg(feature = "tls")]
#[test]
fn an_identity_says_which_part_is_wrong() {
    use straumr_server::tls::{
        Identity, IdentityError, IdentityField,
        straumr_tls::x509::{Certificate, Time, Validity},
    };
    let (one, other) = (
        Identity::self_signed(&["localhost"]).unwrap(),
        Identity::self_signed(&["localhost"]).unwrap(),
    );
    let good = one.certificate_pem();
    let cut = other
        .certificate_pem()
        .replace("-----END CERTIFICATE-----", "");
    for (chain, field) in [
        (
            good.clone() + &cut,
            IdentityField::Certificate(straumr_tls::tls::IdentityIndex(1)),
        ),
        (good, IdentityField::PrivateKey),
        (
            cut,
            IdentityField::Certificate(straumr_tls::tls::IdentityIndex(0)),
        ),
    ] {
        let error = Identity::from_pem(&chain, "secret").err().unwrap();
        let found = IdentityError::of(&error).unwrap();
        assert_eq!(found.field(), field);
        assert!(std::error::Error::source(found).is_some());
        assert!(!format!("{found} {found:?}").contains("secret"));
    }

    // Each of these is a key that can be read.
    let pair = || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let validity =
            Validity::new(Time::from_unix(now - 60), Time::from_unix(now + 3600)).unwrap();
        let (cert, key) = Certificate::loopback_server(
            &validity,
            &[straumr_tls::tls::ReferenceName::parse("localhost").unwrap()],
        )
        .unwrap();
        (cert.to_der().to_vec(), key.to_pkcs8_der())
    };
    let ((leaf, key), (another, _)) = (pair(), pair());
    assert!(Identity::from_der(vec![leaf.clone()], &key).is_ok());
    for (chain, field) in [
        (Vec::new(), IdentityField::MissingChain),
        (
            vec![leaf.clone(), leaf.clone(), Vec::new()],
            IdentityField::Certificate(straumr_tls::tls::IdentityIndex(2)),
        ),
        (
            vec![leaf.clone(), b"secret".to_vec()],
            IdentityField::Certificate(straumr_tls::tls::IdentityIndex(1)),
        ),
        (
            vec![b"secret".to_vec()],
            IdentityField::Certificate(straumr_tls::tls::IdentityIndex(0)),
        ),
        (vec![another], IdentityField::LeafAndKey),
    ] {
        let error = Identity::from_der(chain, &key).err().unwrap();
        assert_eq!(IdentityError::of(&error).unwrap().field(), field);
    }
}
