mod support;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use straumr_tls::{
    TlsStream,
    tls::{
        ClientConfig, ClientPolicy, Connection, Identity, ProtocolVersion::*, RootCertStore,
        ServerConfig, ServerPolicy,
    },
};

fn local() -> (TcpListener, ServerConfig, RootCertStore) {
    let (key, cert, _, roots) = support::identity("p256");
    let cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
    )
    .build()
    .unwrap();
    (TcpListener::bind("127.0.0.1:0").unwrap(), cfg, roots)
}
/// The same with a certificate of its own and these versions alone.
fn serving(versions: &[straumr_tls::tls::ProtocolVersion]) -> ServerConfig {
    let (key, cert, _, _) = support::identity("p256");
    let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    let policy = ServerPolicy::public().versions(versions);
    ServerConfig::builder(policy, identity).build().unwrap()
}
fn limited(socket: TcpStream) -> TcpStream {
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
}
#[test]
fn drivers_close_and_truncation() {
    for version in [TLSv1_2, TLSv1_3] {
        for clean in [true, false] {
            let (listener, cfg, roots) = local();
            let addr = listener.local_addr().unwrap();
            let peer = thread::spawn(move || {
                let mut s = TlsStream::new(
                    limited(listener.accept().unwrap().0),
                    Connection::server(&cfg),
                )
                .unwrap();
                s.write_all(&[5; 40000]).unwrap();
                if clean {
                    s.close().unwrap();
                    assert_eq!(s.read(&mut [0]).unwrap(), 0);
                }
            });
            let cfg = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
                .roots(roots)
                .server_name("localhost")
                .build()
                .unwrap();
            let mut s = TlsStream::new(
                limited(TcpStream::connect(addr).unwrap()),
                Connection::client(&cfg).unwrap(),
            )
            .unwrap();
            let mut out = Vec::new();
            let result = s.read_to_end(&mut out);
            assert_eq!(out, vec![5; 40000]);
            if clean {
                assert_eq!(result.unwrap(), 40000);
                assert_eq!(s.read(&mut [1]).unwrap(), 0);
                // TLS 1.2 answered the close_notify already; TLS 1.3 leaves
                // our side open until we close it.
                s.close().unwrap();
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            }
            peer.join().unwrap();
        }
    }
}
/// A close_notify injected before the handshake completes fails the
/// blocking constructor as a protocol error, while the peer still holds the
/// connection open, so the failure cannot be an ordinary transport EOF.
#[test]
fn drivers_close_notify_mid_handshake_fails_the_constructor() {
    let (listener, _, roots) = local();
    let addr = listener.local_addr().unwrap();
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let attacker = thread::spawn(move || {
        let mut socket = limited(listener.accept().unwrap().0);
        let _ = socket.read(&mut [0; 4096]).unwrap();
        // A plaintext warning-level close_notify record.
        socket.write_all(&[21, 0x03, 0x03, 0, 2, 1, 0]).unwrap();
        socket.flush().unwrap();
        // Keep the socket open until the client has decided.
        finished.recv_timeout(Duration::from_secs(5)).ok();
    });
    let cfg = ClientConfig::builder(ClientPolicy::public())
        .roots(roots)
        .server_name("localhost")
        .build()
        .unwrap();
    let err = TlsStream::new(
        limited(TcpStream::connect(addr).unwrap()),
        Connection::client(&cfg).unwrap(),
    )
    .expect_err("an injected close_notify must fail the handshake");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err:?}");
    done.send(()).unwrap();
    attacker.join().unwrap();
}
#[test]
fn drivers_reject_bad_name_and_dates() {
    use straumr_tls::x509::Time;
    for (name, year) in [
        ("other.example", 2030),
        ("localhost", 2023),
        ("localhost", 2046),
    ] {
        let (_, cfg, roots) = local();
        let mut server = Connection::server(&cfg);
        let mut client = Connection::client(
            &ClientConfig::builder(ClientPolicy::public())
                .roots(roots)
                .server_name(name)
                .verification_time(Time::utc(year, 1, 1, 0, 0, 0))
                .build()
                .unwrap(),
        )
        .unwrap();
        server.feed(&client.pop().unwrap()).unwrap();
        let e = client.feed(&server.pop().unwrap()).unwrap_err();
        assert!(e.certificate().is_some(), "{e:?}");
    }
}
#[test]
fn drivers_untrusted_peer_gets_fatal_alert() {
    use straumr_tls::tls::Error;
    for version in [TLSv1_2, TLSv1_3] {
        let (listener, cfg, _) = local();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let io = limited(listener.accept().unwrap().0);
            let err =
                TlsStream::new(io, Connection::server(&cfg)).expect_err("untrusted handshake");
            assert!(
                matches!(
                    err.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                    Some(Error::AlertReceived(_))
                ),
                "{err:?}"
            );
        });
        let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
            .server_name("localhost")
            .build()
            .unwrap();
        let io = limited(TcpStream::connect(addr).unwrap());
        let err = TlsStream::new(io, Connection::client(&client).unwrap())
            .expect_err("empty trust store");
        assert!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<Error>())
                .is_some_and(|e| e.certificate().is_some()),
            "{err:?}"
        );
        peer.join().unwrap();
    }
}

/// Each reason for a refusal has its own name, and the alert RFC 8446 section
/// 6.2 has for it.
#[test]
fn drivers_tell_certificate_failures_apart() {
    use straumr_tls::{
        ec::{BoxedEcdsaPrivateKey, CurveId},
        rng::OsRng,
        tls::{
            AlertDescription, CertificatePolicy, CertificateReason, Error, ReferenceName,
            SigningKey,
        },
        x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
    };
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2045, 1, 1, 0, 0, 0),
    );
    let ca_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let ca_name = DistinguishedName::common_name("test CA");
    let ca_signer = CertSigner::Ecdsa(&ca_key);
    let ca =
        Certificate::self_signed_general(&ca_signer, &ca_name, &validity, 1, true, &[]).unwrap();
    let mut ca_roots = RootCertStore::new();
    ca_roots.add_der(ca.to_der().to_vec()).unwrap();
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let signer = CertSigner::Ecdsa(&key);
    let localhost = DistinguishedName::common_name("localhost");
    let issued = Certificate::issue_general(
        &ca_signer,
        &ca_name,
        &localhost,
        &signer.public_key(),
        &validity,
        2,
        false,
        &["localhost"],
    )
    .unwrap();
    let own =
        Certificate::self_signed_general(&signer, &localhost, &validity, 3, false, &["localhost"])
            .unwrap();
    // Trusts another certificate of the same name.
    let (_, _, _, namesake) = support::identity("p256");
    let empty = RootCertStore::new;
    let unknown = AlertDescription::UnknownCa;
    for version in [TLSv1_2, TLSv1_3] {
        for (cert, roots, name, year, reason, alert) in [
            (
                &issued,
                ca_roots.clone(),
                "other.example",
                2030,
                CertificateReason::NameMismatch,
                AlertDescription::BadCertificate,
            ),
            (
                &issued,
                ca_roots.clone(),
                "localhost",
                2046,
                CertificateReason::Expired,
                AlertDescription::CertificateExpired,
            ),
            (
                &issued,
                empty(),
                "localhost",
                2030,
                CertificateReason::UnknownIssuer,
                unknown,
            ),
            (
                &own,
                empty(),
                "localhost",
                2030,
                CertificateReason::SelfSigned,
                unknown,
            ),
            (
                &own,
                namesake.clone(),
                "localhost",
                2030,
                CertificateReason::SelfSigned,
                unknown,
            ),
        ] {
            let server = ServerConfig::builder(
                ServerPolicy::public(),
                Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key.clone()))
                    .unwrap(),
            )
            .build()
            .unwrap();
            let time = Time::utc(year, 1, 1, 0, 0, 0);
            let alone = CertificatePolicy::new(roots.clone())
                .verify_server_chain(
                    &[cert.to_der().to_vec()],
                    &ReferenceName::parse(name).unwrap(),
                    &time,
                )
                .unwrap_err();
            let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
                .roots(roots)
                .server_name(name)
                .verification_time(time)
                .build()
                .unwrap();
            let mut server = Connection::server(&server);
            let mut client = Connection::client(&client).unwrap();
            server.feed(&client.pop().unwrap()).unwrap();
            let got = client.feed(&server.pop().unwrap()).unwrap_err();
            assert_eq!(got, alone);
            let refusal = got.certificate().unwrap();
            assert_eq!(refusal.reason(), &reason);
            assert_eq!(refusal.position(), Some(0));
            assert_eq!(refusal.alert(), alert);
            assert_eq!(
                server.feed(&client.pop().unwrap()).unwrap_err(),
                Error::AlertReceived(alert),
                "{reason:?}"
            );
        }
    }
}

/// A platform verifier may answer with an alert only. The wrong name and the
/// self-signed certificate are still told apart.
#[test]
fn drivers_tell_platform_failures_apart() {
    use std::sync::Arc;
    use straumr_tls::tls::{
        AlertDescription, CertificateReason, CertificateVerifier, PeerCertificates, VerifierError,
    };
    struct Unknown;
    impl CertificateVerifier for Unknown {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            Err(AlertDescription::UnknownCa.into())
        }
    }
    for version in [TLSv1_2, TLSv1_3] {
        for (name, reason) in [
            ("other.example", CertificateReason::NameMismatch),
            ("localhost", CertificateReason::SelfSigned),
        ] {
            let (_, cfg, _) = local();
            let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
                .server_name(name)
                .platform_verifier(Arc::new(Unknown))
                .build()
                .unwrap();
            let mut server = Connection::server(&cfg);
            let mut client = Connection::client(&client).unwrap();
            server.feed(&client.pop().unwrap()).unwrap();
            let error = client.feed(&server.pop().unwrap()).unwrap_err();
            let refusal = error.certificate().unwrap();
            assert_eq!((refusal.reason(), refusal.position()), (&reason, Some(0)));
        }
    }
}

/// Another protocol is refused at its first byte, not after a timeout.
#[test]
fn drivers_refuse_plain_text() {
    use straumr_tls::tls::{AlertDescription, Error, peek_client_hello};
    let (_, _, roots) = local();
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        let server = serving(versions);
        let client = ClientConfig::builder(ClientPolicy::public().versions(versions))
            .roots(roots.clone())
            .server_name("localhost")
            .build()
            .unwrap();
        for text in [
            "G",
            "GET / HTTP/1.1\r\n\r\n",
            "HTTP/1.1 400 Bad Request\r\n",
            "SSH-2.0",
        ] {
            assert_eq!(peek_client_hello(text.as_bytes()), Err(Error::NotTls));
            for mut conn in [
                Connection::server(&server),
                Connection::client(&client).unwrap(),
            ] {
                conn.pop().unwrap();
                assert_eq!(conn.feed(text.as_bytes()), Err(Error::NotTls));
                assert_eq!(Error::NotTls.certificate(), None);
                let alert = [2, AlertDescription::UnexpectedMessage.as_u8()];
                assert!(conn.pop().unwrap().ends_with(&alert));
                assert_eq!(conn.feed(b"more"), Err(Error::InappropriateState));
            }
        }
    }

    // The server still waits for the peer, so only the first bytes can tell.
    let (listener, cfg, _) = local();
    let mut plain = limited(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
    plain.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let error = TlsStream::new(
        limited(listener.accept().unwrap().0),
        Connection::server(&cfg),
    )
    .unwrap_err();
    assert_eq!(
        error.get_ref().and_then(|e| e.downcast_ref::<Error>()),
        Some(&Error::NotTls)
    );
}

#[test]
fn drivers_tamper() {
    for v in [TLSv1_2, TLSv1_3] {
        let (_, cfg, roots) = local();
        let mut server = Connection::server(&cfg);
        let mut client = Connection::client(
            &ClientConfig::builder(ClientPolicy::public().versions(&[v]))
                .roots(roots)
                .server_name("localhost")
                .build()
                .unwrap(),
        )
        .unwrap();
        for _ in 0..8 {
            server.feed(&client.pop().unwrap()).unwrap();
            client.feed(&server.pop().unwrap()).unwrap();
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        client.send(b"protected").unwrap();
        let mut record = client.pop().unwrap();
        *record.last_mut().unwrap() ^= 1;
        assert!(server.feed(&record).is_err());
        assert!(server.recv().unwrap().is_empty());
    }
}
#[cfg(feature = "ureq")]
mod http {
    use super::*;
    use straumr_tls::TlsConnector;
    use ureq::{
        Agent,
        unversioned::{
            resolver::DefaultResolver,
            transport::{
                Buffers, ConnectionDetails, Connector, NextTimeout, TcpConnector, Transport,
            },
        },
    };
    /// Like bz's idle transport, require the ureq deadline to survive every
    /// call into the underlying socket, including the first ClientHello.
    #[derive(Debug)]
    struct Observe;
    impl<T: Transport> Connector<T> for Observe {
        type Out = Watched<T>;

        fn connect(
            &self,
            _: &ConnectionDetails,
            previous: Option<T>,
        ) -> Result<Option<Self::Out>, ureq::Error> {
            Ok(previous.map(Watched))
        }
    }

    #[derive(Debug)]
    struct Watched<T>(T);
    impl<T: Transport> Transport for Watched<T> {
        fn buffers(&mut self) -> &mut dyn Buffers {
            self.0.buffers()
        }
        fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
            check_timeout(timeout);
            self.0.transmit_output(n, timeout)
        }
        fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
            check_timeout(timeout);
            self.0.await_input(timeout)
        }
        fn is_open(&mut self) -> bool {
            self.0.is_open()
        }
    }
    fn check_timeout(t: NextTimeout) {
        assert!(!t.after.is_not_happening());
        assert!(*t.after <= Duration::from_secs(8));
        assert_eq!(*t.per_read.unwrap(), Duration::from_millis(500));
        assert_eq!(*t.per_write.unwrap(), Duration::from_secs(2));
    }

    fn agent(connector: TlsConnector) -> Agent {
        let cfg = Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(8)))
            .timeout_per_read(Some(Duration::from_millis(500)))
            .timeout_per_write(Some(Duration::from_secs(2)))
            .build();
        Agent::with_parts(
            cfg,
            ().chain(TcpConnector::default())
                .chain(Observe)
                .chain(connector),
            DefaultResolver::default(),
        )
    }
    #[test]
    fn drivers_ureq() {
        for mode in ["ok", "handshake", "body", "explicitly insecure"] {
            let (listener, cfg, roots) = local();
            let url = format!(
                "https://localhost:{}/",
                listener.local_addr().unwrap().port()
            );
            let peer = thread::spawn(move || {
                let socket = limited(listener.accept().unwrap().0);
                if mode == "handshake" {
                    let mut bytes = [0; 5];
                    (&socket).read_exact(&mut bytes).unwrap();
                    thread::sleep(Duration::from_secs(1));
                    return;
                }
                let mut s = TlsStream::new(socket, Connection::server(&cfg)).unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    let mut x = [0];
                    s.read_exact(&mut x).unwrap();
                    req.push(x[0]);
                }
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe")
                    .unwrap();
                if mode == "body" {
                    thread::sleep(Duration::from_secs(1));
                    return;
                }
                s.write_all(b"llo").unwrap();
                s.close().unwrap();
            });
            let config = ClientConfig::builder(ClientPolicy::public());
            let config = if mode == "explicitly insecure" {
                config.dangerously_accept_invalid_certificates()
            } else {
                config.roots(roots)
            };
            let connector = TlsConnector::new(&config.build().unwrap()).unwrap();
            let response = agent(connector).get(&url).call();
            if mode == "handshake" {
                assert!(matches!(
                    response.unwrap_err(),
                    ureq::Error::Timeout(ureq::Timeout::PerRead)
                ));
            } else {
                let body = response.unwrap().body_mut().read_to_string();
                if mode == "ok" || mode == "explicitly insecure" {
                    assert_eq!(body.unwrap(), "hello");
                } else {
                    assert!(matches!(
                        body.unwrap_err(),
                        ureq::Error::Timeout(ureq::Timeout::PerRead)
                    ));
                }
            }
            peer.join().unwrap();
        }
    }
    #[cfg(feature = "webpki-roots")]
    #[test]
    #[ignore = "requires public internet"]
    fn public_https() {
        let config = ClientConfig::builder(ClientPolicy::public()).roots(RootCertStore::mozilla());
        let a = agent(TlsConnector::new(&config.build().unwrap()).unwrap());
        for url in ["https://example.com/", "https://www.rust-lang.org/"] {
            assert!(a.get(url).call().unwrap().status().is_success());
        }
    }
}

#[test]
fn drivers_excluded_configuration() {
    use straumr_tls::tls::NamedGroup;
    let hybrid = NamedGroup::Secp384r1MlKem1024;
    assert_eq!(NamedGroup::from_codepoint(0x11ed), Some(hybrid));
    assert_eq!(NamedGroup::from_name("SecP384r1MLKEM1024"), Some(hybrid));
    assert_eq!(hybrid.name(), "SecP384r1MLKEM1024");
    assert_eq!(hybrid.codepoint(), 0x11ed);
    for code in [0x19, 0x11eb, 0x100, 0x101, 0x102, 0x103, 0x104] {
        assert_eq!(NamedGroup::from_codepoint(code), None);
    }
    for code in [0x002f, 0x009c] {
        assert!(straumr_tls::tls::SupportedCipherSuite::from_codepoint(code).is_none());
    }
    let policy = ClientPolicy::public().versions(&[TLSv1_1, TLSv1_3]);
    let config = ClientConfig::builder(policy).server_name("localhost");
    assert_eq!(
        config.build().err(),
        Some(straumr_tls::tls::ConfigError::NotInProfile(
            straumr_tls::tls::PolicySetting::Versions
        ))
    );
}

#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet"]
fn public_versions() {
    for version in [TLSv1_2, TLSv1_3] {
        let cfg = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
            .roots(RootCertStore::configured().unwrap())
            .server_name("example.com")
            .alpn(vec![b"http/1.1".to_vec()])
            .build()
            .unwrap();
        let mut stream = TlsStream::new(
            limited(TcpStream::connect("example.com:443").unwrap()),
            Connection::client(&cfg).unwrap(),
        )
        .unwrap();
        assert_eq!(stream.connection().negotiated_version(), Some(version));
        stream
            .write_all(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut status = [0; 12];
        stream.read_exact(&mut status).unwrap();
        assert_eq!(&status, b"HTTP/1.1 200");
        eprintln!(
            "example.com {version:?} {:?} HTTP 200",
            stream.connection().negotiated_cipher_suite_name()
        );
        stream.close().unwrap();
    }
}

#[test]
#[ignore = "release CPU measurement"]
fn cpu_handshakes() {
    use straumr_tls::tls::NamedGroup::{Secp256r1, X25519};
    for (v, suite) in [(TLSv1_2, 0xc02b), (TLSv1_3, 0x1301)] {
        let suite = straumr_tls::tls::SupportedCipherSuite::from_codepoint(suite).unwrap();
        let (key, cert, _, roots) = support::identity("p256");
        let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
        let policy = ServerPolicy::public()
            .versions(&[v])
            .cipher_suites(&[suite])
            .key_exchange_groups(&[X25519]);
        let server = ServerConfig::builder(policy, identity).build().unwrap();
        // P-256 is there for the certificate, which TLS 1.2 checks against it.
        let policy = ClientPolicy::public()
            .versions(&[v])
            .cipher_suites(&[suite])
            .key_exchange_groups(&[X25519, Secp256r1]);
        let client = ClientConfig::builder(policy)
            .roots(roots)
            .server_name("localhost")
            .build()
            .unwrap();
        let run = || {
            let mut c = Connection::client(&client).unwrap();
            let mut s = Connection::server(&server);
            while !(c.is_handshake_complete() && s.is_handshake_complete()) {
                let a = c.pop().unwrap();
                if !a.is_empty() {
                    assert_eq!(s.feed(&a).unwrap(), a.len());
                }
                let b = s.pop().unwrap();
                if !b.is_empty() {
                    assert_eq!(c.feed(&b).unwrap(), b.len());
                }
                assert!(!a.is_empty() || !b.is_empty());
            }
            for peer in [&c, &s] {
                assert_eq!(peer.negotiated_version(), Some(v));
                assert_eq!(peer.negotiated_cipher_suite(), Some(suite));
                assert_eq!(peer.negotiated_group(), Some(X25519));
            }
        };
        run();
        let start = std::time::Instant::now();
        let mut count = 0;
        while start.elapsed() < Duration::from_secs(2) {
            run();
            count += 1;
        }
        eprintln!(
            "{v:?} {count} full pairs, {:.1} handshakes/s",
            f64::from(count) / start.elapsed().as_secs_f64()
        );
    }
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_starttls_and_truncation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(12), async {
            for version in [TLSv1_2, TLSv1_3] {
                for clean in [false, true] {
                    let (key, cert, _, roots) = support::identity("p384");
                    let server = ServerConfig::builder(
                        ServerPolicy::public(),
                        Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
                    )
                    .build()
                    .unwrap();
                    let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
                        .roots(roots)
                        .server_name("localhost")
                        .build()
                        .unwrap();
                    let (mut a, mut b) = duplex(1);
                    let peer = tokio::spawn(async move {
                        let mut start = [0; 10];
                        a.read_exact(&mut start).await.unwrap();
                        assert_eq!(&start, b"STARTTLS\r\n");
                        a.write_all(b"OK\r\n").await.unwrap();
                        let mut tls = TlsStream::new_async(a, Connection::server(&server))
                            .await
                            .unwrap();
                        let mut data = [0; 9];
                        tls.read_exact(&mut data).await.unwrap();
                        assert_eq!(&data, b"plaintext");
                        tls.write_all(&[7; 16385]).await.unwrap();
                        tls.flush().await.unwrap();
                        if clean {
                            tls.shutdown().await.unwrap();
                            let mut reply = Vec::new();
                            tls.read_to_end(&mut reply).await.unwrap();
                            if version == TLSv1_3 {
                                assert_eq!(reply, b"end");
                            }
                        }
                    });
                    b.write_all(b"STARTTLS\r\n").await.unwrap();
                    let mut response = [0; 4];
                    b.read_exact(&mut response).await.unwrap();
                    assert_eq!(&response, b"OK\r\n");
                    let mut tls = TlsStream::new_async(b, Connection::client(&client).unwrap())
                        .await
                        .unwrap();
                    tls.write_all(b"plaintext").await.unwrap();
                    let mut data = Vec::new();
                    let read = tls.read_to_end(&mut data).await;
                    assert_eq!(data, vec![7; 16385]);
                    if clean {
                        assert_eq!(read.unwrap(), 16385);
                        if version == TLSv1_3 {
                            tls.write_all(b"end").await.unwrap();
                            tls.shutdown().await.unwrap();
                        }
                    } else {
                        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                    }
                    peer.await.unwrap();
                }
            }
        })
        .await
        .unwrap();
    });
}

/// Both ends have verifiers that block, on a transport that holds one byte each way. The
/// flights cross, so each has to read while its own output cannot leave.
#[cfg(feature = "tokio")]
#[test]
fn tokio_blocking_verifiers_on_both_ends_do_not_wait_for_each_other() {
    use std::sync::Arc;
    use straumr_tls::tls::{CertificateVerifier, ClientAuth, PeerCertificates, VerifierError};
    struct Anyone;
    impl CertificateVerifier for Anyone {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            Ok(())
        }
        fn blocks(&self) -> bool {
            true
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    for version in [TLSv1_2, TLSv1_3] {
        let (key, cert, _, roots) = support::identity("p384");
        let own = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
        let server = ServerConfig::builder(ServerPolicy::public(), own.clone())
            .client_auth(ClientAuth::new(roots.clone(), true))
            .certificate_verifier(Arc::new(Anyone))
            .build()
            .unwrap();
        let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
            .roots(roots)
            .server_name("localhost")
            .identity(own)
            .certificate_verifier(Arc::new(Anyone))
            .build()
            .unwrap();
        runtime.block_on(async {
            let (a, b) = tokio::io::duplex(1);
            let peer =
                tokio::spawn(
                    async move { TlsStream::new_async(a, Connection::server(&server)).await },
                );
            let ends = async {
                let client = TlsStream::new_async(b, Connection::client(&client).unwrap()).await;
                (peer.await.unwrap(), client)
            };
            let (server, client) = tokio::time::timeout(Duration::from_secs(12), ends)
                .await
                .unwrap();
            let served = server.unwrap();
            assert!(served.connection().peer_certificates().is_some());
            client.unwrap();
        });
    }
}

/// The panic of a verifier goes on in the task that runs the handshake, whether or not the
/// verifier says that it blocks.
#[cfg(feature = "tokio")]
#[test]
fn tokio_a_verifiers_panic_ends_the_handshake_that_asked_it() {
    use std::sync::Arc;
    use straumr_tls::tls::{CertificateVerifier, ClientAuth, PeerCertificates, VerifierError};
    struct Panics {
        blocks: bool,
    }
    impl CertificateVerifier for Panics {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            std::panic::panic_any(thread::current().id())
        }
        fn blocks(&self) -> bool {
            self.blocks
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (key, cert, _, roots) = support::identity("p384");
    let own = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    for (version, blocks, at_client) in [
        (TLSv1_2, true, true),
        (TLSv1_2, true, false),
        (TLSv1_3, true, true),
        (TLSv1_3, true, false),
        (TLSv1_3, false, true),
    ] {
        let mut server = ServerConfig::builder(ServerPolicy::public(), own.clone())
            .client_auth(ClientAuth::new(roots.clone(), true));
        let mut client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
            .roots(roots.clone())
            .server_name("localhost")
            .identity(own.clone());
        if at_client {
            client = client.certificate_verifier(Arc::new(Panics { blocks }));
        } else {
            server = server.certificate_verifier(Arc::new(Panics { blocks }));
        }
        let server = Connection::server(&server.build().unwrap());
        let client = Connection::client(&client.build().unwrap()).unwrap();
        runtime.block_on(async {
            let (a, b) = tokio::io::duplex(1 << 16);
            let (asked, conn, io) = if at_client {
                (client, server, (a, b))
            } else {
                (server, client, (a, b))
            };
            // The other end is there until the first one has ended.
            let peer = tokio::spawn(TlsStream::new_async(io.1, conn));
            let asked = tokio::spawn(TlsStream::new_async(io.0, asked));
            let ended = tokio::time::timeout(Duration::from_secs(12), asked)
                .await
                .expect("the handshake waits for ever");
            let panic = ended.expect_err("it went on").into_panic();
            let asked_on = panic.downcast_ref::<thread::ThreadId>().unwrap();
            assert_eq!(*asked_on != thread::current().id(), blocks);
            let peer = tokio::time::timeout(Duration::from_secs(12), peer).await;
            drop(peer.unwrap().unwrap());
        });
    }
}

/// A verifier that blocks runs off the executor: on a single-threaded
/// runtime it waits for a task that can only run if the executor is free.
#[cfg(feature = "tokio")]
#[test]
fn tokio_blocking_verifier_leaves_the_executor_alone() {
    use std::sync::{Arc, Mutex, mpsc};
    use straumr_tls::tls::{CertificateVerifier, PeerCertificates, VerifierError};
    use tokio::io::duplex;
    struct Waits(Mutex<mpsc::Receiver<()>>);
    impl CertificateVerifier for Waits {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            let rx = self
                .0
                .lock()
                .map_err(|_| VerifierError::unavailable("poisoned"))?;
            rx.recv_timeout(Duration::from_secs(10))
                .map_err(VerifierError::unavailable)
        }
        fn blocks(&self) -> bool {
            true
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        for version in [TLSv1_2, TLSv1_3] {
            let (tx, rx) = mpsc::channel();
            let (key, cert, _, roots) = support::identity("p384");
            let server = ServerConfig::builder(
                ServerPolicy::public(),
                Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
            )
            .build()
            .unwrap();
            let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
                .roots(roots)
                .server_name("localhost")
                .certificate_verifier(Arc::new(Waits(Mutex::new(rx))))
                .build()
                .unwrap();
            let client = Connection::client(&client).unwrap();
            assert!(client.verifier_blocks());
            let (a, b) = duplex(1 << 16);
            let peer = tokio::spawn(async move {
                TlsStream::new_async(a, Connection::server(&server))
                    .await
                    .map(|_| ())
            });
            let release = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                tx.send(()).unwrap();
            });
            tokio::time::timeout(Duration::from_secs(12), TlsStream::new_async(b, client))
                .await
                .unwrap()
                .unwrap();
            release.await.unwrap();
            peer.await.unwrap().unwrap();
        }
    });
}

/// The async driver must deliver the fatal alert before reporting a protocol
/// error, as the blocking one does. Without it the peer sees a bare EOF.
#[cfg(feature = "tokio")]
#[test]
fn tokio_protocol_error_sends_the_alert() {
    use straumr_tls::tls::{AlertDescription, Error};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(12), async {
            for version in [TLSv1_2, TLSv1_3] {
                let (key, cert, _, roots) = support::identity("p384");
                let server = ServerConfig::builder(
                    ServerPolicy::public(),
                    Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
                )
                .build()
                .unwrap();
                let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
                    .roots(roots)
                    .server_name("localhost")
                    .build()
                    .unwrap();
                let (a, b) = duplex(65536);
                let peer = tokio::spawn(async move {
                    TlsStream::new_async(a, Connection::server(&server))
                        .await
                        .unwrap()
                });
                let mut tls = TlsStream::new_async(b, Connection::client(&client).unwrap())
                    .await
                    .unwrap();
                let mut peer = peer.await.unwrap();
                // A record that no key can open.
                peer.get_mut()
                    .write_all(&[&[23, 3, 3, 0, 32][..], &[0; 32]].concat())
                    .await
                    .unwrap();
                let mut byte = [0];
                let error = tls.read(&mut byte).await.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                let error = peer.read(&mut byte).await.unwrap_err();
                assert!(matches!(
                    error.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                    Some(Error::AlertReceived(AlertDescription::BadRecordMac))
                ));
            }
        })
        .await
        .unwrap();
    });
}

/// A peer that sends close_notify and goes away has ended the stream: both
/// drivers report the end, on every version, even though the close_notify
/// they answer with (TLS 1.2) can no longer be delivered.
#[test]
fn drivers_end_at_close_notify_when_the_peer_is_gone() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct Hangup {
        inner: TcpStream,
        gone: Arc<AtomicBool>,
    }
    impl Read for Hangup {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }
    impl Write for Hangup {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.gone.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }
    for version in [TLSv1_2, TLSv1_3] {
        let (listener, cfg, roots) = local();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let mut s = TlsStream::new(
                limited(listener.accept().unwrap().0),
                Connection::server(&cfg),
            )
            .unwrap();
            s.write_all(&[3; 1000]).unwrap();
            s.close().unwrap();
        });
        let cfg = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
            .roots(roots)
            .server_name("localhost")
            .build()
            .unwrap();
        let gone = Arc::new(AtomicBool::new(false));
        let transport = Hangup {
            inner: limited(TcpStream::connect(addr).unwrap()),
            gone: Arc::clone(&gone),
        };
        let mut s = TlsStream::new(transport, Connection::client(&cfg).unwrap()).unwrap();
        peer.join().unwrap();
        gone.store(true, Ordering::SeqCst);
        let mut out = Vec::new();
        assert_eq!(s.read_to_end(&mut out).unwrap(), 1000, "{version:?}");
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
        // TLS 1.3 leaves our side open, so the engine takes the bytes and
        // the write counts them; the transport's refusal comes back on the
        // next call. TLS 1.2 ended our side with its (undeliverable) answer.
        if version == TLSv1_3 {
            assert_eq!(s.write(b"late").unwrap(), 4);
        }
        assert_eq!(
            s.write(b"late").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[cfg(feature = "tokio")]
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(12), async {
                for version in [TLSv1_2, TLSv1_3] {
                    let (key, cert, _, roots) = support::identity("p384");
                    let server = ServerConfig::builder(
                        ServerPolicy::public(),
                        Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
                    )
                    .build()
                    .unwrap();
                    let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]))
                        .roots(roots)
                        .server_name("localhost")
                        .build()
                        .unwrap();
                    let (a, b) = duplex(65536);
                    let peer = tokio::spawn(async move {
                        let mut tls = TlsStream::new_async(a, Connection::server(&server))
                            .await
                            .unwrap();
                        tls.write_all(&[3; 1000]).await.unwrap();
                        tls.shutdown().await.unwrap();
                        // Dropping the stream drops the duplex half, so the
                        // client's answering close_notify has nowhere to go.
                    });
                    let mut tls = TlsStream::new_async(b, Connection::client(&client).unwrap())
                        .await
                        .unwrap();
                    peer.await.unwrap();
                    let mut out = Vec::new();
                    assert_eq!(
                        tls.read_to_end(&mut out).await.unwrap(),
                        1000,
                        "{version:?}"
                    );
                    assert_eq!(tls.read(&mut [0]).await.unwrap(), 0);
                }
            })
            .await
            .unwrap();
        });
    }
}

/// A transport that takes every byte and, once told to, fails the flush
/// that follows a write: the peer has the whole record, yet the writer sees
/// an error.
struct FailingFlush<S> {
    inner: S,
    fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
    written: bool,
}
impl<S> FailingFlush<S> {
    fn new(inner: S, fail: &std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self {
            inner,
            fail: std::sync::Arc::clone(fail),
            written: false,
        }
    }
    /// Whether this flush fails: one after a write, once failing.
    fn failing(&mut self) -> bool {
        core::mem::take(&mut self.written) && self.fail.load(std::sync::atomic::Ordering::SeqCst)
    }
}
fn flush_failure() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "flush failed")
}
impl<S: Read> Read for FailingFlush<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}
impl<S: Write> Write for FailingFlush<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written = true;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()?;
        if self.failing() {
            return Err(flush_failure());
        }
        Ok(())
    }
}

/// A write whose plaintext the engine accepted reports it written, even when
/// pushing the record out then fails; the failure, with its original kind,
/// comes back on the next write and on an explicit flush.
#[test]
fn drivers_count_accepted_bytes_when_the_flush_fails() {
    let (listener, cfg, roots) = local();
    let addr = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let mut s = TlsStream::new(
            limited(listener.accept().unwrap().0),
            Connection::server(&cfg),
        )
        .unwrap();
        let mut got = [0; 5];
        s.read_exact(&mut got).unwrap();
        got
    });
    let cfg = ClientConfig::builder(ClientPolicy::public())
        .roots(roots)
        .server_name("localhost")
        .build()
        .unwrap();
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let io = FailingFlush::new(limited(TcpStream::connect(addr).unwrap()), &fail);
    let mut s = TlsStream::new(io, Connection::client(&cfg).unwrap()).unwrap();
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(s.write(b"hello").unwrap(), 5);
    assert_eq!(&peer.join().unwrap(), b"hello");
    let again = s.write(b"more").unwrap_err();
    assert_eq!(again.kind(), io::ErrorKind::ConnectionReset, "{again:?}");
    assert_eq!(
        s.flush().unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
}

#[cfg(feature = "tokio")]
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for FailingFlush<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
#[cfg(feature = "tokio")]
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for FailingFlush<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.written = true;
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_flush(cx))?;
        if self.failing() {
            return std::task::Poll::Ready(Err(flush_failure()));
        }
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The asynchronous writer's form of the rule above: shutdown reports the
/// latched failure as well.
#[cfg(feature = "tokio")]
#[test]
fn tokio_counts_accepted_bytes_when_the_flush_fails() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (key, cert, _, roots) = support::identity("p384");
            let server = ServerConfig::builder(
                ServerPolicy::public(),
                Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
            )
            .build()
            .unwrap();
            let client = ClientConfig::builder(ClientPolicy::public())
                .roots(roots)
                .server_name("localhost")
                .build()
                .unwrap();
            let (a, b) = duplex(1 << 16);
            let peer = tokio::spawn(async move {
                let mut tls = TlsStream::new_async(a, Connection::server(&server))
                    .await
                    .unwrap();
                let mut got = [0; 5];
                tls.read_exact(&mut got).await.unwrap();
                got
            });
            let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let io = FailingFlush::new(b, &fail);
            let mut tls = TlsStream::new_async(io, Connection::client(&client).unwrap())
                .await
                .unwrap();
            fail.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(tls.write(b"hello").await.unwrap(), 5);
            assert_eq!(&peer.await.unwrap(), b"hello");
            let again = tls.write(b"more").await.unwrap_err();
            assert_eq!(again.kind(), io::ErrorKind::ConnectionReset, "{again:?}");
            assert_eq!(
                tls.flush().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
            assert_eq!(
                tls.shutdown().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
        })
        .await
        .unwrap();
    });
}
