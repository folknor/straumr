use std::{
    io::{self, Read, Write},
    net::TcpListener,
    thread,
};
use straumr_pki::RootCertStore;
use straumr_test_support::{EXPIRED, Peer, VALID_FROM, VALID_UNTIL, patience};
use straumr_tls::{
    TlsStream,
    tls::ProtocolVersion::*,
    tls::{
        ClientConfig, ClientPolicy, Connection, Identity, RootTrust, ServerConfig, ServerPolicy,
        Trust,
    },
};

fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn local() -> (ServerConfig, RootCertStore) {
    serving(ServerPolicy::public())
}

fn serving(policy: ServerPolicy) -> (ServerConfig, RootCertStore) {
    let (key, cert, _, roots) = straumr_test_tls::identity("p256");
    let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    (
        ServerConfig::builder(policy, identity).build().unwrap(),
        roots,
    )
}

#[test]
fn drivers_close_and_truncation() {
    for version in [TLSv1_2, TLSv1_3] {
        for clean in [true, false] {
            let (cfg, roots) = local();
            let listener = listen();
            let addr = listener.local_addr().unwrap();
            let peer = thread::spawn(move || {
                let mut s = TlsStream::new(
                    Peer::accept(&listener, patience()),
                    Connection::server(&cfg),
                )
                .unwrap();
                s.write_all(&[5; 40000]).unwrap();
                if clean {
                    s.close().unwrap();
                    assert_eq!(s.read(&mut [0]).unwrap(), 0);
                }
            });
            let cfg = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                Trust::roots(roots).unwrap(),
            )
            .server_name("localhost")
            .build()
            .unwrap();
            let mut s = TlsStream::new(
                Peer::connect(addr, patience()),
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
            straumr_test_support::joined("the peer", patience(), peer);
        }
    }
}
/// A close_notify injected before the handshake completes fails the
/// blocking constructor as a protocol error, while the peer still holds the
/// connection open, so the failure cannot be an ordinary transport EOF.
#[test]
fn drivers_close_notify_mid_handshake_fails_the_constructor() {
    let (_, _, _, roots) = straumr_test_tls::identity("p256");
    let listener = listen();
    let addr = listener.local_addr().unwrap();
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let attacker = thread::spawn(move || {
        let mut socket = Peer::accept(&listener, patience());
        let _ = socket.read(&mut [0; 4096]).unwrap();
        // A plaintext warning-level close_notify record.
        socket.write_all(&[21, 0x03, 0x03, 0, 2, 1, 0]).unwrap();
        socket.flush().unwrap();
        // Keep the socket open until the client has decided.
        finished.recv_timeout(patience()).ok();
    });
    let cfg = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let err = TlsStream::new(
        Peer::connect(addr, patience()),
        Connection::client(&cfg).unwrap(),
    )
    .expect_err("an injected close_notify must fail the handshake");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err:?}");
    done.send(()).unwrap();
    straumr_test_support::joined("the attacker", patience(), attacker);
}
#[test]
fn drivers_reject_bad_name_and_dates() {
    use straumr_pki::{CertificateReason, x509::Time};
    // Both endpoints are valid. Each side of the interval has its own refusal.
    for (name, seconds, reason) in [
        ("other.example", VALID_FROM, CertificateReason::NameMismatch),
        (
            "other.example",
            VALID_UNTIL,
            CertificateReason::NameMismatch,
        ),
        (
            "localhost",
            VALID_FROM.checked_sub(1).unwrap(),
            CertificateReason::NotYetValid,
        ),
        ("localhost", EXPIRED, CertificateReason::Expired),
    ] {
        let (cfg, roots) = local();
        let mut server = Connection::server(&cfg);
        let trust = RootTrust::new(roots)
            .unwrap()
            .verification_time(Time::from_unix(seconds));
        let mut client = Connection::client(
            &ClientConfig::builder(ClientPolicy::public(), trust)
                .server_name(name)
                .build()
                .unwrap(),
        )
        .unwrap();
        server.feed(&client.pop()).unwrap();
        let e = client.feed(&server.pop()).unwrap_err();
        assert_eq!(
            e.certificate().unwrap().reason(),
            &reason,
            "{name} at {seconds:?}"
        );
    }
}
#[test]
fn drivers_untrusted_peer_gets_fatal_alert() {
    use straumr_tls::tls::Error;
    for version in [TLSv1_2, TLSv1_3] {
        let (cfg, _) = local();
        let listener = listen();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let io = Peer::accept(&listener, patience());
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
        let (_, _, _, others) = straumr_test_tls::identity("p256");
        let policy = ClientPolicy::public().versions(&[version]);
        let client = ClientConfig::builder(policy, Trust::roots(others).unwrap())
            .server_name("localhost")
            .build()
            .unwrap();
        let io = Peer::connect(addr, patience());
        let err = TlsStream::new(io, Connection::client(&client).unwrap())
            .expect_err("the root of another server");
        assert!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<Error>())
                .is_some_and(|e| e.certificate().is_some()),
            "{err:?}"
        );
        straumr_test_support::joined("the peer", patience(), peer);
    }
}

/// Each reason for a refusal has its own name, and the alert RFC 8446 section
/// 6.2 has for it.
#[test]
fn drivers_tell_certificate_failures_apart() {
    use straumr_base::entropy::OsRng;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    use straumr_pki::{
        CertificatePolicy, CertificateReason, ReferenceName,
        x509::{CertSigner, DistinguishedName, Time},
    };
    use straumr_tls::tls::{AlertDescription, Error, SigningKey};
    let validity = straumr_test_tls::validity();
    let ca_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let ca_name = DistinguishedName::common_name("test CA");
    let ca_signer = CertSigner::Ecdsa(&ca_key);
    let ca = Issuer::self_signed(
        ca_signer,
        Profile::new(
            &ca_name,
            &ca_signer.public_key(),
            &validity,
            1,
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
        ),
    )
    .unwrap();
    let mut ca_roots = RootCertStore::new();
    ca_roots.add_der(ca.to_der()).unwrap();
    let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let signer = CertSigner::Ecdsa(&key);
    let localhost = DistinguishedName::common_name("localhost");
    let issued = Issuer::from_certificate(&ca, ca_signer)
        .unwrap()
        .issue(
            Profile::new(
                &localhost,
                &signer.public_key(),
                &validity,
                2,
                straumr_pki::x509::DeclaredRole::EndEntity,
            )
            .with_names(&straumr_pki::x509::GeneralName::hosts(["localhost"]).unwrap())
            .unwrap(),
        )
        .unwrap();
    let own = Issuer::self_signed(
        signer,
        Profile::new(
            &localhost,
            &signer.public_key(),
            &validity,
            3,
            straumr_pki::x509::DeclaredRole::EndEntity,
        )
        .with_names(&straumr_pki::x509::GeneralName::hosts(["localhost"]).unwrap())
        .unwrap(),
    )
    .unwrap();
    // Trusts another certificate of the same name.
    let (_, _, _, namesake) = straumr_test_tls::identity("p256");
    let stranger = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let stranger = Issuer::self_signed(
        CertSigner::Ecdsa(&stranger),
        Profile::new(
            &DistinguishedName::common_name("another CA"),
            &CertSigner::Ecdsa(&stranger).public_key(),
            &validity,
            1,
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
        ),
    )
    .unwrap();
    let mut elsewhere = RootCertStore::new();
    elsewhere.add_der(stranger.to_der()).unwrap();
    let unknown = AlertDescription::UnknownCa;
    for version in [TLSv1_2, TLSv1_3] {
        for (cert, roots, name, seconds, reason, alert) in [
            (
                &issued,
                ca_roots.clone(),
                "other.example",
                VALID_FROM,
                CertificateReason::NameMismatch,
                AlertDescription::BadCertificate,
            ),
            (
                &issued,
                ca_roots.clone(),
                "localhost",
                EXPIRED,
                CertificateReason::Expired,
                AlertDescription::CertificateExpired,
            ),
            (
                &issued,
                elsewhere.clone(),
                "localhost",
                VALID_FROM,
                CertificateReason::UnknownIssuer,
                unknown,
            ),
            (
                &own,
                elsewhere.clone(),
                "localhost",
                VALID_FROM,
                CertificateReason::SelfSigned,
                unknown,
            ),
            (
                &own,
                namesake.clone(),
                "localhost",
                VALID_FROM,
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
            let time = Time::from_unix(seconds);
            let alone = CertificatePolicy::new(roots.clone())
                .verify_server_chain(
                    &[cert.to_der().to_vec()],
                    &ReferenceName::parse(name).unwrap(),
                    &time,
                )
                .unwrap_err();
            let client = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                RootTrust::new(roots).unwrap().verification_time(time),
            )
            .server_name(name)
            .build()
            .unwrap();
            let mut server = Connection::server(&server);
            let mut client = Connection::client(&client).unwrap();
            server.feed(&client.pop()).unwrap();
            let got = client.feed(&server.pop()).unwrap_err();
            assert_eq!(got, Error::from(alone));
            let refusal = got.certificate().unwrap();
            assert_eq!(refusal.reason(), &reason);
            assert_eq!(refusal.position().map(|i| i.0), Some(0));
            assert_eq!(refusal.alert(), alert);
            assert_eq!(
                server.feed(&client.pop()).unwrap_err(),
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
    use straumr_pki::CertificateReason;
    use straumr_tls::tls::{
        AlertDescription, CertificateVerifier, PeerCertificates, VerifierError,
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
            let (cfg, _) = local();
            let client = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                Trust::platform_verifier(Arc::new(Unknown)),
            )
            .server_name(name)
            .build()
            .unwrap();
            let mut server = Connection::server(&cfg);
            let mut client = Connection::client(&client).unwrap();
            server.feed(&client.pop()).unwrap();
            let error = client.feed(&server.pop()).unwrap_err();
            let refusal = error.certificate().unwrap();
            assert_eq!(
                (refusal.reason(), refusal.position().map(|i| i.0)),
                (&reason, Some(0))
            );
        }
    }
}

/// Another protocol is refused at its first byte, not after a timeout.
#[test]
fn drivers_refuse_plain_text() {
    use straumr_tls::tls::{AlertDescription, Error, peek_client_hello};
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        let (server, roots) = serving(ServerPolicy::public().versions(versions));
        let client = ClientConfig::builder(
            ClientPolicy::public().versions(versions),
            Trust::roots(roots).unwrap(),
        )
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
                conn.pop();
                assert_eq!(conn.feed(text.as_bytes()), Err(Error::NotTls));
                assert_eq!(Error::NotTls.certificate(), None);
                let alert = [2, AlertDescription::UnexpectedMessage.as_u8()];
                assert!(conn.pop().ends_with(&alert));
                assert_eq!(conn.feed(b"more"), Err(Error::InappropriateState));
            }
        }
    }

    // The server still waits for the peer, so only the first bytes can tell.
    let (cfg, _) = local();
    let listener = listen();
    let mut plain = Peer::connect(listener.local_addr().unwrap(), patience());
    plain.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let error = TlsStream::new(
        Peer::accept(&listener, patience()),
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
        let (cfg, roots) = local();
        let mut server = Connection::server(&cfg);
        let mut client = Connection::client(
            &ClientConfig::builder(
                ClientPolicy::public().versions(&[v]),
                Trust::roots(roots).unwrap(),
            )
            .server_name("localhost")
            .build()
            .unwrap(),
        )
        .unwrap();
        for _ in 0..8 {
            server.feed(&client.pop()).unwrap();
            client.feed(&server.pop()).unwrap();
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        client.send(b"protected").unwrap();
        let mut record = client.pop();
        *record.last_mut().unwrap() ^= 1;
        assert!(server.feed(&record).is_err());
        assert!(server.recv().is_empty());
    }
}
#[cfg(feature = "ureq")]
#[path = "drivers/http.rs"]
mod http;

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
    use straumr_tls::tls::ProtocolVersion;
    for bad in [0x0300, 0x0301, 0x0302, 0xaaaa] {
        for codes in [[bad, 0x0304], [0x0304, bad]] {
            let mixed: Option<Vec<_>> = codes
                .into_iter()
                .map(ProtocolVersion::from_codepoint)
                .collect();
            assert_eq!(mixed, None);
        }
    }
    let policy = ClientPolicy::private().versions(&[TLSv1_2, TLSv1_3]);
    let trust = Trust::dangerously_accept_invalid_certificates();
    let config = ClientConfig::builder(policy, trust).server_name("localhost");
    assert_eq!(
        config.build().err(),
        Some(straumr_tls::tls::ConfigError::NotInProfile(
            straumr_tls::tls::PolicySetting::Versions(TLSv1_2)
        ))
    );
}

#[cfg(feature = "webpki-roots")]
const PUBLIC_HOST: &str = "example.com";

#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet"]
fn public_versions() {
    for version in [TLSv1_2, TLSv1_3] {
        let cfg = ClientConfig::builder(
            ClientPolicy::public().versions(&[version]),
            Trust::roots(RootCertStore::mozilla()).unwrap(),
        )
        .server_name(PUBLIC_HOST)
        .alpn(vec![b"http/1.1".to_vec()])
        .build()
        .unwrap();
        let mut stream = TlsStream::new(
            Peer::connect((PUBLIC_HOST, 443), patience()),
            Connection::client(&cfg).unwrap(),
        )
        .unwrap();
        assert_eq!(stream.connection().negotiated_version(), Some(version));
        let request =
            format!("HEAD / HTTP/1.1\r\nHost: {PUBLIC_HOST}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();
        let mut status = [0; 12];
        stream.read_exact(&mut status).unwrap();
        assert_eq!(&status, b"HTTP/1.1 200");
        stream.close().unwrap();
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
        straumr_test_support::woken_within(patience(), async {
            for version in [TLSv1_2, TLSv1_3] {
                for clean in [false, true] {
                    let (key, cert, _, roots) = straumr_test_tls::identity("p384");
                    let server = ServerConfig::builder(
                        ServerPolicy::public(),
                        Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
                    )
                    .build()
                    .unwrap();
                    let client = ClientConfig::builder(
                        ClientPolicy::public().versions(&[version]),
                        Trust::roots(roots).unwrap(),
                    )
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
                        assert_eq!(
                            tls.connection().peer_key_updates(),
                            u64::from(version == TLSv1_3)
                        );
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
                    if version == TLSv1_3 {
                        std::future::poll_fn(|cx| {
                            tls.poll_tokio_request_key_update(cx).into_poll()
                        })
                        .await
                        .unwrap();
                    }
                    tls.write_all(b"plaintext").await.unwrap();
                    let mut data = Vec::new();
                    let read = tls.read_to_end(&mut data).await;
                    assert_eq!(data, vec![7; 16385]);
                    if clean {
                        assert_eq!(read.unwrap(), 16385);
                        if version == TLSv1_3 {
                            tls.write_all(b"end").await.unwrap();
                        }
                        // At one byte of capacity the TLS 1.2 reply is still in flight.
                        tls.shutdown().await.unwrap();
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
        let (key, cert, _, roots) = straumr_test_tls::identity("p384");
        let own = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
        let server = ServerConfig::builder(ServerPolicy::public(), own.clone())
            .client_auth(
                ClientAuth::new(roots.clone(), straumr_tls::tls::ClientAuthMode::Required)
                    .unwrap()
                    .certificate_verifier(Arc::new(Anyone)),
            )
            .build()
            .unwrap();
        let client = ClientConfig::builder(
            ClientPolicy::public().versions(&[version]),
            RootTrust::new(roots)
                .unwrap()
                .certificate_verifier(Arc::new(Anyone)),
        )
        .server_name("localhost")
        .identity(own)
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
            let (server, client) = straumr_test_support::woken_within(patience(), ends)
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
    let (key, cert, _, roots) = straumr_test_tls::identity("p384");
    let own = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    for (version, blocks, at_client) in [
        (TLSv1_2, true, true),
        (TLSv1_2, true, false),
        (TLSv1_3, true, true),
        (TLSv1_3, true, false),
        (TLSv1_3, false, true),
    ] {
        let mut auth =
            ClientAuth::new(roots.clone(), straumr_tls::tls::ClientAuthMode::Required).unwrap();
        let mut trust = RootTrust::new(roots.clone()).unwrap();
        if at_client {
            trust = trust.certificate_verifier(Arc::new(Panics { blocks }));
        } else {
            auth = auth.certificate_verifier(Arc::new(Panics { blocks }));
        }
        let server = ServerConfig::builder(ServerPolicy::public(), own.clone()).client_auth(auth);
        let client = ClientConfig::builder(ClientPolicy::public().versions(&[version]), trust)
            .server_name("localhost")
            .identity(own.clone());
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
            let ended = straumr_test_support::woken_within(patience(), asked)
                .await
                .expect("the handshake waits for ever");
            let panic = ended.expect_err("it went on").into_panic();
            let asked_on = panic.downcast_ref::<thread::ThreadId>().unwrap();
            assert_eq!(*asked_on != thread::current().id(), blocks);
            let peer = straumr_test_support::woken_within(patience(), peer).await;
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
    use tokio::{io::duplex, sync::oneshot};
    /// Says that it was asked, and waits to be let go.
    struct Waits(Mutex<(Option<oneshot::Sender<()>>, mpsc::Receiver<()>)>);
    impl CertificateVerifier for Waits {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            let mut gate = self
                .0
                .lock()
                .map_err(|_| VerifierError::unavailable("poisoned"))?;
            let asked = gate.0.take();
            asked
                .and_then(|asked| asked.send(()).ok())
                .ok_or_else(|| VerifierError::unavailable("asked twice"))?;
            gate.1
                .recv_timeout(patience())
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
            let (asked, waits) = oneshot::channel();
            let (key, cert, _, roots) = straumr_test_tls::identity("p384");
            let server = ServerConfig::builder(
                ServerPolicy::public(),
                Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
            )
            .build()
            .unwrap();
            let client = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                RootTrust::new(roots)
                    .unwrap()
                    .certificate_verifier(Arc::new(Waits(Mutex::new((Some(asked), rx))))),
            )
            .server_name("localhost")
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
                waits.await.unwrap();
                tx.send(()).unwrap();
            });
            straumr_test_support::woken_within(patience(), TlsStream::new_async(b, client))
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
        straumr_test_support::woken_within(patience(), async {
            for version in [TLSv1_2, TLSv1_3] {
                let (key, cert, _, roots) = straumr_test_tls::identity("p384");
                let server = ServerConfig::builder(
                    ServerPolicy::public(),
                    Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
                )
                .build()
                .unwrap();
                let client = ClientConfig::builder(
                    ClientPolicy::public().versions(&[version]),
                    Trust::roots(roots).unwrap(),
                )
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
        inner: Peer,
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
        let (cfg, roots) = local();
        let listener = listen();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let mut s = TlsStream::new(
                Peer::accept(&listener, patience()),
                Connection::server(&cfg),
            )
            .unwrap();
            s.write_all(&[3; 1000]).unwrap();
            s.close().unwrap();
        });
        let cfg = ClientConfig::builder(
            ClientPolicy::public().versions(&[version]),
            Trust::roots(roots).unwrap(),
        )
        .server_name("localhost")
        .build()
        .unwrap();
        let gone = Arc::new(AtomicBool::new(false));
        let transport = Hangup {
            inner: Peer::connect(addr, patience()),
            gone: Arc::clone(&gone),
        };
        let mut s = TlsStream::new(transport, Connection::client(&cfg).unwrap()).unwrap();
        straumr_test_support::joined("the peer", patience(), peer);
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
            straumr_test_support::woken_within(patience(), async {
                for version in [TLSv1_2, TLSv1_3] {
                    let (key, cert, _, roots) = straumr_test_tls::identity("p384");
                    let server = ServerConfig::builder(
                        ServerPolicy::public(),
                        Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
                    )
                    .build()
                    .unwrap();
                    let client = ClientConfig::builder(
                        ClientPolicy::public().versions(&[version]),
                        Trust::roots(roots).unwrap(),
                    )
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
    let (cfg, roots) = local();
    let listener = listen();
    let addr = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let mut s = TlsStream::new(
            Peer::accept(&listener, patience()),
            Connection::server(&cfg),
        )
        .unwrap();
        let mut got = [0; 5];
        s.read_exact(&mut got).unwrap();
        got
    });
    let cfg = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let io = FailingFlush::new(Peer::connect(addr, patience()), &fail);
    let mut s = TlsStream::new(io, Connection::client(&cfg).unwrap()).unwrap();
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(s.write(b"hello").unwrap(), 5);
    assert_eq!(
        &straumr_test_support::joined("the peer", patience(), peer),
        b"hello"
    );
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
        straumr_test_support::woken_within(patience(), async {
            let (key, cert, _, roots) = straumr_test_tls::identity("p384");
            let server = ServerConfig::builder(
                ServerPolicy::public(),
                Identity::new(vec![cert.to_der().to_vec()], key).unwrap(),
            )
            .build()
            .unwrap();
            let client =
                ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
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

use straumr_pki::issue::{Issuer, Profile};
