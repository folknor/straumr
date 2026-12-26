use super::*;
use crate::tls::refusal::expect::*;

/// mTLS with RSA client certificates: the client signs its
/// `CertificateVerify` with `rsa_pss_rsae_sha256` when its leaf carries
/// an `rsaEncryption` SPKI and with `rsa_pss_pss_*` (over the pinned
/// digest) when it carries `id-RSASSA-PSS`, using the signing entropy
/// reserved when the client connection was created. The
/// server verifies each under the matching key form.
#[test]
fn rsa_client_certificates_under_mtls() {
    use crate::test_util::rsa_test_key_b;
    use crate::tls::opts::EngineIdentity;

    let client_key = rsa_test_key_b();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&client_key.to_pkcs1_der()).unwrap();
    let name = DistinguishedName::common_name("mtls-rsa-client");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let rsae_cert = Certificate::self_signed(&client_key, &name, &validity, 1, false).unwrap();
    let pss384_cert = Certificate::self_signed_general(
        &CertSigner::RsaPss(&boxed, crate::hash::HashId::Sha384),
        &name,
        &validity,
        2,
        false,
        &["mtls-rsa-client"],
    )
    .unwrap();
    for client_cert in [rsae_cert, pss384_cert] {
        let (server_config, server_cert_der) = rsa_server();
        let client_cert_der = client_cert.to_der().to_vec();
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .configure(|opts| {
                opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true));
            })
            .configure(|opts| opts.verification_time = Some(fixture_time()));
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = EngineIdentity::with_rsa(alloc::vec![client_cert_der], boxed.clone());
        let mut crng = HmacDrbg::<Sha256>::fixed(b"mtls-rsa-client-rng", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::fixed(b"mtls-rsa-server-rng", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        drive_pair(&mut client, &mut server);
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(server.peer_certificates().unwrap().as_slice().len(), 1);
        client.send_application_data(b"mtls-rsa-ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"mtls-rsa-ping");
    }
}

/// mTLS happy path: server requires a client cert, client presents an
/// P-384 chain signed by a root the server trusts, both sides reach
/// `Connected` and exchange app data.
#[test]
fn mtls_required_round_trip() {
    use crate::tls::RootCertStore;
    use crate::tls::opts::EngineIdentity;

    let (server_config, server_cert_der) = rsa_server();

    // Build a P-384 client cert + the root that signed it (here the
    // leaf is self-signed, so the leaf IS the trust anchor).
    let client_key = crate::test_util::p384_key(b"mtls-client-key");
    let client_name = DistinguishedName::common_name("mtls-client");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let client_cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&client_key),
        &client_name,
        &validity,
        1,
        false,
        &["mtls-client"],
    )
    .unwrap();
    let client_cert_der = client_cert.to_der().to_vec();

    // Server trusts the client's root (self-signed: leaf == root).
    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config = server_config
        .configure(|opts| opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true)))
        .configure(|opts| opts.verification_time = Some(fixture_time()));

    // Client trusts the server's cert.
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    let cc = EngineIdentity::with_ecdsa(alloc::vec![client_cert_der], client_key);

    let mut crng = HmacDrbg::<Sha256>::fixed(b"mtls-client-rng", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"mtls-server-rng", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());

    // The server has the client's leaf cert in its peer-certificates view.
    assert_eq!(server.peer_certificates().unwrap().as_slice().len(), 1);

    // App data flows both ways.
    client.send_application_data(b"mtls-ping").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"mtls-ping");

    server.send_application_data(b"mtls-pong").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"mtls-pong");
}

/// mTLS rejection: server requires a client cert from a SPECIFIC root,
/// client presents a self-signed one → server rejects with
/// `CertificateReason::SelfSigned`.
#[test]
fn mtls_rejects_untrusted_client() {
    use crate::tls::RootCertStore;
    use crate::tls::opts::EngineIdentity;

    let (server_config, server_cert_der) = rsa_server();

    // Trusted client root and an unrelated client cert.
    let trusted_key = crate::test_util::p384_key(b"mtls-trusted-root");
    let trusted_cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&trusted_key),
        &DistinguishedName::common_name("trusted-root"),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &["trusted-root"],
    )
    .unwrap();
    let trusted_der = trusted_cert.to_der().to_vec();

    let untrusted_key = crate::test_util::p384_key(b"mtls-untrusted");
    let untrusted_cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&untrusted_key),
        &DistinguishedName::common_name("untrusted"),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &["untrusted"],
    )
    .unwrap();
    let untrusted_der = untrusted_cert.to_der().to_vec();

    let mut server_roots = RootCertStore::new();
    server_roots.add_der(trusted_der).unwrap();
    let server_config = server_config
        .configure(|opts| opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true)))
        .configure(|opts| opts.verification_time = Some(fixture_time()));

    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    let cc = EngineIdentity::with_ecdsa(alloc::vec![untrusted_der], untrusted_key);

    let mut crng = HmacDrbg::<Sha256>::fixed(b"mtls-bad-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"mtls-bad-server", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    let mut server_err: Option<crate::tls::Error> = None;
    for _ in 0..16 {
        let c = client.write_tls();
        if !c.is_empty() {
            server.read_tls(&c);
            if let Err(e) = server.process_new_packets() {
                server_err = Some(e);
                break;
            }
        }
        let s = server.write_tls();
        if !s.is_empty() {
            client.read_tls(&s);
            drop(client.process_new_packets());
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    assert_eq!(
        why_err(server_err.unwrap()),
        Fault::at(Reason::SelfSigned, 0)
    );
}

/// mTLS optional: server's policy allows an empty client Certificate
/// (no CertificateVerify required), the handshake still completes.
#[test]
fn mtls_optional_no_cert() {
    use crate::tls::RootCertStore;

    let (server_config, server_cert_der) = rsa_server();

    // Empty trust store; required = false.
    let server_roots = RootCertStore::new();
    let server_config = server_config.configure(|opts| {
        opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, false));
    });

    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"mtls-opt-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"mtls-opt-server", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(server.peer_certificates().is_none());
}

// ----- mTLS (commit 5) -----

/// Full mTLS round-trip: server demands a client cert (`required = true`),
/// client presents one, the handshake completes and app data flows both
/// ways.
#[test]
fn tls12_mtls_required_roundtrip() {
    use crate::tls::opts::EngineIdentity;
    use crate::x509::CertSigner;

    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();

    // Build a self-signed P-384 client cert.
    let client_key = crate::test_util::p384_key(b"mtls12-client-key");
    let client_name = DistinguishedName::common_name("mtls12-client");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let client_cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&client_key),
        &client_name,
        &validity,
        1,
        false,
        &["mtls12-client"],
    )
    .unwrap();
    let client_cert_der = client_cert.to_der().to_vec();

    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config = server_config
        .configure(|opts| opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true)))
        .configure(|opts| opts.verification_time = Some(fixture_time()));

    let cc = EngineIdentity::with_ecdsa(alloc::vec![client_cert_der], client_key);
    let client_cfg =
        client_config12(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));

    let mut crng = HmacDrbg::<Sha256>::fixed(b"mtls12-client-rng", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"mtls12-server-rng", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_cfg,
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    // Server learned the client's leaf cert.
    assert_eq!(server.peer_certificates().unwrap().as_slice().len(), 1);

    // App data both ways under mTLS.
    client.send_application_data(b"mtls12-ping").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"mtls12-ping");

    server.send_application_data(b"mtls12-pong").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"mtls12-pong");
}

/// Under mTLS, a TLS 1.2 server whose `CertificateRequest` lists no
/// RSA-PSS scheme (its policy admits RSA only as PKCS#1 v1.5) gets the
/// RSA client's `CertificateVerify` under `rsa_pkcs1_sha256`, and
/// verifies it; the client used to answer with RSA-PSS, which such a
/// server does not accept.
#[test]
fn tls12_rsa_client_certificate_verify_falls_back_to_pkcs1() {
    use crate::signature_registry::SignaturePolicy;
    use crate::test_util::rsa_test_key_b;
    use crate::tls::opts::EngineIdentity;

    let (server_config, server_cert_der) = ecdsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    let client_key = rsa_test_key_b();
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let client_cert_der = Certificate::self_signed(
        &client_key,
        &DistinguishedName::common_name("pkcs1-client"),
        &validity,
        1,
        false,
    )
    .unwrap()
    .to_der()
    .to_vec();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&client_key.to_pkcs1_der()).unwrap();
    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let no_pss = SignaturePolicy::empty()
        .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha256)
        .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha384)
        .permit(crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve)
        .permit(crate::signature_registry::AlgorithmId::EcdsaP256Sha256);
    let server_config = server_config
        .configure(|opts| opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true)))
        .judging(no_pss)
        .configure(|opts| opts.verification_time = Some(fixture_time()));
    let cc = EngineIdentity::with_rsa(alloc::vec![client_cert_der], boxed);
    let client_cfg =
        client_config12(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
    let mut crng = HmacDrbg::<Sha256>::fixed(b"pkcs1-cv-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"pkcs1-cv-s", b"nonce", &[]);
    let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    pump12_with(&mut client, &mut server, |_, _| {}).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
        server.peer_signature_scheme(),
        Some(crate::signature_registry::SignatureScheme::RSA_PKCS1_SHA256)
    );
    assert_eq!(server.peer_certificates().unwrap().as_slice().len(), 1);
}

/// mTLS with `required = false`: client has a cert and presents it - same
/// path as the required case, both sides finish.
#[test]
fn tls12_mtls_optional_with_cert() {
    use crate::tls::opts::EngineIdentity;
    use crate::x509::CertSigner;

    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();

    let client_key = crate::test_util::p384_key(b"mtls12-opt-c-key");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let client_cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&client_key),
        &DistinguishedName::common_name("mtls12-opt"),
        &validity,
        1,
        false,
        &["mtls12-opt"],
    )
    .unwrap();
    let client_cert_der = client_cert.to_der().to_vec();

    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config = server_config
        .configure(|opts| opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, false)))
        .configure(|opts| opts.verification_time = Some(fixture_time()));

    let cc = EngineIdentity::with_ecdsa(alloc::vec![client_cert_der], client_key);
    let mut crng = HmacDrbg::<Sha256>::fixed(b"mtls12-opt-c-rng", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"mtls12-opt-s-rng", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(server.peer_certificates().unwrap().as_slice().len(), 1);
}

/// mTLS with `required = false` and a client that has no cert: the client
/// sends an empty Certificate, skips CertVerify, and the handshake still
/// completes.
#[test]
fn tls12_mtls_optional_without_cert() {
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();

    let server_roots = RootCertStore::new();
    let server_config = server_config.configure(|opts| {
        opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, false));
    });

    let mut crng = HmacDrbg::<Sha256>::fixed(b"mtls12-empty-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"mtls12-empty-s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots), // no client_cert
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(server.peer_certificates().is_none());
}

/// mTLS with `required = true`: client has no cert, sends an empty
/// Certificate, server rejects with `certificate_required`.
#[test]
fn tls12_mtls_required_no_cert_rejected() {
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();

    let server_roots = RootCertStore::new();
    let server_config = server_config
        .configure(|opts| opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true)));

    let mut crng = HmacDrbg::<Sha256>::fixed(b"mtls12-req-no-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"mtls12-req-no-s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    let mut server_err: Option<crate::tls::Error> = None;
    for _ in 0..16 {
        let c = client.write_tls();
        if !c.is_empty() {
            server.read_tls(&c);
            if let Err(e) = server.process_new_packets() {
                server_err = Some(e);
                break;
            }
        }
        let s = server.write_tls();
        if !s.is_empty() {
            client.read_tls(&s);
            drop(client.process_new_packets());
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    assert!(
        matches!(server_err, Some(crate::tls::Error::CertificateRequired)),
        "expected CertificateRequired, got {server_err:?}",
    );
}

/// A key in this process can fail as well, and then the server gets the alert and no
/// certificate, which TLS 1.2 would send in the clear.
#[test]
fn a_client_whose_own_key_fails_shows_no_certificate() {
    use crate::bignum::BoxedUint;
    use crate::tls::opts::EngineIdentity;
    let good = crate::test_util::rsa_test_key_b();
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let name = DistinguishedName::common_name("broken-client");
    let leaf = Certificate::self_signed(&good, &name, &validity, 1, false).unwrap();
    let public = BoxedRsaPrivateKey::from_pkcs1_der(&good.to_pkcs1_der())
        .unwrap()
        .public_key()
        .clone();
    let broken = BoxedRsaPrivateKey::from_components(
        public.modulus().clone(),
        BoxedUint::from_u64(65537),
        BoxedUint::from_u64(12345),
    );
    let own = alloc::sync::Arc::new(EngineIdentity::with_rsa(
        alloc::vec![leaf.to_der().to_vec()],
        broken,
    ));
    let mut asked = RootCertStore::new();
    asked.add_der(leaf.to_der().to_vec()).unwrap();
    let asked = crate::tls::ClientAuth::new(asked, true);
    let mut crng = HmacDrbg::<Sha256>::fixed(b"broken-client", b"nonce", &[]);
    let srng = || HmacDrbg::<Sha256>::fixed(b"broken-server", b"nonce", &[]);
    let trusting = |der| {
        let mut roots = RootCertStore::new();
        roots.add_der(der).unwrap();
        roots
    };
    let told = Error::AlertReceived(crate::tls::AlertDescription::InternalError);

    let (config, der) = rsa_server();
    let config = config.configure(|opts| opts.client_auth = Some(asked.clone()));
    let ours = client_config(trusting(der))
        .configure(|opts| opts.identity = Some(alloc::sync::Arc::clone(&own)));
    let mut client = ClientConnection::new(ours, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(config, srng());
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    client.read_tls(&server.write_tls());
    let error = client.process_new_packets().unwrap_err();
    assert_eq!(error, Error::OwnSignatureInvalid);
    let output = client.write_tls();
    assert_eq!(output.len(), 6 + 24, "change_cipher_spec and an alert");
    server.read_tls(&output);
    assert_eq!(server.process_new_packets().unwrap_err(), told);

    let (config, der) = rsa_server12();
    let config = config.configure(|opts| opts.client_auth = Some(asked));
    let ours = client_config12(trusting(der)).configure(|opts| opts.identity = Some(own));
    let mut client = ClientConnection12::new(ours, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(config, srng());
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    client.read_tls(&server.write_tls());
    let error = client.process_new_packets().unwrap_err();
    assert_eq!(error, Error::OwnSignatureInvalid);
    let output = client.write_tls();
    assert_eq!(output, [21, 3, 3, 0, 2, 2, 80]);
    server.read_tls(&output);
    assert_eq!(server.process_new_packets().unwrap_err(), told);
}

/// RFC 8446 §4.4.3: a client `CertificateVerify` MUST use a scheme the
/// server offered in its `CertificateRequest`. The server used to run
/// straight into signature verification for any scheme, so an unoffered
/// one must be refused with `illegal_parameter` before any verification
/// work. The forgery names `ecdsa_sha1` (0x0203): well-formed, never
/// offered, and outside the `rsa_pkcs1_*` family that a separate gate
/// refuses - every scheme the registry can verify is now in the default
/// offer, so an offered-list gap cannot be staged with a registered
/// scheme. (The client engine never produces such a message itself, so
/// the CertificateVerify is forged at the server.)
#[test]
fn server_rejects_client_cert_verify_scheme_it_did_not_offer() {
    use crate::tls::opts::EngineIdentity;
    const ECDSA_SHA1: u16 = 0x0203;

    let (server_config, server_cert_der) = rsa_server();
    let (client_cert_der, _client_key) = p384_client_cert(b"cv-scheme");
    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config = server_config
        .configure(|opts| opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true)));
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    // An external client key: the client suspends for the signature. The
    // server is given its Certificate, which leaves it exactly at
    // `WaitClientCertVerify`.
    let cc = EngineIdentity::with_external(
        alloc::vec![client_cert_der],
        alloc::vec![crate::tls::codec::SignatureScheme::ECDSA_SECP384R1_SHA384],
    );
    let mut crng = HmacDrbg::<Sha256>::fixed(b"cv-scheme-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"cv-scheme-s", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    let ch = client.write_tls();
    server.read_tls(&ch);
    server.process_new_packets().unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert!(
        client.pending_signature().is_some(),
        "client must be suspended for its CertificateVerify"
    );
    let certificate = client.unsent_certificate_for_test().unwrap();
    server.handle_handshake_for_test(certificate).unwrap();

    // A CertificateVerify under an unoffered scheme, with a signature
    // that would never verify: the scheme gate must fire first.
    let mut forged = alloc::vec![crate::tls::codec::hs_type::CERTIFICATE_VERIFY, 0, 0, 68];
    forged.extend_from_slice(&ECDSA_SHA1.to_be_bytes());
    forged.extend_from_slice(&64u16.to_be_bytes());
    forged.extend_from_slice(&[0x5au8; 64]);
    let err = server.handle_handshake_for_test(&forged).unwrap_err();
    assert!(
        matches!(err, Error::IllegalParameter),
        "an unoffered CertificateVerify scheme must be illegal_parameter, got {err:?}"
    );
}

/// RFC 8446 §4.2.3 ties `rsa_pss_rsae_*` to an `rsaEncryption` SPKI and
/// `rsa_pss_pss_*` to an `id-RSASSA-PSS` one. Both families are offered
/// in the CertificateRequest, so a client `CertificateVerify` under the
/// wrong family for its leaf passes the offered-scheme gate and must be
/// refused as a key/scheme mismatch (`PeerMisbehaved`) before any
/// signature is checked - in both directions. (The client engine never
/// produces such a message, so it is forged at the server.)
#[test]
fn server_rejects_client_cert_verify_under_the_wrong_rsa_pss_family() {
    use crate::tls::codec::SignatureScheme;
    use crate::tls::opts::EngineIdentity;
    use crate::x509::CertSigner;

    let client_key = crate::test_util::rsa_test_key_b();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&client_key.to_pkcs1_der()).unwrap();
    let name = DistinguishedName::common_name("pss-family-client");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let rsae_cert = Certificate::self_signed(&client_key, &name, &validity, 1, false)
        .unwrap()
        .to_der()
        .to_vec();
    let pss_cert = Certificate::self_signed_general(
        &CertSigner::RsaPss(&boxed, crate::hash::HashId::Sha256),
        &name,
        &validity,
        2,
        false,
        &[],
    )
    .unwrap()
    .to_der()
    .to_vec();
    // (client leaf, scheme the external key advertises, forged scheme).
    let cases = [
        (
            rsae_cert,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            SignatureScheme::RSA_PSS_PSS_SHA256,
        ),
        (
            pss_cert,
            SignatureScheme::RSA_PSS_PSS_SHA256,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
        ),
    ];
    for (client_cert_der, honest, forged_scheme) in cases {
        let (server_config, server_cert_der) = rsa_server();
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config.configure(|opts| {
            opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true));
        });
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        // An external client key: the client suspends for the signature. The
        // server is given its Certificate, which leaves it at
        // `WaitClientCertVerify`.
        let cc = EngineIdentity::with_external(alloc::vec![client_cert_der], alloc::vec![honest]);
        let mut crng = HmacDrbg::<Sha256>::fixed(b"pss-family-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::fixed(b"pss-family-s", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        let ch = client.write_tls();
        server.read_tls(&ch);
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert!(client.pending_signature().is_some());
        let certificate = client.unsent_certificate_for_test().unwrap();
        server.handle_handshake_for_test(certificate).unwrap();

        // The wrong family for the leaf: refused as a mismatch, not as a
        // bad signature (the garbage signature is never examined).
        let mut forged = alloc::vec![crate::tls::codec::hs_type::CERTIFICATE_VERIFY, 0, 1, 4];
        forged.extend_from_slice(&forged_scheme.0.to_be_bytes());
        forged.extend_from_slice(&256u16.to_be_bytes());
        forged.extend_from_slice(&[0x5au8; 256]);
        let err = server.handle_handshake_for_test(&forged).unwrap_err();
        assert!(
            matches!(err, Error::PeerMisbehaved),
            "{forged_scheme:?} under this leaf must be PeerMisbehaved, got {err:?}"
        );
    }
}
