use super::*;
use crate::test_dates::validity;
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
    let boxed = client_key.clone();
    let name = DistinguishedName::common_name("mtls-rsa-client");
    let validity = validity();
    let rsae_cert = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&client_key),
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap();
    let pss384_cert = Certificate::fixture_self_hosts(
        &CertSigner::RsaPss(&boxed, straumr_crypto::hash::HashId::Sha384),
        &name,
        &validity,
        2,
        crate::x509::DeclaredRole::EndEntity,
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
                opts.client_auth = Some(
                    crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                        .unwrap(),
                );
            })
            .configure(|opts| opts.verification_time = Some(fixture_time()));
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = EngineIdentity::with_rsa(alloc::vec![client_cert_der], boxed.clone());
        let mut crng = crate::test_util::drbg(b"mtls-rsa-client-rng", b"nonce");
        let srng = crate::test_util::drbg(b"mtls-rsa-server-rng", b"nonce");
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[GroupCode::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        drive_pair(&mut client, &mut server);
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
    let validity = validity();
    let client_cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&client_key),
        &client_name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["mtls-client"],
    )
    .unwrap();
    let client_cert_der = client_cert.to_der().to_vec();

    // Server trusts the client's root (self-signed: leaf == root).
    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config = server_config
        .configure(|opts| {
            opts.client_auth = Some(
                crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                    .unwrap(),
            );
        })
        .configure(|opts| opts.verification_time = Some(fixture_time()));

    // Client trusts the server's cert.
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    let cc = EngineIdentity::with_ecdsa(alloc::vec![client_cert_der], client_key);

    let mut crng = crate::test_util::drbg(b"mtls-client-rng", b"nonce");
    let srng = crate::test_util::drbg(b"mtls-server-rng", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);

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
    let trusted_cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&trusted_key),
        &DistinguishedName::common_name("trusted-root"),
        &validity(),
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["trusted-root"],
    )
    .unwrap();
    let trusted_der = trusted_cert.to_der().to_vec();

    let untrusted_key = crate::test_util::p384_key(b"mtls-untrusted");
    let untrusted_cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&untrusted_key),
        &DistinguishedName::common_name("untrusted"),
        &validity(),
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["untrusted"],
    )
    .unwrap();
    let untrusted_der = untrusted_cert.to_der().to_vec();

    let mut server_roots = RootCertStore::new();
    server_roots.add_der(trusted_der).unwrap();
    let server_config = server_config
        .configure(|opts| {
            opts.client_auth = Some(
                crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                    .unwrap(),
            );
        })
        .configure(|opts| opts.verification_time = Some(fixture_time()));

    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    let cc = EngineIdentity::with_ecdsa(alloc::vec![untrusted_der], untrusted_key);

    let mut crng = crate::test_util::drbg(b"mtls-bad-client", b"nonce");
    let srng = crate::test_util::drbg(b"mtls-bad-server", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    let error =
        pair::run(&mut client, &mut server).refused_by(End::Server, AlertDescription::UnknownCa);
    assert_eq!(
        why_err(error),
        Fault::positioned(Reason::SelfSigned, crate::tls::ChainIndex(0))
    );
}

/// mTLS optional: server's policy allows an empty client Certificate
/// (no CertificateVerify required), the handshake still completes.
#[test]
fn mtls_optional_no_cert() {
    use crate::tls::RootCertStore;

    let (server_config, server_cert_der) = rsa_server();

    // A store that knows nobody here; required = false.
    let server_roots = crate::tls::trust::a_strangers_root();
    let server_config = server_config.configure(|opts| {
        opts.client_auth = Some(
            crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Optional)
                .unwrap(),
        );
    });

    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"mtls-opt-client", b"nonce");
    let srng = crate::test_util::drbg(b"mtls-opt-server", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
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
    let validity = validity();
    let client_cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&client_key),
        &client_name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["mtls12-client"],
    )
    .unwrap();
    let client_cert_der = client_cert.to_der().to_vec();

    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config = server_config
        .configure(|opts| {
            opts.client_auth = Some(
                crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                    .unwrap(),
            );
        })
        .configure(|opts| opts.verification_time = Some(fixture_time()));

    let cc = EngineIdentity::with_ecdsa(alloc::vec![client_cert_der], client_key);
    let client_cfg =
        client_config12(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));

    let mut crng = crate::test_util::drbg(b"mtls12-client-rng", b"nonce");
    let srng = crate::test_util::drbg(b"mtls12-server-rng", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_cfg,
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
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
    let validity = validity();
    let client_cert_der = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&client_key),
        &DistinguishedName::common_name("pkcs1-client"),
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let boxed = client_key.clone();
    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let no_pss = SignaturePolicy::empty()
        .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha256)
        .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha384)
        .permit(crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve)
        .permit(crate::signature_registry::AlgorithmId::EcdsaP256Sha256);
    let server_config = server_config
        .configure(|opts| {
            opts.client_auth = Some(
                crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                    .unwrap(),
            );
        })
        .judging(no_pss)
        .configure(|opts| opts.verification_time = Some(fixture_time()));
    let cc = EngineIdentity::with_rsa(alloc::vec![client_cert_der], boxed);
    let client_cfg =
        client_config12(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
    let mut crng = crate::test_util::drbg(b"pkcs1-cv-c", b"nonce");
    let srng = crate::test_util::drbg(b"pkcs1-cv-s", b"nonce");
    let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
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
    let validity = validity();
    let client_cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&client_key),
        &DistinguishedName::common_name("mtls12-opt"),
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["mtls12-opt"],
    )
    .unwrap();
    let client_cert_der = client_cert.to_der().to_vec();

    let mut server_roots = RootCertStore::new();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config = server_config
        .configure(|opts| {
            opts.client_auth = Some(
                crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Optional)
                    .unwrap(),
            );
        })
        .configure(|opts| opts.verification_time = Some(fixture_time()));

    let cc = EngineIdentity::with_ecdsa(alloc::vec![client_cert_der], client_key);
    let mut crng = crate::test_util::drbg(b"mtls12-opt-c-rng", b"nonce");
    let srng = crate::test_util::drbg(b"mtls12-opt-s-rng", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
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

    let server_roots = crate::tls::trust::a_strangers_root();
    let server_config = server_config.configure(|opts| {
        opts.client_auth = Some(
            crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Optional)
                .unwrap(),
        );
    });

    let mut crng = crate::test_util::drbg(b"mtls12-empty-c", b"nonce");
    let srng = crate::test_util::drbg(b"mtls12-empty-s", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots), // no client_cert
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(server.peer_certificates().is_none());
}

/// mTLS with `required = true`: client has no cert, sends an empty
/// Certificate, server rejects with `CertificateRequired`.
#[test]
fn tls12_mtls_required_no_cert_rejected() {
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();

    let server_roots = crate::tls::trust::a_strangers_root();
    let server_config = server_config.configure(|opts| {
        opts.client_auth = Some(
            crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                .unwrap(),
        );
    });

    let mut crng = crate::test_util::drbg(b"mtls12-req-no-c", b"nonce");
    let srng = crate::test_util::drbg(b"mtls12-req-no-s", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    // TLS 1.2 has no `certificate_required`.
    assert_eq!(
        pair::run(&mut client, &mut server)
            .refused_by(End::Server, AlertDescription::HandshakeFailure),
        Error::CertificateRequired
    );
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
    let server_config = server_config.configure(|opts| {
        opts.verification_time = Some(fixture_time());
        opts.client_auth = Some(
            crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                .unwrap(),
        );
    });
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    // An external client key: the client suspends for the signature. The
    // server is given its Certificate, which leaves it exactly at
    // `WaitClientCertVerify`.
    let cc = EngineIdentity::with_external(
        alloc::vec![client_cert_der],
        alloc::vec![crate::tls::codec::SignatureScheme::ECDSA_SECP384R1_SHA384],
    );
    let mut crng = crate::test_util::drbg(b"cv-scheme-c", b"nonce");
    let srng = crate::test_util::drbg(b"cv-scheme-s", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519],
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
    assert!(client.client_handshake_traffic_secret().is_some());
    assert!(client.server_handshake_traffic_secret().is_none());
    assert!(!client.holds_key_schedule());
    let certificate = client.unsent_certificate_for_test().unwrap();
    server.handle_handshake_for_test(certificate).unwrap();

    // A CertificateVerify under an unoffered scheme, with a signature
    // that would never verify: the scheme gate must fire first.
    let mut forged = alloc::vec![crate::tls::codec::hs_type::CERTIFICATE_VERIFY, 0, 0, 68];
    forged.extend_from_slice(&ECDSA_SHA1.to_be_bytes());
    forged.extend_from_slice(&64u16.to_be_bytes());
    forged.extend_from_slice(&[0x5au8; 64]);
    let err = server.handle_handshake_for_test(&forged).unwrap_err();
    assert_eq!(
        err,
        ProtocolFault::UnofferedScheme(Message::CertificateVerify).into()
    );
}

/// RFC 8446 §4.2.3 ties `rsa_pss_rsae_*` to an `rsaEncryption` SPKI and
/// `rsa_pss_pss_*` to an `id-RSASSA-PSS` one. Both families are offered
/// in the CertificateRequest, so a client `CertificateVerify` under the
/// wrong family for its leaf passes the offered-scheme gate and must be
/// refused as a key/scheme mismatch (`SchemeKey`) before any
/// signature is checked - in both directions. (The client engine never
/// produces such a message, so it is forged at the server.)
#[test]
fn server_rejects_client_cert_verify_under_the_wrong_rsa_pss_family() {
    use crate::tls::codec::SignatureScheme;
    use crate::tls::opts::EngineIdentity;
    use crate::x509::CertSigner;

    let client_key = crate::test_util::rsa_test_key_b();
    let boxed = client_key.clone();
    let name = DistinguishedName::common_name("pss-family-client");
    let validity = validity();
    let rsae_cert = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&client_key),
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let pss_cert = Certificate::fixture_self_hosts(
        &CertSigner::RsaPss(&boxed, straumr_crypto::hash::HashId::Sha256),
        &name,
        &validity,
        2,
        crate::x509::DeclaredRole::EndEntity,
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
            opts.verification_time = Some(fixture_time());
            opts.client_auth = Some(
                crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                    .unwrap(),
            );
        });
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        // An external client key: the client suspends for the signature. The
        // server is given its Certificate, which leaves it at
        // `WaitClientCertVerify`.
        let cc = EngineIdentity::with_external(alloc::vec![client_cert_der], alloc::vec![honest]);
        let mut crng = crate::test_util::drbg(b"pss-family-c", b"nonce");
        let srng = crate::test_util::drbg(b"pss-family-s", b"nonce");
        let mut client = ClientConnection::new_with_offer(
            client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[GroupCode::X25519],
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
        forged.extend_from_slice(&forged_scheme.codepoint().to_be_bytes());
        forged.extend_from_slice(&256u16.to_be_bytes());
        forged.extend_from_slice(&[0x5au8; 256]);
        let err = server.handle_handshake_for_test(&forged).unwrap_err();
        let misfit = ProtocolFault::SchemeKey(Message::CertificateVerify);
        assert_eq!(err, misfit.into(), "{forged_scheme:?}");
    }
}
