use super::*;

/// RFC 8446 §4.2.3: a server whose leaf carries an `id-RSASSA-PSS` SPKI
/// signs its `CertificateVerify` under `rsa_pss_pss_*` - the digest the
/// SPKI's RSASSA-PSS-params pin, SHA-256 when unrestricted - which the
/// client offers by default and verifies only under a PSS-form key;
/// the same RSA key certified as `rsaEncryption` keeps signing
/// `rsa_pss_rsae_sha256`. The chain signature (`id-RSASSA-PSS` with
/// explicit parameters, or `sha256WithRSAEncryption`) rides the
/// registry too.
#[test]
fn rsa_pss_spki_server_negotiates_rsa_pss_pss_schemes() {
    use crate::tls::codec::SignatureScheme;
    use crate::x509::PssHash;
    let cases = [
        (rsa_server(), SignatureScheme::RSA_PSS_RSAE_SHA256),
        (rsa_pss_server(None), SignatureScheme::RSA_PSS_PSS_SHA256),
        (
            rsa_pss_server(Some(PssHash::Sha256)),
            SignatureScheme::RSA_PSS_PSS_SHA256,
        ),
        (
            rsa_pss_server(Some(PssHash::Sha384)),
            SignatureScheme::RSA_PSS_PSS_SHA384,
        ),
        (
            rsa_pss_server(Some(PssHash::Sha512)),
            SignatureScheme::RSA_PSS_PSS_SHA512,
        ),
    ];
    for ((server_config, cert_der), want) in cases {
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::new(b"loopback-pss-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"loopback-pss-server", b"nonce", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        drive_pair(&mut client, &mut server);
        assert!(!client.is_handshaking(), "{want:?}: client did not finish");
        assert!(!server.is_handshaking(), "{want:?}: server did not finish");
        assert_eq!(
            server.negotiated_signature_scheme(),
            Some(want),
            "CertificateVerify scheme"
        );
        client.send_application_data(b"ping").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"ping");
    }
}

#[test]
fn rejects_wrong_hostname() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"hostname-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"hostname-server", b"nonce", &[]);
    // The server cert is for "loopback.example"; connect to a different name.
    let mut client =
        ClientConnection::new(client_config(roots), "attacker.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    assert_eq!(
        drive_until_client_error(&mut client, &mut server),
        crate::tls::Error::CertificateNameMismatch
    );
}

#[test]
fn rejects_expired_certificate() {
    use crate::x509::Time;
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    // The cert is valid 2024-2034; verify as if it were 2020.
    let mut config = client_config(roots);
    config.options().verification_time = Some(Time::utc(2020, 1, 1, 0, 0, 0));

    let mut crng = HmacDrbg::<Sha256>::new(b"expiry-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"expiry-server", b"nonce", &[]);
    let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    assert_eq!(
        drive_until_client_error(&mut client, &mut server),
        crate::tls::Error::CertificateExpired
    );
}

/// Server staples a CRL that does NOT revoke the leaf → handshake
/// completes (the CRL is consulted but is_revoked returns false).
#[test]
fn stapled_crl_no_revocation() {
    use crate::x509::{CrlBuilder, DistinguishedName};
    let (mut server_config, root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
    let ca_name = DistinguishedName::common_name("Stapling Test CA");
    // Empty CRL.
    let signer_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
    let signer = CertSigner::Rsa(&signer_key);
    let crl = CrlBuilder::new(&ca_name, Time::utc(2026, 1, 1, 0, 0, 0), None)
        .sign(&signer)
        .unwrap();
    server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();

    let mut config = client_config(roots);
    config.options().verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

    let mut crng = HmacDrbg::<Sha256>::new(b"staple-ok-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"staple-ok-server", b"nonce", &[]);
    let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking(), "client did not finish");
    assert!(!server.is_handshaking(), "server did not finish");
}

/// Server staples a CRL that DOES revoke the leaf → client rejects
/// the handshake with `BadCertificate`.
#[test]
fn stapled_crl_revokes_leaf() {
    use crate::x509::{CrlBuilder, DistinguishedName};
    let (mut server_config, root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
    let ca_name = DistinguishedName::common_name("Stapling Test CA");
    // Revoke the leaf's serial (7).
    let signer_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
    let signer = CertSigner::Rsa(&signer_key);
    let mut b = CrlBuilder::new(&ca_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
    b.revoke(&[7], Time::utc(2026, 1, 2, 0, 0, 0), None);
    let crl = b.sign(&signer).unwrap();
    server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();

    let mut config = client_config(roots);
    config.options().verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

    let mut crng = HmacDrbg::<Sha256>::new(b"staple-rev-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"staple-rev-server", b"nonce", &[]);
    let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    assert_eq!(
        drive_until_client_error(&mut client, &mut server),
        crate::tls::Error::CertificateRevoked
    );
}

/// Without `with_stapled_crl` the server emits no extension and the
/// handshake is identical to a non-CRL setup (regression guard).
#[test]
fn no_staple_handshake_unchanged() {
    let (server_config, root_der, _leaf, _seed) = ca_signed_ed25519_leaf();
    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut config = client_config(roots);
    config.options().verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));
    let mut crng = HmacDrbg::<Sha256>::new(b"staple-none-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"staple-none-s", b"nonce", &[]);
    let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
}

/// With `chain_status = crate::tls::config::ChainStatus::Unchecked` the stapled CRL is ignored
/// (no enforcement). Even when the staple would revoke the leaf, the
/// handshake completes.
#[test]
fn stapled_crl_skipped_when_verification_disabled() {
    use crate::x509::{CrlBuilder, DistinguishedName};
    let (mut server_config, _root_der, _leaf_der, _seed) = ca_signed_ed25519_leaf();
    let ca_name = DistinguishedName::common_name("Stapling Test CA");
    let signer_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
    let signer = CertSigner::Rsa(&signer_key);
    let mut b = CrlBuilder::new(&ca_name, Time::utc(2026, 1, 1, 0, 0, 0), None);
    b.revoke(&[7], Time::utc(2026, 1, 2, 0, 0, 0), None);
    let crl = b.sign(&signer).unwrap();
    server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

    let mut config = client_config(RootCertStore::new());
    config.options().chain_status = crate::tls::config::ChainStatus::Unchecked;
    let mut crng = HmacDrbg::<Sha256>::new(b"staple-noverify-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"staple-noverify-s", b"nonce", &[]);
    let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
}

/// Server staples a `good` OCSP response for the leaf's serial → handshake
/// completes and the client surfaces the response via
/// [`ClientConnection::peer_ocsp_response`].
#[test]
fn stapled_ocsp_good() {
    use crate::x509::OcspResponseBuilder;
    let (mut server_config, root_der, leaf_der, _seed) = ca_signed_ed25519_leaf();
    let ca_signer_key =
        BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    let resp = OcspResponseBuilder::good(
        &leaf,
        &root,
        Time::utc(2026, 4, 1, 0, 0, 0),
        Some(Time::utc(2026, 6, 1, 0, 0, 0)),
    )
    .unwrap()
    .sign(&ca_signer)
    .unwrap();
    let der = resp.to_der().to_vec();
    server_config = server_config.configure(|opts| opts.stapled_ocsp_response = Some(der.clone()));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut config = client_config(roots);
    config.options().verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));
    let seen = alloc::sync::Arc::new(fixtures::SeenStaple::default());
    config.options().client_verifier = Some(std::sync::Arc::<fixtures::SeenStaple>::clone(&seen));

    let mut crng = HmacDrbg::<Sha256>::new(b"ocsp-good-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"ocsp-good-s", b"nonce", &[]);
    let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking(), "client did not finish");
    assert!(!server.is_handshaking(), "server did not finish");
    assert_eq!(*seen.0.lock().unwrap(), Some(Some(der.clone())));
    assert_eq!(client.peer_ocsp_response().map(<[u8]>::to_vec), Some(der));
}

/// Server staples a `revoked` OCSP response → client rejects with
/// `CertificateRevoked`.
#[test]
fn stapled_ocsp_revoked() {
    use crate::x509::OcspResponseBuilder;
    let (mut server_config, root_der, leaf_der, _seed) = ca_signed_ed25519_leaf();
    let ca_signer_key =
        BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    let resp = OcspResponseBuilder::revoked(
        &leaf,
        &root,
        Time::utc(2026, 4, 1, 0, 0, 0),
        Some(Time::utc(2026, 6, 1, 0, 0, 0)),
        Time::utc(2026, 3, 15, 0, 0, 0),
        None,
    )
    .unwrap()
    .sign(&ca_signer)
    .unwrap();
    server_config =
        server_config.configure(|opts| opts.stapled_ocsp_response = Some(resp.to_der().to_vec()));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut config = client_config(roots);
    config.options().verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

    let mut crng = HmacDrbg::<Sha256>::new(b"ocsp-rev-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"ocsp-rev-s", b"nonce", &[]);
    let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    assert_eq!(
        drive_until_client_error(&mut client, &mut server),
        crate::tls::Error::CertificateRevoked
    );
}

/// Server staples an OCSP response whose `nextUpdate` is in the past →
/// client rejects with `OcspResponseInvalid`.
#[test]
fn stapled_ocsp_expired_rejected() {
    use crate::x509::OcspResponseBuilder;
    let (mut server_config, root_der, leaf_der, _seed) = ca_signed_ed25519_leaf();
    let ca_signer_key =
        BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    // thisUpdate / nextUpdate well in the past relative to the client's
    // verification clock at 2026-05-01.
    let resp = OcspResponseBuilder::good(
        &leaf,
        &root,
        Time::utc(2025, 1, 1, 0, 0, 0),
        Some(Time::utc(2025, 2, 1, 0, 0, 0)),
    )
    .unwrap()
    .sign(&ca_signer)
    .unwrap();
    server_config =
        server_config.configure(|opts| opts.stapled_ocsp_response = Some(resp.to_der().to_vec()));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut config = client_config(roots);
    config.options().verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

    let mut crng = HmacDrbg::<Sha256>::new(b"ocsp-exp-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"ocsp-exp-s", b"nonce", &[]);
    let mut client = ClientConnection::new(config, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    assert_eq!(
        drive_until_client_error(&mut client, &mut server),
        crate::tls::Error::OcspResponseInvalid
    );
}

/// RFC 8446 §4.2.3 defines the `rsa_pss_pss_*` code points for TLS 1.2
/// as well: a TLS 1.2 server whose leaf carries an `id-RSASSA-PSS` SPKI
/// (pinned to SHA-384 here) signs its `ServerKeyExchange` under
/// `rsa_pss_pss_sha384`, which the client offers and verifies under the
/// PSS-form key - an `rsa_pss_rsae_*` signature would be refused there.
#[test]
fn rsa_pss_spki_server12_signs_rsa_pss_pss() {
    use crate::x509::PssHash;
    let key = rsa_test_key_a();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::RsaPss(&boxed, PssHash::Sha384),
        &name,
        &validity,
        1,
        false,
        &["loopback.example"],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    run_with12(
        (
            ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed),
            der,
        ),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
}

/// TLS 1.2: server staples a `good` OCSP response - handshake completes
/// and the client surfaces the response via `peer_ocsp_response`.
#[test]
fn tls12_stapled_ocsp_good() {
    use crate::x509::OcspResponseBuilder;
    let (mut server_config, root_der, leaf_der) = ca_signed_ecdsa_leaf_12();
    let ca_signer_key =
        BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    let resp = OcspResponseBuilder::good(
        &leaf,
        &root,
        Time::utc(2026, 4, 1, 0, 0, 0),
        Some(Time::utc(2026, 6, 1, 0, 0, 0)),
    )
    .unwrap()
    .sign(&ca_signer)
    .unwrap();
    let der = resp.to_der().to_vec();
    server_config = server_config.configure(|opts| opts.stapled_ocsp_response = Some(der.clone()));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut cfg = client_config12(roots);
    cfg.options().verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));
    let seen = alloc::sync::Arc::new(fixtures::SeenStaple::default());
    cfg.options().client_verifier = Some(std::sync::Arc::<fixtures::SeenStaple>::clone(&seen));

    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-ocsp-good-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-ocsp-good-s", b"nonce", &[]);
    let mut client = ClientConnection12::new(cfg, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking(), "client did not finish");
    assert!(!server.is_handshaking(), "server did not finish");
    // The verifier ran after CertificateStatus, so it saw the staple.
    assert_eq!(*seen.0.lock().unwrap(), Some(Some(der.clone())));
    assert_eq!(client.peer_ocsp_response().map(<[u8]>::to_vec), Some(der));
}

/// TLS 1.2: server staples a `revoked` OCSP response → client rejects
/// with `CertificateRevoked`.
#[test]
fn tls12_stapled_ocsp_revoked() {
    use crate::x509::OcspResponseBuilder;
    let (mut server_config, root_der, leaf_der) = ca_signed_ecdsa_leaf_12();
    let ca_signer_key =
        BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    let resp = OcspResponseBuilder::revoked(
        &leaf,
        &root,
        Time::utc(2026, 4, 1, 0, 0, 0),
        Some(Time::utc(2026, 6, 1, 0, 0, 0)),
        Time::utc(2026, 3, 15, 0, 0, 0),
        None,
    )
    .unwrap()
    .sign(&ca_signer)
    .unwrap();
    server_config =
        server_config.configure(|opts| opts.stapled_ocsp_response = Some(resp.to_der().to_vec()));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut cfg = client_config12(roots);
    cfg.options().verification_time = Some(Time::utc(2026, 5, 1, 0, 0, 0));

    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-ocsp-rev-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-ocsp-rev-s", b"nonce", &[]);
    let mut client = ClientConnection12::new(cfg, "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    assert_eq!(
        drive_until_client_error(&mut client, &mut server),
        crate::tls::Error::CertificateRevoked
    );
}

/// An RSA server config whose leaf certifies the key as `id-RSASSA-PSS`
/// (RFC 4055): pinned to `hash` when `Some`, unrestricted when `None`.
/// Plus the certificate DER.
fn rsa_pss_server(hash: Option<crate::x509::PssHash>) -> (ServerConfig, Vec<u8>) {
    use crate::x509::{AnyPublicKey, PssRestriction};
    let key = rsa_test_key_a();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = match hash {
        Some(hash) => Certificate::self_signed_general(
            &CertSigner::RsaPss(&boxed, hash),
            &name,
            &validity,
            1,
            false,
            &["loopback.example"],
        ),
        // Absent RSASSA-PSS-params: self-issued (PSS-SHA-256, since a
        // PSS-form anchor key refuses PKCS#1 v1.5) over the unrestricted
        // PSS form of the key.
        None => Certificate::issue_general(
            &CertSigner::RsaPss(&boxed, crate::x509::PssHash::Sha256),
            &name,
            &name,
            &AnyPublicKey::RsaPss(boxed.public_key(), PssRestriction::Unrestricted),
            &validity,
            1,
            false,
            &["loopback.example"],
        ),
    }
    .unwrap();
    let der = cert.to_der().to_vec();
    (ServerConfig::with_rsa(alloc::vec![der.clone()], boxed), der)
}

/// Builds a CA-issued leaf chain (CA -> leaf) and returns
/// (`server_config`, `root_der`, `leaf_serial_u64`). The CA is rsa_test_key_a,
/// the leaf signed with the same CA key for simplicity (the leaf's key
/// itself is irrelevant - TLS 1.3 uses the CA-signed cert + a
/// CertificateVerify under the LEAF key, so we use a fresh Ed25519 leaf).
#[allow(clippy::type_complexity)]
fn ca_signed_ed25519_leaf() -> (ServerConfig, Vec<u8>, Vec<u8>, [u8; 32]) {
    use crate::x509::DistinguishedName;
    let ca_key = rsa_test_key_a();
    let ca_name = DistinguishedName::common_name("Stapling Test CA");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let root = Certificate::self_signed(&ca_key, &ca_name, &validity, 1, true).unwrap();

    // Leaf key (Ed25519) - small SPKI, fast verify.
    let mut rng = HmacDrbg::<Sha256>::new(b"stapling-leaf", b"nonce", &[]);
    let leaf_key = Ed25519PrivateKey::generate(&mut rng);
    let leaf_seed = [0u8; 32];
    let leaf = Certificate::issue_general(
        &CertSigner::Rsa(&BoxedRsaPrivateKey::from_pkcs1_der(&ca_key.to_pkcs1_der()).unwrap()),
        &ca_name,
        &DistinguishedName::common_name("loopback.example"),
        &crate::x509::AnyPublicKey::Ed25519(leaf_key.public_key()),
        &validity,
        7, // leaf serial = 7
        false,
        &["loopback.example"],
    )
    .unwrap();

    let chain = alloc::vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
    let cfg = ServerConfig::with_ed25519(chain, leaf_key);
    (
        cfg,
        root.to_der().to_vec(),
        leaf.to_der().to_vec(),
        leaf_seed,
    )
}

/// An RSA-CA-signed P-256 leaf, returning the server config (chain
/// already installed), the root DER (for the client's trust store), and
/// the leaf DER. Used to drive the OCSP-staple tests below, which
/// require a real two-cert chain so the validator has a separate issuer
/// to recover.
#[allow(clippy::type_complexity)]
fn ca_signed_ecdsa_leaf_12() -> (ServerConfig12, Vec<u8>, Vec<u8>) {
    let ca_key = rsa_test_key_a();
    let ca_name = DistinguishedName::common_name("Stapling12 Test CA");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let root = Certificate::self_signed(&ca_key, &ca_name, &validity, 1, true).unwrap();

    let mut rng = HmacDrbg::<Sha256>::new(b"stapling12-leaf", b"nonce", &[]);
    let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf = Certificate::issue_general(
        &CertSigner::Rsa(&BoxedRsaPrivateKey::from_pkcs1_der(&ca_key.to_pkcs1_der()).unwrap()),
        &ca_name,
        &DistinguishedName::common_name("loopback.example"),
        &crate::x509::AnyPublicKey::Ecdsa(leaf_key.public_key()),
        &validity,
        7,
        false,
        &["loopback.example"],
    )
    .unwrap();
    let chain = alloc::vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
    let cfg = ServerConfig12::with_ecdsa(chain, leaf_key);
    (cfg, root.to_der().to_vec(), leaf.to_der().to_vec())
}
