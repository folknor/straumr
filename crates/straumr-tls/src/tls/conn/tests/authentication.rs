use super::*;
use crate::test_dates::validity;
use crate::tls::refusal::expect::*;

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
    let cases = [
        (rsa_server(), SignatureScheme::RSA_PSS_RSAE_SHA256),
        (rsa_pss_server(None), SignatureScheme::RSA_PSS_PSS_SHA256),
        (
            rsa_pss_server(Some(straumr_crypto::hash::HashId::Sha256)),
            SignatureScheme::RSA_PSS_PSS_SHA256,
        ),
        (
            rsa_pss_server(Some(straumr_crypto::hash::HashId::Sha384)),
            SignatureScheme::RSA_PSS_PSS_SHA384,
        ),
        (
            rsa_pss_server(Some(straumr_crypto::hash::HashId::Sha512)),
            SignatureScheme::RSA_PSS_PSS_SHA512,
        ),
    ];
    for ((server_config, cert_der), want) in cases {
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = crate::test_util::drbg(b"loopback-pss-client", b"nonce");
        let srng = crate::test_util::drbg(b"loopback-pss-server", b"nonce");
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[GroupCode::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        drive_pair(&mut client, &mut server);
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

    let mut crng = crate::test_util::drbg(b"hostname-client", b"nonce");
    let srng = crate::test_util::drbg(b"hostname-server", b"nonce");
    // The server cert is for the loopback name; connect to a different name.
    let mut client =
        ClientConnection::new(client_config(roots), host("attacker.example"), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    assert_eq!(
        why_err(
            pair::run(&mut client, &mut server)
                .refused_by(End::Client, AlertDescription::BadCertificate)
        ),
        Fault::positioned(Reason::NameMismatch, crate::tls::ChainIndex(0))
    );
}

#[test]
fn rejects_not_yet_valid_certificate() {
    use crate::x509::Time;
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    // The cert is valid 2024-2034; verify as if it were 2020.
    let mut config = client_config(roots);
    config.options().date(Time::utc(2020, 1, 1, 0, 0, 0));

    let mut crng = crate::test_util::drbg(b"expiry-client", b"nonce");
    let srng = crate::test_util::drbg(b"expiry-server", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    assert_eq!(
        why_err(
            pair::run(&mut client, &mut server)
                .refused_by(End::Client, AlertDescription::CertificateExpired)
        ),
        Fault::positioned(Reason::NotYetValid, crate::tls::ChainIndex(0))
    );
}

/// Server staples a CRL that does NOT revoke the leaf → handshake
/// completes (the CRL is consulted but contains_serial returns false).
#[test]
fn stapled_crl_no_revocation() {
    use crate::x509::{CrlFixture, DistinguishedName};
    let (mut server_config, root_der, _leaf_der) = ca_signed_p384_leaf();
    let ca_name = DistinguishedName::common_name("Stapling Test CA");
    // Empty CRL.
    let signer_key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&signer_key);
    let crl = CrlFixture::new(
        &ca_name,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap()
    .sign(&signer)
    .unwrap();
    server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();

    let mut config = client_config(roots);
    config.options().date(Time::utc(2026, 5, 1, 0, 0, 0));
    let options = config.options();
    options
        .trust
        .change(|trust| trust.request_stapled_crl(true));

    let mut crng = crate::test_util::drbg(b"staple-ok-client", b"nonce");
    let srng = crate::test_util::drbg(b"staple-ok-server", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert_eq!(client.peer_stapled_crl(), Some(crl.to_der()));
}

/// Server staples a CRL that DOES revoke the leaf → client rejects
/// the handshake.
#[test]
fn stapled_crl_revokes_leaf() {
    use crate::x509::{CrlFixture, DistinguishedName};
    let (mut server_config, root_der, _leaf_der) = ca_signed_p384_leaf();
    let ca_name = DistinguishedName::common_name("Stapling Test CA");
    // Revoke the leaf's serial (7).
    let signer_key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&signer_key);
    let mut b = CrlFixture::new(
        &ca_name,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    b.revoke(
        crate::x509::SerialNumber::from_magnitude(&[7]),
        Time::utc(2026, 1, 2, 0, 0, 0),
        None,
    );
    let crl = b.sign(&signer).unwrap();
    server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();

    let mut config = client_config(roots);
    config.options().date(Time::utc(2026, 5, 1, 0, 0, 0));
    let options = config.options();
    options
        .trust
        .change(|trust| trust.request_stapled_crl(true));

    let mut crng = crate::test_util::drbg(b"staple-rev-client", b"nonce");
    let srng = crate::test_util::drbg(b"staple-rev-server", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    assert_eq!(
        why_err(
            pair::run(&mut client, &mut server)
                .refused_by(End::Client, AlertDescription::CertificateRevoked)
        ),
        Fault::positioned(Reason::Revoked, crate::tls::ChainIndex(0))
    );
}

/// Without `with_stapled_crl` the server emits no extension and the
/// handshake is identical to a non-CRL setup (regression guard).
#[test]
fn no_staple_handshake_unchanged() {
    let (server_config, root_der, _leaf) = ca_signed_p384_leaf();
    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut config = client_config(roots);
    config.options().date(Time::utc(2026, 5, 1, 0, 0, 0));
    let mut crng = crate::test_util::drbg(b"staple-none-c", b"nonce");
    let srng = crate::test_util::drbg(b"staple-none-s", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
}

/// With verification off nobody here reads the stapled CRL. Even when it would revoke the leaf,
/// the handshake completes if the sole verifier has no objection.
#[test]
fn stapled_crl_skipped_when_verification_disabled() {
    use crate::x509::{CrlFixture, DistinguishedName};
    let (mut server_config, _root_der, _leaf_der) = ca_signed_p384_leaf();
    let ca_name = DistinguishedName::common_name("Stapling Test CA");
    let signer_key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&signer_key);
    let mut b = CrlFixture::new(
        &ca_name,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    b.revoke(
        crate::x509::SerialNumber::from_magnitude(&[7]),
        Time::utc(2026, 1, 2, 0, 0, 0),
        None,
    );
    let crl = b.sign(&signer).unwrap();
    server_config = server_config.with_stapled_crl(crl.to_der().to_vec());

    let mut config = client_config(RootCertStore::new());
    let anyone = alloc::sync::Arc::new(SeenTimes::default());
    config.options().trust = crate::tls::SoleVerifier::dangerously_trust(anyone)
        .request_stapled_crl(true)
        .into();
    let mut crng = crate::test_util::drbg(b"staple-noverify-c", b"nonce");
    let srng = crate::test_util::drbg(b"staple-noverify-s", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    // It did arrive.
    assert_eq!(client.peer_stapled_crl(), Some(crl.to_der()));
}

/// The request for a CRL is empty. Under a private code point anything else
/// may be another program's extension, which a server with nothing to staple
/// leaves alone.
#[test]
fn a_crl_request_with_a_body_is_refused_only_by_a_stapling_server() {
    use crate::tls::codec::ExtensionType;
    let not_empty = Message::ClientHello
        .extension(ExtensionType::STAPLED_CRL)
        .breaks(FormRule::NotEmpty);
    for (crl, expected) in [(true, Err(not_empty)), (false, Ok(()))] {
        let (mut server_config, _root_der, _leaf_der) = ca_signed_p384_leaf();
        if crl {
            server_config = server_config.with_stapled_crl(alloc::vec![0x30, 0x00]);
        }
        let mut config = client_config(RootCertStore::new());
        let options = config.options();
        options
            .trust
            .change(|trust| trust.request_stapled_crl(true));
        let mut crng = crate::test_util::drbg(b"crl-request-c", b"nonce");
        let srng = crate::test_util::drbg(b"crl-request-s", b"nonce");
        let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
        let mut hello = decode_ch_record(&client.write_tls());
        let request = hello
            .extensions
            .iter_mut()
            .find(|(ty, _)| *ty == ExtensionType::STAPLED_CRL)
            .unwrap();
        request.1.push(1);
        let mut record = Vec::new();
        crate::tls::codec::write_record(
            &mut record,
            crate::tls::ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &hello.encode(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        server.read_tls(&record);
        assert_eq!(server.process_new_packets(), expected);
    }
}

/// Server staples a `good` OCSP response for the leaf's serial → handshake
/// completes and the client surfaces the response via
/// [`CertChain::ocsp_response`].
#[test]
fn stapled_ocsp_good() {
    use crate::x509::ResponseData;
    let (mut server_config, root_der, leaf_der) = ca_signed_p384_leaf();
    let ca_signer_key = rsa_test_key_a();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    let resp = ResponseData::good(
        &leaf,
        &root,
        Time::utc(2026, 4, 1, 0, 0, 0),
        Some(Time::utc(2026, 6, 1, 0, 0, 0)),
    )
    .unwrap()
    .sign(&ca_signer)
    .unwrap();
    let der = resp.to_der().to_vec();
    server_config =
        server_config.configure(|opts| opts.stapled_ocsp_response = Some(der.clone().into()));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut config = client_config(roots);
    config.options().date(Time::utc(2026, 5, 1, 0, 0, 0));
    let seen = alloc::sync::Arc::new(fixtures::SeenStaple::default());
    let verifier = std::sync::Arc::<fixtures::SeenStaple>::clone(&seen);
    let options = config.options();
    options
        .trust
        .change(|trust| trust.certificate_verifier(verifier));

    let mut crng = crate::test_util::drbg(b"ocsp-good-c", b"nonce");
    let srng = crate::test_util::drbg(b"ocsp-good-s", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert_eq!(*seen.0.lock().unwrap(), Some(Some(der.clone())));
    assert_eq!(
        client
            .peer_certificates()
            .unwrap()
            .ocsp_response(crate::tls::OcspIndex(0)),
        Some(der.as_slice())
    );
}

/// Server staples a `revoked` OCSP response → client rejects with
/// `CertificateRevoked`.
#[test]
fn stapled_ocsp_revoked() {
    use crate::x509::ResponseData;
    let (mut server_config, root_der, leaf_der) = ca_signed_p384_leaf();
    let ca_signer_key = rsa_test_key_a();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    let resp = ResponseData::revoked(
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
    server_config = server_config
        .configure(|opts| opts.stapled_ocsp_response = Some(alloc::sync::Arc::from(resp.to_der())));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut config = client_config(roots);
    config.options().date(Time::utc(2026, 5, 1, 0, 0, 0));

    let mut crng = crate::test_util::drbg(b"ocsp-rev-c", b"nonce");
    let srng = crate::test_util::drbg(b"ocsp-rev-s", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    assert_eq!(
        why_err(
            pair::run(&mut client, &mut server)
                .refused_by(End::Client, AlertDescription::CertificateRevoked)
        ),
        why_err(stapled(
            Reason::Revoked,
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0)
        ))
    );
}

/// Server staples an OCSP response whose `nextUpdate` is in the past →
/// client rejects with `CertificateReason::OcspResponse`.
#[test]
fn stapled_ocsp_expired_rejected() {
    use crate::x509::ResponseData;
    let (mut server_config, root_der, leaf_der) = ca_signed_p384_leaf();
    let ca_signer_key = rsa_test_key_a();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    // thisUpdate / nextUpdate well in the past relative to the client's
    // verification clock at 2026-05-01.
    let resp = ResponseData::good(
        &leaf,
        &root,
        Time::utc(2025, 1, 1, 0, 0, 0),
        Some(Time::utc(2025, 2, 1, 0, 0, 0)),
    )
    .unwrap()
    .sign(&ca_signer)
    .unwrap();
    server_config = server_config
        .configure(|opts| opts.stapled_ocsp_response = Some(alloc::sync::Arc::from(resp.to_der())));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut config = client_config(roots);
    config.options().date(Time::utc(2026, 5, 1, 0, 0, 0));

    let mut crng = crate::test_util::drbg(b"ocsp-exp-c", b"nonce");
    let srng = crate::test_util::drbg(b"ocsp-exp-s", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    assert_eq!(
        why_err(
            pair::run(&mut client, &mut server)
                .refused_by(End::Client, AlertDescription::BadCertificateStatusResponse)
        ),
        why_err(stapled(
            Reason::OcspResponse(OcspRefusal::Check(OcspCheckError::Stale)),
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0)
        ))
    );
}

/// RFC 8446 §4.2.3 defines the `rsa_pss_pss_*` code points for TLS 1.2
/// as well: a TLS 1.2 server whose leaf carries an `id-RSASSA-PSS` SPKI
/// (pinned to SHA-384 here) signs its `ServerKeyExchange` under
/// `rsa_pss_pss_sha384`, which the client offers and verifies under the
/// PSS-form key - an `rsa_pss_rsae_*` signature would be refused there.
#[test]
fn rsa_pss_spki_server12_signs_rsa_pss_pss() {
    let key = rsa_test_key_a();
    let boxed = key.clone();
    let name = DistinguishedName::common_name(LOOPBACK);
    let validity = validity();
    let cert = Certificate::fixture_self_hosts(
        &CertSigner::RsaPss(&boxed, straumr_crypto::hash::HashId::Sha384),
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[LOOPBACK],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    run_with12(
        (
            ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed),
            der,
        ),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
}

/// TLS 1.2: server staples a `good` OCSP response - handshake completes
/// and the client surfaces the response via `ocsp_response`.
#[test]
fn tls12_stapled_ocsp_good() {
    use crate::x509::ResponseData;
    let (mut server_config, root_der, leaf_der) = ca_signed_ecdsa_leaf_12();
    let ca_signer_key = rsa_test_key_a();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    let resp = ResponseData::good(
        &leaf,
        &root,
        Time::utc(2026, 4, 1, 0, 0, 0),
        Some(Time::utc(2026, 6, 1, 0, 0, 0)),
    )
    .unwrap()
    .sign(&ca_signer)
    .unwrap();
    let der = resp.to_der().to_vec();
    server_config =
        server_config.configure(|opts| opts.stapled_ocsp_response = Some(der.clone().into()));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut cfg = client_config12(roots);
    cfg.options().date(Time::utc(2026, 5, 1, 0, 0, 0));
    let seen = alloc::sync::Arc::new(fixtures::SeenStaple::default());
    let verifier = std::sync::Arc::<fixtures::SeenStaple>::clone(&seen);
    let options = cfg.options();
    options
        .trust
        .change(|trust| trust.certificate_verifier(verifier));

    let mut crng = crate::test_util::drbg(b"tls12-ocsp-good-c", b"nonce");
    let srng = crate::test_util::drbg(b"tls12-ocsp-good-s", b"nonce");
    let mut client = ClientConnection12::new(cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    // The verifier ran after CertificateStatus, so it saw the staple.
    assert_eq!(*seen.0.lock().unwrap(), Some(Some(der.clone())));
    assert_eq!(
        client
            .peer_certificates()
            .unwrap()
            .ocsp_response(crate::tls::OcspIndex(0)),
        Some(der.as_slice())
    );
}

/// TLS 1.2: server staples a `revoked` OCSP response → client rejects
/// with `CertificateRevoked`.
#[test]
fn tls12_stapled_ocsp_revoked() {
    use crate::x509::ResponseData;
    let (mut server_config, root_der, leaf_der) = ca_signed_ecdsa_leaf_12();
    let ca_signer_key = rsa_test_key_a();
    let ca_signer = CertSigner::Rsa(&ca_signer_key);
    let leaf = Certificate::from_der(leaf_der).unwrap();
    let root = Certificate::from_der(root_der.clone()).unwrap();
    let resp = ResponseData::revoked(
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
    server_config = server_config
        .configure(|opts| opts.stapled_ocsp_response = Some(alloc::sync::Arc::from(resp.to_der())));

    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let mut cfg = client_config12(roots);
    cfg.options().date(Time::utc(2026, 5, 1, 0, 0, 0));

    let mut crng = crate::test_util::drbg(b"tls12-ocsp-rev-c", b"nonce");
    let srng = crate::test_util::drbg(b"tls12-ocsp-rev-s", b"nonce");
    let mut client = ClientConnection12::new(cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    assert_eq!(
        why_err(
            pair::run(&mut client, &mut server)
                .refused_by(End::Client, AlertDescription::CertificateRevoked)
        ),
        why_err(stapled(
            Reason::Revoked,
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0)
        ))
    );
}

/// A wall clock that reads the scripted seconds in turn, then the last one
/// for ever.
struct ScriptedClock(std::sync::Mutex<(Vec<Option<u64>>, usize)>);

impl ScriptedClock {
    fn new(readings: &[Option<u64>]) -> alloc::sync::Arc<Self> {
        alloc::sync::Arc::new(Self(std::sync::Mutex::new((readings.to_vec(), 0))))
    }

    fn script(&self, readings: &[Option<u64>]) {
        *self.0.lock().unwrap() = (readings.to_vec(), 0);
    }

    fn times_read(&self) -> usize {
        self.0.lock().unwrap().1
    }
}

// own clock: each reading is one of a list.
impl crate::tls::WallClock for ScriptedClock {
    fn unix(&self) -> Option<core::time::Duration> {
        let mut script = self.0.lock().unwrap();
        let at = script.1.min(script.0.len() - 1);
        script.1 += 1;
        script.0[at].map(core::time::Duration::from_secs)
    }
}

/// Remembers every time a verifier was given.
#[derive(Default)]
struct SeenTimes(std::sync::Mutex<Vec<Option<Time>>>);

impl crate::tls::CertificateVerifier for SeenTimes {
    #[expect(
        clippy::unwrap_in_result,
        reason = "A poisoned fixture lock must fail the test"
    )]
    fn verify(
        &self,
        peer: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        self.0
            .lock()
            .unwrap()
            .push(peer.verification_time().copied());
        Ok(())
    }
}

/// How a TLS 1.2 server that may staple goes about it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Staple12 {
    Unannounced,
    /// `status_request` echoed, but the `CertificateStatus` never arrives.
    LeftOut,
    Sent,
}

/// A TLS 1.2 client on `clock`, and the server's flight to it as records:
/// ServerHello, Certificate, CertificateStatus if sent, ServerKeyExchange, ServerHelloDone. The staple outlives the leaf.
fn client12_before_the_flight(
    staple: Staple12,
    clock: &alloc::sync::Arc<ScriptedClock>,
    verifier: &alloc::sync::Arc<SeenTimes>,
) -> (ClientConnection12, Vec<Vec<u8>>) {
    let (mut server_config, root_der, leaf_der) = ca_signed_ecdsa_leaf_12();
    if staple != Staple12::Unannounced {
        let ca_key = rsa_test_key_a();
        let der = crate::x509::ResponseData::good(
            &Certificate::from_der(leaf_der).unwrap(),
            &Certificate::from_der(root_der.clone()).unwrap(),
            Time::utc(2026, 4, 1, 0, 0, 0),
            Some(Time::utc(2099, 1, 1, 0, 0, 0)),
        )
        .unwrap()
        .sign(&CertSigner::Rsa(&ca_key))
        .unwrap()
        .to_der()
        .to_vec();
        server_config =
            server_config.configure(|opts| opts.stapled_ocsp_response = Some(der.into()));
    }
    let mut roots = RootCertStore::new();
    roots.add_der(root_der).unwrap();
    let config = CompiledClient::trusting12(roots).configure(|opts| {
        opts.clock = std::sync::Arc::<ScriptedClock>::clone(clock);
        let verifier = std::sync::Arc::<SeenTimes>::clone(verifier);
        opts.trust
            .change(|trust| trust.certificate_verifier(verifier));
    });
    let mut crng = crate::test_util::drbg(b"one-judgement-c", b"nonce");
    let srng = crate::test_util::drbg(b"one-judgement-s", b"nonce");
    let mut client = ClientConnection12::new(config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    let mut wire = server.write_tls();
    let mut records: Vec<Vec<u8>> = Vec::new();
    while !wire.is_empty() {
        let len = crate::tls::codec::read_record(&wire).unwrap().unwrap().len;
        records.push(wire.drain(..len).collect());
    }
    if staple == Staple12::LeftOut {
        records.remove(2);
    }
    assert_eq!(records.len(), if staple == Staple12::Sent { 5 } else { 4 });
    (client, records)
}

/// Chain, staple and verifier are judged at one reading of the clock, so
/// there is a moment at which all of them hold.
#[test]
fn tls12_chain_staple_and_verifier_share_one_reading() {
    let valid = fixture_time().to_unix_checked().unwrap();
    for staple in [Staple12::Unannounced, Staple12::LeftOut, Staple12::Sent] {
        let clock = ScriptedClock::new(&[Some(valid)]);
        let verifier = alloc::sync::Arc::new(SeenTimes::default());
        let (mut client, records) = client12_before_the_flight(staple, &clock, &verifier);
        // The clock goes back, then fails.
        clock.script(&[Some(valid), Some(valid - 86_400), None]);
        client.read_tls(&records.concat());
        client.process_new_packets().unwrap();
        assert!(client.wants_write(), "{staple:?}: no answering flight");
        assert_eq!(
            *verifier.0.lock().unwrap(),
            [Some(Time::from_unix(valid))],
            "{staple:?}"
        );
        assert_eq!(clock.times_read(), 1, "{staple:?}");
    }
}

/// The chain is judged when the rest of the evidence is in, not when it
/// arrived: one that expires in between is refused, and the verifier is not
/// asked about it.
#[test]
fn tls12_chain_that_expires_before_the_judgement_is_refused() {
    for staple in [Staple12::Unannounced, Staple12::LeftOut, Staple12::Sent] {
        let clock = ScriptedClock::new(&[Some(fixture_time().to_unix_checked().unwrap())]);
        let verifier = alloc::sync::Arc::new(SeenTimes::default());
        let (mut client, records) = client12_before_the_flight(staple, &clock, &verifier);
        client.read_tls(&records[..2].concat());
        client.process_new_packets().unwrap();
        clock.script(&[Some(
            crate::test_dates::expired().to_unix_checked().unwrap(),
        )]);
        client.read_tls(&records[2..].concat());
        assert_eq!(
            why(client.process_new_packets()),
            Fault::positioned(Reason::Expired, crate::tls::ChainIndex(0)),
            "{staple:?}"
        );
        assert!(verifier.0.lock().unwrap().is_empty(), "{staple:?}");
    }
}

/// The judgement comes with ServerKeyExchange, neither earlier nor later: up
/// to there neither the clock nor the verifier is asked, and from there on
/// the server has proved itself. The client answers only after ServerHelloDone.
#[test]
fn tls12_server_is_judged_with_its_key_exchange() {
    for staple in [Staple12::Unannounced, Staple12::LeftOut, Staple12::Sent] {
        let clock = ScriptedClock::new(&[Some(fixture_time().to_unix_checked().unwrap())]);
        let verifier = alloc::sync::Arc::new(SeenTimes::default());
        let (mut client, records) = client12_before_the_flight(staple, &clock, &verifier);
        clock.script(&[Some(fixture_time().to_unix_checked().unwrap())]);
        let key_exchange = records.len() - 2;
        for (at, record) in records.iter().enumerate() {
            client.read_tls(record);
            client.process_new_packets().unwrap();
            let judged = at >= key_exchange;
            assert_eq!(
                verifier.0.lock().unwrap().len(),
                usize::from(judged),
                "{staple:?} {at}"
            );
            assert_eq!(clock.times_read(), usize::from(judged), "{staple:?} {at}");
            assert_eq!(client.negotiated_group().is_some(), judged);
            assert_eq!(client.peer_signature_scheme().is_some(), judged);
            assert_eq!(client.wants_write(), at > key_exchange, "{staple:?} {at}");
        }
    }
}

/// A trusted certificate whose key the negotiated suite cannot use is refused
/// before the verifier is asked about it.
#[test]
fn tls12_key_that_does_not_fit_the_suite_never_reaches_the_verifier() {
    let clock = ScriptedClock::new(&[Some(fixture_time().to_unix_checked().unwrap())]);
    let verifier = alloc::sync::Arc::new(SeenTimes::default());
    let (mut client, mut records) =
        client12_before_the_flight(Staple12::Unannounced, &clock, &verifier);
    // Record and handshake headers, version, random, session id.
    let hello = &mut records[0];
    let suite = 5 + 4 + 2 + 32 + 1 + usize::from(hello[5 + 4 + 2 + 32]);
    hello[suite..suite + 2].copy_from_slice(
        &CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            .codepoint()
            .to_be_bytes(),
    );
    client.read_tls(&records.concat());
    assert_eq!(
        client.process_new_packets(),
        Err(ProtocolFault::CertificateSuite.into())
    );
    assert!(verifier.0.lock().unwrap().is_empty());
}

/// An RSA server config whose leaf certifies the key as `id-RSASSA-PSS`
/// (RFC 4055): pinned to `hash` when `Some`, unrestricted when `None`.
/// Plus the certificate DER.
fn rsa_pss_server(hash: Option<straumr_crypto::hash::HashId>) -> (ServerConfig, Vec<u8>) {
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
    let key = rsa_test_key_a();
    let boxed = key.clone();
    let name = DistinguishedName::common_name(LOOPBACK);
    let validity = validity();
    let cert = match hash {
        Some(hash) => Certificate::fixture_self_hosts(
            &CertSigner::RsaPss(&boxed, hash),
            &name,
            &validity,
            1,
            crate::x509::DeclaredRole::EndEntity,
            &[LOOPBACK],
        ),
        // Absent RSASSA-PSS-params: self-issued (PSS-SHA-256, since a
        // PSS-form anchor key refuses PKCS#1 v1.5) over the unrestricted
        // PSS form of the key.
        None => Certificate::fixture(
            &CertSigner::RsaPss(&boxed, straumr_crypto::hash::HashId::Sha256),
            &name,
            crate::x509::Profile::new(
                &name,
                &AnyPublicKey::RsaPss(boxed.public_key().clone(), PssRestriction::Unrestricted),
                &validity,
                1,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&[LOOPBACK]),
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
/// CertificateVerify under the LEAF key, so we use a fresh P-384 leaf).
#[allow(clippy::type_complexity)]
fn ca_signed_p384_leaf() -> (ServerConfig, Vec<u8>, Vec<u8>) {
    use crate::x509::DistinguishedName;
    let ca_key = rsa_test_key_a();
    let ca_name = DistinguishedName::common_name("Stapling Test CA");
    let validity = validity();
    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity,
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();

    let leaf_key = crate::test_util::p384_key(b"stapling-leaf");
    let leaf = Certificate::fixture(
        &CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::x509::Profile::new(
            &DistinguishedName::common_name(LOOPBACK),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity,
            7, // leaf serial = 7
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[LOOPBACK]),
    )
    .unwrap();

    let chain = alloc::vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
    let cfg = ServerConfig::with_ecdsa(chain, leaf_key);
    (cfg, root.to_der().to_vec(), leaf.to_der().to_vec())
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
    let validity = validity();
    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity,
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();

    let mut rng = crate::test_util::drbg(b"stapling12-leaf", b"nonce");
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf = Certificate::fixture(
        &CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::x509::Profile::new(
            &DistinguishedName::common_name(LOOPBACK),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity,
            7,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[LOOPBACK]),
    )
    .unwrap();
    let chain = alloc::vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
    let cfg = ServerConfig12::with_ecdsa(chain, leaf_key);
    (cfg, root.to_der().to_vec(), leaf.to_der().to_vec())
}

/// Ed25519 authenticates no server and no client, with its key in the leaf or
/// in the issuer. OpenSSL issued these four, and the root is trusted.
#[test]
fn ed25519_is_refused_from_either_role() {
    use super::peer::{ServerCertificates, judge_client, judge_server};
    let der = |pem: &str| straumr_crypto::der::pem_decode(pem, "CERTIFICATE").unwrap();
    let root = der(include_str!(
        "../../../../testdata/ed25519_refusal_root.pem"
    ));
    let leaf = der(include_str!("../../../../testdata/ed25519_leaf.pem"));
    let intermediate = der(include_str!(
        "../../../../testdata/ed25519_intermediate.pem"
    ));
    let issued = der(include_str!("../../../../testdata/ed25519_issued_leaf.pem"));
    let mut roots = RootCertStore::new();
    roots.add_der(root).unwrap();
    for (chain, expected) in [
        (
            alloc::vec![leaf],
            Fault::positioned(Reason::DisallowedKey, crate::tls::ChainIndex(0)),
        ),
        (
            alloc::vec![issued, intermediate],
            Fault::positioned(
                Reason::RejectedIssuerCandidate(Reason::DisallowedKey.into()),
                crate::tls::ChainIndex(1),
            ),
        ),
    ] {
        let chain = crate::tls::CertChain::new(chain).unwrap();
        let mut config = client_config(roots.clone());
        config.options().date(fixture_time());
        let common = &config.options().clone();
        let evidence = ServerCertificates::bare(chain);
        let server = judge_server(common, loopback().as_ref(), &evidence, |_| Ok(()));
        assert_eq!(why_err(server.err().unwrap()), expected);
        let client = judge_client(
            &crate::tls::opts::ServerCommon {
                core: common.core.clone(),
                ..Default::default()
            },
            &crate::tls::ClientAuth::new(roots.clone(), crate::tls::ClientAuthMode::Required)
                .unwrap(),
            evidence.chain(),
        );
        assert_eq!(why_err(client.err().unwrap()), expected);
    }
}
