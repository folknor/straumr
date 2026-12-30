use super::*;
use crate::test_dates::validity;

/// One TLS 1.3 handshake per ECDSA curve that may sign one:
/// the chain signature (`ecdsa-with-SHA*`, any-curve entry) and the
/// `CertificateVerify` (strict curve/hash entry) both go through the
/// registry, so a completed handshake pins the curve <-> hash <-> scheme
/// mapping end to end for P-256 and P-384.
#[test]
fn ecdsa_server_certificates_of_both_curves() {
    for curve in [
        straumr_crypto::ec::CurveId::P256,
        straumr_crypto::ec::CurveId::P384,
    ] {
        run_with(
            ecdsa_server(curve),
            &[CipherSuite::AES_128_GCM_SHA256],
            &[GroupCode::X25519],
        );
    }
}

/// An ECDSA identity at both ends of TLS 1.2: the server lands on an
/// `ECDHE_ECDSA` suite and signs its `ServerKeyExchange` under the key's own
/// scheme, and the client its `CertificateVerify` likewise.
#[test]
fn tls12_p384_identities_both_ends() {
    use crate::tls::codec::SignatureScheme;
    use crate::tls::opts::EngineIdentity;
    let (server_config, server_cert_der) = p384_server12();
    let (client_cert_der, client_key) = p384_client_cert(b"p384-both-ends");
    let (mut roots, mut server_roots) = (RootCertStore::new(), RootCertStore::new());
    roots.add_der(server_cert_der).unwrap();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config = server_config.configure(|opts| {
        opts.client_auth = Some(
            crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                .unwrap(),
        );
        opts.verification_time = Some(fixture_time());
    });
    let identity = EngineIdentity::with_ecdsa(alloc::vec![client_cert_der], client_key);
    let client_cfg = client_config12(roots)
        .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(identity)));
    let mut crng = crate::test_util::drbg(b"p384-both-ends-c", b"nonce");
    let srng = crate::test_util::drbg(b"p384-both-ends-s", b"nonce");
    let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    // Every suite offered: the first of the default order, an ECDSA one.
    let suite = client.negotiated_cipher_suite().unwrap();
    assert_eq!(
        suite,
        crate::tls::crypto::default_suites(ProtocolVersion::TLSv1_2)[0].id
    );
    assert_eq!(
        suite.params().authentication(),
        Some(crate::tls::crypto::SigKind::Ecdsa)
    );
    let scheme = Some(SignatureScheme::ECDSA_SECP384R1_SHA384);
    assert_eq!(client.peer_signature_scheme(), scheme);
    assert_eq!(server.peer_signature_scheme(), scheme);
}

/// The server holds the client to RFC 5246 §7.4.8: a `CertificateVerify`
/// under a scheme its `CertificateRequest` did not list (ML-DSA-65 -
/// never listed, TLS 1.2 does not define it) is `illegal_parameter`; one
/// listed but not fitting the key (RSA-PSS over the ECDSA client key)
/// likewise; a listed, fitting scheme whose signature does
/// not verify is `decrypt_error`.
#[test]
fn tls12_server_polices_the_certificate_verify_scheme() {
    use crate::tls::opts::EngineIdentity;

    let wrong = Error::PeerSignatureInvalid(crate::x509::Error::Ec(
        straumr_crypto::ec::VerificationFailed,
    ));
    const VERIFY: Message = Message::CertificateVerify;
    let unoffered = Error::from(ProtocolFault::UnofferedScheme(VERIFY));
    let misfit = ProtocolFault::SchemeKey(VERIFY).into();
    use AlertDescription::{DecryptError, IllegalParameter};
    let cases: [(u16, bool, Error, AlertDescription); 4] = [
        (0x0905, false, unoffered.clone(), IllegalParameter),
        (0x0807, false, unoffered, IllegalParameter),
        (0x0804, false, misfit, IllegalParameter),
        (0x0503, true, wrong, DecryptError),
    ];
    for (scheme, tamper, expected, alert) in cases {
        let (server_config, server_cert_der) = ecdsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let client_key = crate::test_util::p384_key(b"cv-scheme-client-key");
        let client_cert_der = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&client_key),
            &DistinguishedName::common_name("cv-scheme-client"),
            &validity(),
            1,
            crate::x509::DeclaredRole::EndEntity,
            &["cv-scheme-client"],
        )
        .unwrap()
        .to_der()
        .to_vec();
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
        let client_cfg = client_config12(roots)
            .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
        let mut crng = crate::test_util::drbg(b"cv-scheme-c", b"nonce");
        let srng = crate::test_util::drbg(b"cv-scheme-s", b"nonce");
        let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        let mut patched = false;
        let out = pair::run_watched(&mut client, &mut server, |from, flight| {
            if from == End::Client && !patched {
                patched = patch_signature(flight, 15, scheme, tamper);
            }
        });
        assert!(patched);
        let error = out.refused_by(End::Server, alert);
        assert_eq!(error, expected, "scheme {scheme:#06x}");
        assert!(!server.is_handshake_complete());
        assert_eq!(server.peer_signature_scheme(), None);
    }
}

/// A TLS 1.2 client that offers no RSA-PSS scheme - Mbed TLS's lists
/// only ECDSA and `rsa_pkcs1_*` for 1.2 - is served by an RSA identity
/// under `rsa_pkcs1_sha256` (RFC 5246 §7.4.1.4.1; RFC 8446 forbids
/// PKCS#1 v1.5 only in TLS 1.3 handshake signatures), where the server
/// used to sign RSA-PSS regardless; one offering both gets RSA-PSS; one
/// offering no RSA scheme at all is refused with `handshake_failure`.
#[test]
fn tls12_rsa_server_falls_back_to_pkcs1() {
    use crate::tls::Error;
    use crate::tls::codec::SignatureScheme;
    let cases: [(&[u16], Option<u16>); 3] = [
        (&[0x0403, 0x0401, 0x0501], Some(0x0401)),
        (&[0x0401, 0x0804], Some(0x0804)),
        (&[0x0403, 0x0807], None),
    ];
    for (offer, expected) in cases {
        let (server_config, server_cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let mut client_cfg = client_config12(roots);
        client_cfg.test_signature_algorithms = Some(
            offer
                .iter()
                .map(|&c| SignatureScheme::numbered(c))
                .collect(),
        );
        let mut crng = crate::test_util::drbg(b"pkcs1-fallback-c", b"nonce");
        let srng = crate::test_util::drbg(b"pkcs1-fallback-s", b"nonce");
        let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        let out = pair::run(&mut client, &mut server);
        match expected {
            Some(scheme) => {
                out.completed();
                assert_eq!(
                    client.peer_signature_scheme(),
                    Some(SignatureScheme::numbered(scheme))
                );
                client.send_application_data(b"pkcs1-ping").unwrap();
                let c = client.write_tls();
                server.read_tls(&c);
                server.process_new_packets().unwrap();
                assert_eq!(server.take_received_plaintext(), b"pkcs1-ping");
            }
            None => {
                let expected = Error::NothingInCommon(crate::tls::Negotiated::SignatureScheme);
                let alert = AlertDescription::HandshakeFailure;
                assert_eq!(out.refused_by(End::Server, alert), expected);
            }
        }
    }
}

/// An ECDSA self-signed server config on `curve` plus its certificate
/// DER. The certificate is signed with the curve's matched hash and
/// the server signs `CertificateVerify` with the matching IANA scheme.
fn ecdsa_server(curve: straumr_crypto::ec::CurveId) -> (ServerConfig, Vec<u8>) {
    let mut rng = crate::test_util::drbg(b"loopback-ecdsa-key", b"nonce");
    let key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
    let name = DistinguishedName::common_name(LOOPBACK);
    let validity = validity();
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[LOOPBACK],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    (ServerConfig::with_ecdsa(alloc::vec![der.clone()], key), der)
}

/// The vector that the signature is in belongs to the message, and one that is cut off or
/// followed by something is a `decode_error`. What is in it belongs to the signature: an
/// empty one was read, and is not the peer's.
#[test]
fn tls12_tells_a_broken_message_from_a_broken_signature() {
    use crate::tls::opts::EngineIdentity;
    use crate::x509::Error as X509Error;

    let invalid = Error::PeerSignatureInvalid(X509Error::EcSignature(
        straumr_crypto::ec::SignatureError::Der(straumr_crypto::der::Error::Truncated),
    ));
    for by in [End::Server, End::Client] {
        let from = if by == End::Server {
            Message::ServerKeyExchange
        } else {
            Message::CertificateVerify
        };
        let cases: [(&[u8], Error, u8); 4] = [
            (&[0, 0], invalid.clone(), 51),
            (&[0, 1, 0x30], invalid.clone(), 51),
            (
                &[0, 1],
                from.field(Field::Signature).breaks(FormRule::Short),
                50,
            ),
            (
                &[0, 0, 1],
                from.field(Field::Body).breaks(FormRule::Trailing),
                50,
            ),
        ];
        for (vector, expected, alert) in &cases {
            let (server_config, server_cert_der) = ecdsa_server12();
            let (client_cert_der, client_key) = p384_client_cert(b"vectors");
            let (mut roots, mut server_roots) = (RootCertStore::new(), RootCertStore::new());
            roots.add_der(server_cert_der).unwrap();
            server_roots.add_der(client_cert_der.clone()).unwrap();
            let server_config = server_config.configure(|opts| {
                opts.client_auth = Some(
                    crate::tls::ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required)
                        .unwrap(),
                );
                opts.verification_time = Some(fixture_time());
            });
            let identity = EngineIdentity::with_ecdsa(alloc::vec![client_cert_der], client_key);
            let client_config = client_config12(roots)
                .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(identity)));
            let mut crng = crate::test_util::drbg(b"vectors-c", b"nonce");
            let srng = crate::test_util::drbg(b"vectors-s", b"nonce");
            let mut client = ClientConnection12::new(client_config, loopback(), &mut crng).unwrap();
            let mut server = ServerConnection12::new(server_config, srng);
            let mut replaced = false;
            let out = pair::run_watched(&mut client, &mut server, |from, flight| {
                if from == by && !replaced {
                    let message = if by == End::Server { 12 } else { 15 };
                    replaced = replace_signature(flight, message, vector);
                }
            });
            assert!(replaced);
            let judge = match by {
                End::Server => End::Client,
                End::Client => End::Server,
            };
            let error = out.refused_by(judge, AlertDescription::from_u8(*alert));
            assert_eq!(error, *expected, "{vector:?}");
            assert_eq!(out.last_words, [21, 3, 3, 0, 2, 2, *alert]);
        }
    }
}

#[test]
fn tls12_p384_server_accepts_a_sha256_only_offer() {
    let (server, cert) = p384_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert).unwrap();
    let mut client = client_config12(roots);
    let scheme = crate::tls::codec::SignatureScheme::ECDSA_SECP256R1_SHA256;
    client.test_signature_algorithms = Some(alloc::vec![scheme]);
    let mut rng = crate::test_util::drbg(b"p384-sha256-client", b"nonce");
    let mut client = ClientConnection12::new(client, loopback(), &mut rng).unwrap();
    let rng = crate::test_util::drbg(b"p384-sha256-server", b"nonce");
    let mut server = ServerConnection12::new(server, rng);
    pair::run(&mut client, &mut server).completed();
    assert_eq!(client.peer_signature_scheme(), Some(scheme));
}
