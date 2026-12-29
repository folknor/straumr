use super::*;
use crate::test_dates::validity;

#[test]
fn x25519_aes128_sha256() {
    run(&[CipherSuite::AES_128_GCM_SHA256], &[NamedGroup::X25519]);
}

#[test]
fn secp256r1_aes256_sha384() {
    run(&[CipherSuite::AES_256_GCM_SHA384], &[NamedGroup::SECP256R1]);
}

#[test]
fn secp384r1_aes128_sha256() {
    // Pin SECP384R1 so the server is forced down the P-384 ECDHE arm
    // and the client's `key_agreement` resolves the P-384 share.
    run(&[CipherSuite::AES_128_GCM_SHA256], &[NamedGroup::SECP384R1]);
}

#[test]
fn x25519_chacha20poly1305_sha256() {
    run(
        &[CipherSuite::CHACHA20_POLY1305_SHA256],
        &[NamedGroup::X25519],
    );
}

#[test]
fn x25519mlkem768_hybrid_kex() {
    // The post-quantum hybrid group completes a full handshake and agrees on
    // application data both ways.
    run(
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519MLKEM768],
    );
}

/// The client drops its ephemeral key-exchange secrets (EC keys,
/// ML-KEM keys and their seeds) once the ServerHello's key
/// agreement is done, and the key schedule and the handshake secrets with
/// the end of the handshake, rather than holding them for the
/// connection's lifetime.
#[test]
fn client_discards_ephemeral_keys_after_server_hello() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"eph-drop-c", b"nonce");
    let srng = crate::test_util::drbg(b"eph-drop-s", b"nonce");
    let cfg = client_config(roots);
    let mut client = ClientConnection::new(cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    assert!(client.holds_ephemeral_keys());
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    let flight = server.write_tls();
    let hello = read_record(&flight).unwrap().unwrap();
    client.read_tls(&flight[..hello.len]);
    client.process_new_packets().unwrap();
    assert!(!client.holds_ephemeral_keys());
    assert!(client.holds_key_schedule());
    assert!(client.client_handshake_traffic_secret().is_some());
    assert!(client.server_handshake_traffic_secret().is_some());

    client.read_tls(&flight[hello.len..]);
    client.process_new_packets().unwrap();
    assert!(client.is_handshake_complete());
    assert!(!client.holds_ephemeral_keys() && !client.holds_key_schedule());
    assert!(client.client_handshake_traffic_secret().is_none());
    assert!(client.server_handshake_traffic_secret().is_none());
}

#[test]
fn tls12_ecdhe_rsa_aes128gcm_x25519() {
    run_with12(
        rsa_server12(),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
}

#[test]
fn tls12_ecdhe_rsa_aes256gcm_x25519() {
    run_with12(
        rsa_server12(),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384],
        &[NamedGroup::X25519],
    );
}

#[test]
fn tls12_ecdhe_rsa_chacha20_x25519() {
    run_with12(
        rsa_server12(),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256],
        &[NamedGroup::X25519],
    );
}

#[test]
fn tls12_ecdhe_ecdsa_aes128gcm_secp256r1() {
    run_with12(
        ecdsa_server12(),
        &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::SECP256R1],
    );
}

#[test]
fn tls12_ecdhe_ecdsa_chacha20_x25519() {
    run_with12(
        ecdsa_server12(),
        &[CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256],
        &[NamedGroup::X25519, NamedGroup::SECP256R1],
    );
}

#[test]
fn tls12_secp256r1_with_rsa_cert() {
    run_with12(
        rsa_server12(),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::SECP256R1],
    );
}

#[test]
fn tls12_secp384r1_with_rsa_cert() {
    // Pin SECP384R1: both sides resolve to the P-384 arm of `ecdhe`
    // and `send_server_key_exchange` end-to-end.
    run_with12(
        rsa_server12(),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::SECP384R1],
    );
}

/// Larger payload to exercise both record fragmentation (write side) and
/// reassembly (read side) of application data.
#[test]
fn tls12_application_data_both_directions() {
    let (server_config, cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"loopback12-app-c", b"nonce");
    let srng = crate::test_util::drbg(b"loopback12-app-s", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);

    // Send two messages each way to exercise sequence-number progression.
    for msg in [b"hello-1".as_ref(), b"hello-2".as_ref()] {
        client.send_application_data(msg).unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), msg);
    }
    for msg in [b"world-1".as_ref(), b"world-2".as_ref()] {
        server.send_application_data(msg).unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), msg);
    }
}

/// The client holds the server to RFC 5246 §7.4.3 and RFC 8422 §5.9:
/// a `ServerKeyExchange` signed under a scheme the ClientHello did not
/// offer (`rsa_pkcs1_sha512`; ML-DSA-65 and the RFC 8734 Brainpool code
/// points, which the 1.2 list leaves out as TLS 1.2 does not define
/// them; `ed25519`) or one that does not fit the key (RSA-PSS over an ECDSA
/// key) is refused with `illegal_parameter`, and a signature that does not verify with
/// `decrypt_error` - before any key exchange is done.
#[test]
fn tls12_client_polices_the_server_key_exchange_scheme() {
    let wrong = Error::PeerSignatureInvalid(crate::x509::Error::Ec(
        straumr_crypto::ec::Error::Verification,
    ));
    let unoffered = Error::from(ProtocolFault::UnofferedScheme(Message::ServerKeyExchange));
    let misfit = ProtocolFault::SchemeKey(Message::ServerKeyExchange).into();
    use AlertDescription::{DecryptError, IllegalParameter};
    let cases: [(bool, u16, bool, Error, AlertDescription); 7] = [
        // (server key is P-384 and not P-256, scheme, tamper signature, expected, alert)
        // rsa_pkcs1_sha512: a TLS 1.2 pair, but not one we offer.
        (true, 0x0601, false, unoffered.clone(), IllegalParameter),
        (true, 0x0905, false, unoffered.clone(), IllegalParameter),
        (true, 0x081a, false, unoffered.clone(), IllegalParameter),
        (true, 0x0804, false, misfit, IllegalParameter),
        (false, 0x0807, false, unoffered, IllegalParameter),
        (true, 0x0503, true, wrong.clone(), DecryptError),
        (false, 0x0403, true, wrong, DecryptError),
    ];
    for (p384, scheme, tamper, expected, alert) in cases {
        let (server_config, server_cert_der) = if p384 {
            p384_server12()
        } else {
            ecdsa_server12()
        };
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let mut crng = crate::test_util::drbg(b"ske-scheme-c", b"nonce");
        let srng = crate::test_util::drbg(b"ske-scheme-s", b"nonce");
        let mut client =
            ClientConnection12::new(client_config12(roots), loopback(), &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        let mut patched = false;
        let out = pair::run_watched(&mut client, &mut server, |from, flight| {
            if from == End::Server && !patched {
                patched = patch_signature(flight, 12, scheme, tamper);
            }
        });
        assert!(patched);
        let error = out.refused_by(End::Client, alert);
        assert_eq!(error, expected, "scheme {scheme:#06x}");
        assert!(!client.is_handshake_complete());
    }
}

/// A client identity the server's `CertificateRequest` does not admit -
/// here a P-384 key, which this crate signs with SHA-384 only, while the server's
/// policy names ECDSA with SHA-256 alone - is not "suitable"
/// (RFC 5246 §7.4.6): the client sends an empty `Certificate`, which the
/// server refuses as `CertificateRequired` when it requires one and accepts
/// otherwise.
#[test]
fn tls12_client_presents_no_certificate_the_request_does_not_admit() {
    use crate::signature_registry::SignaturePolicy;
    use crate::tls::Error;
    use crate::tls::opts::EngineIdentity;

    let sha256_only = || {
        SignaturePolicy::empty()
            .permit(crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve)
            .permit(crate::signature_registry::AlgorithmId::EcdsaP256Sha256)
            .permit(crate::signature_registry::AlgorithmId::PssRsaeSha256)
    };
    let client_key = crate::test_util::p384_key(b"unsuitable-client-key");
    let client_cert_der = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&client_key),
        &DistinguishedName::common_name("unsuitable-client"),
        &validity(),
        1,
        false,
        &["unsuitable-client"],
    )
    .unwrap()
    .to_der()
    .to_vec();

    for required in [true, false] {
        let (server_config, server_cert_der) = ecdsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let server_config = server_config
            .configure(|opts| {
                opts.client_auth =
                    Some(crate::tls::ClientAuth::new(server_roots, required).unwrap());
            })
            .judging(sha256_only())
            .configure(|opts| opts.verification_time = Some(fixture_time()));
        let cc =
            EngineIdentity::with_ecdsa(alloc::vec![client_cert_der.clone()], client_key.clone());
        let client_cfg = client_config12(roots)
            .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
        let mut crng = crate::test_util::drbg(b"unsuitable-c", b"nonce");
        let srng = crate::test_util::drbg(b"unsuitable-s", b"nonce");
        let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        let out = pair::run(&mut client, &mut server);
        if required {
            let alert = AlertDescription::HandshakeFailure;
            let error = out.refused_by(End::Server, alert);
            assert_eq!(error, Error::CertificateRequired);
        } else {
            out.completed();
            assert!(server.peer_certificates().is_none());
            assert_eq!(server.peer_signature_scheme(), None);
        }
    }
}

/// RFC 8446 §4.4.4: "Recipients of Finished messages MUST verify that
/// the contents are correct and if incorrect MUST terminate the
/// connection with a decrypt_error alert." The engines answered a bad
/// `verify_data` with `handshake_failure`.
#[test]
fn finished_mismatch_is_decrypt_error() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"fin-mismatch-c", b"nonce");
    let srng = crate::test_util::drbg(b"fin-mismatch-s", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    let ch = client.write_tls();
    server.read_tls(&ch);
    server.process_new_packets().unwrap();
    let _flight = server.write_tls();

    // The server now awaits the client Finished: hand it one whose
    // verify_data is garbage (well-formed, wrong MAC).
    let mut forged = alloc::vec![crate::tls::codec::hs_type::FINISHED, 0, 0, 32];
    forged.extend_from_slice(&[0u8; 32]);
    let err = server.handle_handshake_for_test(&forged).unwrap_err();
    assert!(
        matches!(err, Error::FinishedInvalid),
        "a bad Finished must be decrypt_error, got {err:?}"
    );
}

/// The same for TLS 1.2 (RFC 5246 §7.2.2), where a hello that was changed on
/// its way is found out here: without Extended Master Secret both ends still
/// have the same keys.
#[test]
fn tls12_finished_mismatch_is_decrypt_error() {
    let (server_config, cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let client_config =
        client_config12(roots).configure(|opts| opts.require_extended_master_secret = false);
    let server_config = server_config.configure(|opts| opts.require_extended_master_secret = false);
    let mut crng = crate::test_util::drbg(b"fin12-mismatch-c", b"nonce");
    let srng = crate::test_util::drbg(b"fin12-mismatch-s", b"nonce");
    let mut client = ClientConnection12::new(client_config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    server.force_no_ems_for_test();

    let mut renamed = false;
    let out = pair::run_watched(&mut client, &mut server, |from, flight| {
        let name = b"loopback.example";
        if from == End::Client
            && !renamed
            && let Some(at) = flight.windows(name.len()).position(|w| w == name)
        {
            flight[at] = b'L';
            renamed = true;
        }
    });
    assert!(renamed);
    assert_eq!(
        out.refused_by(End::Server, AlertDescription::DecryptError),
        Error::FinishedInvalid
    );
    assert_eq!(out.last_words, [21, 3, 3, 0, 2, 2, 51]);
    assert!(!client.is_handshake_complete() && !server.is_handshake_complete());
}

/// RFC 5246 §7.4.4 permits exactly one `CertificateRequest`. The
/// TLS 1.2 client used to accept repeats without a state transition,
/// appending each to a transcript that buffers forever with no total cap:
/// a server could grow the client's heap 1:1 with what it sent,
/// indefinitely.
#[test]
fn tls12_client_refuses_a_second_certificate_request() {
    use crate::tls::codec::{CertificateRequest12, SignatureScheme, write_record};
    use crate::tls::conn::{ClientConnection12, ServerConfig12, ServerConnection12};
    use crate::tls::{ContentType, ProtocolVersion};

    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = validity();
    let cert = Certificate::rsa_server_cert(&key, &name, &validity, "loopback.example");
    let der = cert.to_der().to_vec();
    let boxed = key.clone();
    let server_config = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed);
    let mut roots = RootCertStore::new();
    roots.add_der(der).unwrap();

    let mut crng = crate::test_util::drbg(b"cr12-dup-c", b"nonce");
    let srng = crate::test_util::drbg(b"cr12-dup-s", b"nonce");
    let mut client =
        ClientConnection12::new(client_config12(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);

    // Server flight: SH, Certificate, ServerKeyExchange, ServerHelloDone,
    // all in plaintext handshake records.
    let ch = client.write_tls();
    server.read_tls(&ch);
    server.process_new_packets().unwrap();
    let flight = server.write_tls();

    // Split off the trailing ServerHelloDone record so the client stops
    // in `WaitServerHelloDone`.
    let mut boundaries = alloc::vec![0usize];
    let mut off = 0usize;
    while let Some(rec) = crate::tls::codec::read_record(&flight[off..]).unwrap() {
        off += rec.len;
        boundaries.push(off);
    }
    assert_eq!(off, flight.len());
    let cut = boundaries[boundaries.len() - 2];
    client.read_tls(&flight[..cut]);
    client.process_new_packets().unwrap();

    // One CertificateRequest is legal.
    let cr = CertificateRequest12 {
        cert_types: alloc::vec![1u8], // rsa_sign
        sig_schemes: alloc::vec![SignatureScheme::RSA_PSS_RSAE_SHA256],
        cas: Vec::new(),
    }
    .encode();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &cr,
    )
    .unwrap();
    client.read_tls(&rec);
    client.process_new_packets().unwrap();

    // A second one must be refused, not appended to the transcript.
    client.read_tls(&rec);
    assert_eq!(
        client.process_new_packets(),
        Err(ProtocolFault::Repeated(Message::CertificateRequest).into())
    );
}
