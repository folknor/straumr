use super::*;

#[test]
fn x25519_aes128_sha256() {
    run(&[CipherSuite::AES_128_GCM_SHA256], &[GroupCode::X25519]);
}

#[test]
fn secp256r1_aes256_sha384() {
    run(&[CipherSuite::AES_256_GCM_SHA384], &[GroupCode::SECP256R1]);
}

#[test]
fn secp384r1_aes128_sha256() {
    // Pin SECP384R1 so the server is forced down the P-384 ECDHE arm
    // and the client's `key_agreement` resolves the P-384 share.
    run(&[CipherSuite::AES_128_GCM_SHA256], &[GroupCode::SECP384R1]);
}

#[test]
fn x25519_chacha20poly1305_sha256() {
    run(
        &[CipherSuite::CHACHA20_POLY1305_SHA256],
        &[GroupCode::X25519],
    );
}

#[test]
fn x25519mlkem768_hybrid_kex() {
    // The post-quantum hybrid group completes a full handshake and agrees on
    // application data both ways.
    run(
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519MLKEM768],
    );
}

#[test]
fn tls12_ecdhe_rsa_aes128gcm_x25519() {
    run_with(
        V12,
        rsa_server(V12),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
}

#[test]
fn tls12_ecdhe_rsa_aes256gcm_x25519() {
    run_with(
        V12,
        rsa_server(V12),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384],
        &[GroupCode::X25519],
    );
}

#[test]
fn tls12_ecdhe_rsa_chacha20_x25519() {
    run_with(
        V12,
        rsa_server(V12),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256],
        &[GroupCode::X25519],
    );
}

#[test]
fn tls12_ecdhe_ecdsa_aes128gcm_secp256r1() {
    run_with(
        V12,
        p256_server(V12),
        &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::SECP256R1],
    );
}

#[test]
fn tls12_ecdhe_ecdsa_chacha20_x25519() {
    run_with(
        V12,
        p256_server(V12),
        &[CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256],
        &[GroupCode::X25519, GroupCode::SECP256R1],
    );
}

#[test]
fn tls12_secp256r1_with_rsa_cert() {
    run_with(
        V12,
        rsa_server(V12),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::SECP256R1],
    );
}

#[test]
fn tls12_secp384r1_with_rsa_cert() {
    // Pin SECP384R1: both sides resolve to the P-384 arm of `ecdhe`
    // and `send_server_key_exchange` end-to-end.
    run_with(
        V12,
        rsa_server(V12),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::SECP384R1],
    );
}

/// Larger payload to exercise both record fragmentation (write side) and
/// reassembly (read side) of application data.
#[test]
fn tls12_application_data_both_directions() {
    let (mut client, mut server) = connected(V12);

    // Send two messages each way to exercise sequence-number progression.
    for msg in [b"hello-1".as_ref(), b"hello-2".as_ref()] {
        client.send(msg).unwrap();
        let c = client.pop();
        server.feed(&c).unwrap();
        assert_eq!(server.recv(), msg);
    }
    for msg in [b"world-1".as_ref(), b"world-2".as_ref()] {
        server.send(msg).unwrap();
        let s = server.pop();
        client.feed(&s).unwrap();
        assert_eq!(client.recv(), msg);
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
        straumr_crypto::ec::VerificationFailed,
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
            p384_server(V12)
        } else {
            p256_server(V12)
        };
        let roots = roots_of(&server_cert_der);
        let mut client = Peer::client(client_of(V12, roots));
        let mut server = Peer::server(server_config);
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

    // An ECDSA key signs with either hash in TLS 1.2, so only a server that asks for RSA has no
    // use for this one.
    let rsa_only =
        || SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::PssRsaeSha256);
    let client = || p384_identity(b"unsuitable-client-key", "unsuitable-client");
    let (client_cert_der, _) = client();

    for required in [true, false] {
        let (server_config, server_cert_der) = rsa_server(V12);
        let roots = roots_of(&server_cert_der);
        let server_config = server_config
            .client_auth(asking(
                &client_cert_der,
                if required {
                    ClientAuthMode::Required
                } else {
                    ClientAuthMode::Optional
                },
            ))
            .policy(|p| p.with_signatures(rsa_only()));
        let (der, key) = client();
        let cc = Identity::new(alloc::vec![der], key).unwrap();
        let client_cfg = client_of(V12, roots).identity(cc);
        let mut client = Peer::client(client_cfg);
        let mut server = Peer::server(server_config);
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
    let (mut client, mut server) = ends(V13);
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    for mut sent in client.sent() {
        if sent.protected {
            // Well-formed, with the wrong MAC.
            assert_eq!(sent.content[..4], [hs_type::FINISHED, 0, 0, 32]);
            sent.content[4..].fill(0);
        }
        client.forward(&sent);
    }
    let err = server.feed(&client.pop()).unwrap_err();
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
    let lax = |c: ClientTargetBuilder| c.require_extended_master_secret(false);
    let (mut client, mut server) = ends_with(V12, lax, |s| s.require_extended_master_secret(false));
    let mut changed = false;
    let out = pair::run_watched(&mut client, &mut server, |from, flight| {
        if from == End::Client && !changed {
            *flight = without_ems(flight);
            changed = true;
        }
    });
    assert!(changed);
    assert_eq!(client.master_secret(), server.master_secret());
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
    use crate::tls::codec::CertificateRequest12;

    let (server_config, der) = rsa_server(V12);
    let roots = roots_of(&der);

    let mut client = Peer::client(client_of(V12, roots));
    let mut server = Peer::server(server_config);

    // Server flight: SH, Certificate, ServerKeyExchange, ServerHelloDone,
    // all in plaintext handshake records.
    let ch = client.pop();
    server.feed(&ch).unwrap();
    let flight = server.pop();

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
    client.feed(&flight[..cut]).unwrap();

    // One CertificateRequest is legal.
    let cr = CertificateRequest12 {
        cert_types: alloc::vec![crate::signature_registry::SigKind::Rsa], // rsa_sign
        sig_schemes: alloc::vec![SignatureScheme::RSA_PSS_RSAE_SHA256],
        cas: Vec::new(),
    }
    .encode();
    let rec = record(ContentType::Handshake, &cr);
    client.feed(&rec).unwrap();

    // A second one must be refused, not appended to the transcript.
    assert_eq!(
        client.feed(&rec),
        Err(ProtocolFault::Repeated(Message::CertificateRequest).into())
    );
}
