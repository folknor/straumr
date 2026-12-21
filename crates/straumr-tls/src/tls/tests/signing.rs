use super::*;

#[test]
fn tls12_group_policy_covers_exchange_and_signing_curve() {
    use crate::tls::NamedGroup::{Secp256r1, Secp384r1, X25519};
    let mut c = tls12_client_cfg();
    let mut s = tls12_server_cfg();
    for (offer, accept) in [
        (alloc::vec![X25519], X25519),
        (alloc::vec![X25519, Secp256r1], Secp384r1),
    ] {
        c.edit(|c| c.key_exchange_groups = Some(offer));
        s.edit(|c| c.key_exchange_groups = Some(alloc::vec![accept]));
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s).unwrap();
        assert_eq!(
            drive_until_error(&mut client, &mut server),
            Error::HandshakeFailure
        );
    }
    s.edit(|c| c.key_exchange_groups = Some(alloc::vec![X25519]));
    let mut client = Connection::client(&c).unwrap();
    let mut server = Connection::server(&s).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(X25519));
}

/// Auto server with an **Ed25519** leaf serves a TLS 1.3 client and a
/// 1.2-only client alike: RFC 8422 §2.2 puts EdDSA under the
/// `ECDHE_ECDSA` suites, and the 1.2 engine signs the
/// `ServerKeyExchange` with `ed25519` (0x0807).
#[test]
fn auto_server_eddsa_serves_tls13_and_tls12() {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-eddsa", b"nonce", &[]);
    let ed25519 = crate::ec::Ed25519PrivateKey::generate(&mut rng);
    let cfgs = [(
        auto_server_cfg_with_key(
            &CertSigner::Ed25519(&ed25519),
            crate::tls::config::SigningKey::Ed25519(ed25519.clone()),
        ),
        SignatureScheme::ED25519,
    )];
    for (cfg, scheme) in &cfgs {
        let mut c13 = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut s13 = Connection::server(cfg).unwrap();
        drive_pair(&mut c13, &mut s13);
        assert!(c13.is_handshake_complete() && s13.is_handshake_complete());
        assert_eq!(s13.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c13.peer_signature_scheme(), Some(*scheme));

        let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
        let mut s12 = Connection::server(cfg).unwrap();
        drive_pair(&mut c12, &mut s12);
        assert!(c12.is_handshake_complete() && s12.is_handshake_complete());
        assert_eq!(s12.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        // An ECDHE_ECDSA suite (RFC 8422 §2.2), the first of the default
        // order, signed under the key's own scheme.
        let suite = c12.negotiated_cipher_suite().unwrap();
        assert_eq!(
            suite.params().sig_kind,
            Some(crate::tls::crypto::SigKind::Ecdsa)
        );
        assert_eq!(
            suite,
            crate::tls::crypto::default_suites(ProtocolVersion::TLSv1_2)[0].id
        );
        assert_eq!(c12.peer_signature_scheme(), Some(*scheme));
    }
}

/// A TLS 1.3 server using `SigningKey::External` completes the handshake
/// when the caller fulfils the `signature_request` out-of-band (here with
/// an in-process ECDSA key standing in for an HSM). Completion implies the
/// client verified the externally-produced CertificateVerify, so the
/// suspend/resume produces a wire-valid signature.
#[test]
fn server_external_signing_round_trips() {
    const ECDSA_SECP256R1_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (key, leaf) = ecdsa_p256_identity();

    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![leaf],
            crate::tls::config::SigningKey::External {
                schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
            },
        )
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("ext.example")
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut signed = false;
    for _ in 0..32 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        // Fulfil a pending external signature: sign exactly as the in-process
        // ECDSA path would (P-256 → ECDSA-SHA256, DER-encoded).
        if let Some(req) = server.signature_request() {
            assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
            let sig = key.sign::<Sha256>(&req.message).unwrap().to_der();
            server.provide_signature(sig).unwrap();
            signed = true;
        }
        loop {
            let out = server.pop().unwrap();
            if out.is_empty() {
                break;
            }
            client.feed(&out).unwrap();
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(
        signed,
        "the server must have requested an external signature"
    );
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "external-signed TLS 1.3 handshake must complete and verify"
    );
}

/// If the client offers no signature scheme the external key advertises,
/// the server aborts the handshake (handshake_failure) rather than stalling.
#[test]
fn server_external_signing_rejects_disjoint_schemes() {
    // The server has a valid P-256 scheme but the client only offers Ed25519.
    const UNOFFERED: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (_key, leaf) = ecdsa_p256_identity();
    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![leaf],
            crate::tls::config::SigningKey::External {
                schemes: alloc::vec![UNOFFERED],
            },
        )
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .signature_policy(
            crate::signature_registry::SignaturePolicy::empty()
                .permit(crate::signature_registry::AlgorithmId::Ed25519),
        )
        .verify_certificates(false)
        .server_name("ext.example")
        .build()
        .unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    let ch = client.pop().unwrap();
    // The server rejects the ClientHello: no scheme its key can produce was
    // offered. It must error, not suspend awaiting a signature.
    let res = server.feed(&ch);
    assert!(
        res.is_err(),
        "disjoint signature schemes must fail the handshake"
    );
    assert!(server.signature_request().is_none());
}

/// `Connection::drive()` brokers an in-process key through the transparent
/// `HandshakeSigner` path (via `LocalSigner`) without ever yielding `WantSigner`:
/// the same loop a device key would use also completes a normal handshake.
#[test]
fn drive_with_local_signer_completes_without_signer_step() {
    use crate::tls::signer::LocalSigner;
    use alloc::sync::Arc;

    let (key, leaf) = ecdsa_p256_identity();
    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .private_key(
            alloc::vec![leaf],
            Arc::new(LocalSigner::new(crate::tls::config::SigningKey::Ecdsa(key))),
        )
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("ext.example")
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    // Drive the server via drive(); the client via the plain loop.
    let mut saw_signer_step = false;
    for _ in 0..32 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        // Pump the server with drive() until it needs peer bytes / is done.
        loop {
            match server.drive().unwrap() {
                Step::WantWrite => {
                    let out = server.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    client.feed(&out).unwrap();
                }
                Step::WantSigner(_) => saw_signer_step = true,
                Step::WantRead | Step::Complete => break,
            }
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(
        !saw_signer_step,
        "an in-process LocalSigner must never yield WantSigner"
    );
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

#[test]
fn local_signer_rejects_wrong_schemes_and_uses_supplied_entropy() {
    use crate::rng::RngError;
    use crate::tls::{HandshakeSigner, LocalSigner, SigningKey};
    struct Unavailable;
    impl EntropySource for Unavailable {
        fn fill(&self, _: &mut [u8]) {
            panic!("unexpected infallible entropy draw")
        }
        fn try_fill(&self, _: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Unavailable)
        }
    }
    let ec = LocalSigner::new(SigningKey::Ecdsa(ecdsa_p256_identity().0));
    let ed = LocalSigner::new(SigningKey::Ed25519(
        crate::ec::Ed25519PrivateKey::from_bytes([1; 32]),
    ));
    let rsa = LocalSigner::new(SigningKey::Rsa(
        crate::rsa::BoxedRsaPrivateKey::from_pkcs1_der(
            &crate::test_util::rsa_test_key_a().to_pkcs1_der(),
        )
        .unwrap(),
    ));
    for (signer, scheme) in [
        (&ec, 0x0503),
        (&ec, 0x0807),
        (&ed, 0x0403),
        (&rsa, 0x0401),
        (&rsa, 0xffff),
    ] {
        assert_eq!(
            signer
                .start_sign(SignatureScheme(scheme), b"message", &Unavailable)
                .err(),
            Some(Error::UnsupportedSignatureScheme(scheme))
        );
    }
    assert_eq!(
        rsa.start_sign(SignatureScheme(0x0806), b"message", &Unavailable)
            .err(),
        Some(Error::Entropy(RngError::Unavailable))
    );
}

/// A device-backed `HandshakeSigner` whose `SignOp` returns `Pending` once
/// (exposing a real, readable fd) before producing the signature drives a
/// full handshake through `drive()` - exercising the `WantSigner` path and
/// `Readiness::wait()`. The "device" is an in-process ECDSA key behind a
/// `UnixStream` whose peer end is pre-armed so `wait()` returns at once.
#[cfg(unix)]
#[test]
fn drive_with_device_signer_round_trips() {
    use crate::tls::signer::{HandshakeSigner, Readiness, SignOp, SignProgress};
    use alloc::sync::Arc;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::net::UnixStream;

    const ECDSA_SECP256R1_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;

    struct DeviceKey {
        key: BoxedEcdsaPrivateKey,
    }
    struct DeviceOp {
        key: BoxedEcdsaPrivateKey,
        message: Vec<u8>,
        // `near` is the fd we expose; `_far` keeps the peer end (and its
        // pre-written byte) alive so `near` stays readable.
        near: Readiness,
        _far: UnixStream,
        polled: bool,
    }
    impl HandshakeSigner for DeviceKey {
        fn schemes(&self) -> Vec<SignatureScheme> {
            alloc::vec![ECDSA_SECP256R1_SHA256]
        }
        #[expect(
            clippy::unwrap_in_result,
            reason = "A failing local socket pair indicates a fixture failure rather than a signature verdict"
        )]
        fn start_sign(
            &self,
            _scheme: SignatureScheme,
            message: &[u8],
            _entropy: &dyn EntropySource,
        ) -> Result<Box<dyn SignOp>, Error> {
            use std::io::Write;
            let (near, mut far) = UnixStream::pair().unwrap();
            // Pre-arm: a byte already waiting makes `near` readable, so the
            // test's wait() returns immediately (no real device latency).
            far.write_all(b"x").unwrap();
            Ok(Box::new(DeviceOp {
                key: self.key.clone(),
                message: message.to_vec(),
                near: Readiness::new(near.into()),
                _far: far,
                polled: false,
            }))
        }
    }
    impl SignOp for DeviceOp {
        #[expect(
            clippy::unwrap_in_result,
            reason = "Failure of the fixture signer to produce a signature must fail the test"
        )]
        fn resume(&mut self) -> Result<SignProgress, Error> {
            if !self.polled {
                // First step: not ready yet - make the caller wait.
                self.polled = true;
                return Ok(SignProgress::Pending);
            }
            let sig = self.key.sign::<Sha256>(&self.message).unwrap().to_der();
            Ok(SignProgress::Done(sig))
        }
        fn readiness(&self) -> Option<Readiness> {
            Some(self.near.clone())
        }
    }

    let (key, leaf) = ecdsa_p256_identity();
    // Retain a reactor token past the lifetime of the device operation.
    let device = DeviceKey { key: key.clone() };
    let op = device
        .start_sign(ECDSA_SECP256R1_SHA256, b"test", &crate::rng::OsRng)
        .unwrap();
    let token = op.readiness().unwrap();
    drop(op);
    let mut byte = [0];
    let mut socket = UnixStream::from(token.as_fd().try_clone_to_owned().unwrap());
    std::io::Read::read_exact(&mut socket, &mut byte).unwrap();
    assert_eq!(&byte, b"x");
    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .private_key(alloc::vec![leaf], Arc::new(DeviceKey { key }))
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("ext.example")
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut waited = false;
    for _ in 0..32 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        loop {
            match server.drive().unwrap() {
                Step::WantWrite => {
                    let out = server.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    client.feed(&out).unwrap();
                }
                Step::WantSigner(r) => {
                    if let Some(r) = r {
                        // Exercise the async-facing seam too: the std fd
                        // traits must yield the same valid descriptor an
                        // `AsyncFd`/`SourceFd` would register.
                        assert!(r.as_raw_fd() >= 0);
                        assert_eq!(r.as_fd().as_raw_fd(), r.as_raw_fd());
                        // Then the sync path: block until readable.
                        r.wait().unwrap();
                        waited = true;
                    }
                }
                Step::WantRead | Step::Complete => break,
            }
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(waited, "the device SignOp must have suspended on its fd");
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "device-signed handshake must complete and verify"
    );
}
