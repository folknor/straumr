use super::*;
use alloc::boxed::Box;

#[test]
fn tls12_group_policy_covers_exchange_and_signing_curve() {
    use crate::tls::NamedGroup::{Secp256r1, Secp384r1, X25519};
    let accepting = |group| {
        let server = tls12_server_cfg().to_builder();
        let server = server.policy(|p| p.with_groups(&[group])).build().unwrap();
        Connection::server(&server)
    };
    let offering = |groups: &[NamedGroup]| {
        let client = tls12_client_cfg().to_builder();
        let client = client.policy(|p| p.with_groups(groups)).build().unwrap();
        Connection::client(&client).unwrap()
    };
    // The first leaves out the curve of the certificate, the second that of the server.
    for (offer, accept) in [(&[X25519][..], X25519), (&[X25519, Secp256r1], Secp384r1)] {
        assert_eq!(
            pair::run(&mut offering(offer), &mut accepting(accept))
                .refused_by(End::Server, AlertDescription::HandshakeFailure),
            Error::NothingInCommon(Mismatch::Group)
        );
    }
    let mut client = offering(&[X25519, Secp256r1]);
    let mut server = accepting(X25519);
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(X25519));
}

/// A version-spanning server with a P-384 leaf serves a TLS 1.3 client and a
/// 1.2-only client alike, under the key's own scheme.
#[test]
fn auto_server_p384_serves_tls13_and_tls12() {
    let key = crate::test_util::p384_key(b"tls-auto-p384");
    let cfgs = [(
        auto_server_cfg_with_key(
            &CertSigner::Ecdsa(&key),
            crate::tls::SigningKey::Ecdsa(key.clone()),
        ),
        SignatureScheme::ECDSA_SECP384R1_SHA384,
    )];
    for (cfg, scheme) in &cfgs {
        let mut c13 = Connection::client(&tls13_client_cfg()).unwrap();
        let mut s13 = Connection::server(cfg);
        drive_pair(&mut c13, &mut s13);
        assert!(c13.is_handshake_complete() && s13.is_handshake_complete());
        assert_eq!(s13.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c13.peer_signature_scheme(), Some(*scheme));

        let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
        let mut s12 = Connection::server(cfg);
        drive_pair(&mut c12, &mut s12);
        assert!(c12.is_handshake_complete() && s12.is_handshake_complete());
        assert_eq!(s12.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        // An ECDHE_ECDSA suite (RFC 8422 §2.2), the first of the default
        // order, signed under the key's own scheme.
        let suite = c12.negotiated_cipher_suite().unwrap();
        assert_eq!(
            suite.params().authentication(),
            Some(crate::signature_registry::SigKind::Ecdsa)
        );
        assert_eq!(
            suite,
            crate::tls::crypto::default_suites(crate::tls::ProtocolVersion::TLSv1_2)[0].id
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

    let server_cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(
            alloc::vec![leaf],
            crate::tls::SigningKey::External {
                schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
            },
        )
        .unwrap(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .build()
    .unwrap();
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .server_name("ext.example")
    .build()
    .unwrap();

    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut signed = false;
    // Fulfil a pending external signature: sign exactly as the in-process
    // ECDSA path would (P-256 → ECDSA-SHA256, DER-encoded).
    let drive = |server: &mut Connection| {
        if let Some(req) = server.signature_request() {
            assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
            let sig = key.sign::<Sha256>(&req.message).unwrap().to_der();
            server.provide_signature(sig).unwrap();
            signed = true;
        }
        server.drive()
    };
    let conn = &mut server;
    drive_pair(&mut client, &mut Driven { conn, drive });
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
    // The server has a valid P-256 scheme but the client only offers P-384.
    const UNOFFERED: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (_key, leaf) = ecdsa_p256_identity();
    let server_cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(
            alloc::vec![leaf],
            crate::tls::SigningKey::External {
                schemes: alloc::vec![UNOFFERED],
            },
        )
        .unwrap(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .build()
    .unwrap();
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .policy(|p| {
        p.with_signatures(
            crate::signature_registry::SignaturePolicy::empty()
                .permit(crate::signature_registry::AlgorithmId::EcdsaP384Sha384),
        )
    })
    .server_name("ext.example")
    .build()
    .unwrap();
    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    let ch = client.pop();
    // The server rejects the ClientHello: no scheme its key can produce was
    // offered. It must error, not suspend awaiting a signature.
    let res = server.feed(&ch);
    assert_eq!(res, Err(Error::NothingInCommon(Mismatch::SignatureScheme)));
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
    let server_cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::with_signer(
            alloc::vec![leaf],
            Arc::new(LocalSigner::new(crate::tls::SigningKey::Ecdsa(key)).unwrap()),
        )
        .unwrap(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .build()
    .unwrap();
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .server_name("ext.example")
    .build()
    .unwrap();

    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut saw_signer_step = false;
    let drive = |server: &mut Connection| {
        let step = server.drive();
        saw_signer_step |= matches!(step, Ok(Step::WantSigner(_)));
        step
    };
    let conn = &mut server;
    drive_pair(&mut client, &mut Driven { conn, drive });
    assert!(
        !saw_signer_step,
        "an in-process LocalSigner must never yield WantSigner"
    );
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

#[test]
fn local_signer_rejects_wrong_schemes_and_uses_supplied_entropy() {
    use crate::tls::{HandshakeSigner, LocalSigner, SigningKey};
    use straumr_crypto::rng::RngError;
    struct Unavailable;
    impl EntropySource for Unavailable {
        fn try_fill(&self, _: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
            Err(straumr_base::entropy::EntropyError::Unavailable)
        }
    }
    let manual = SigningKey::External {
        schemes: alloc::vec![SignatureScheme::numbered(0x0403)],
    };
    assert_eq!(
        LocalSigner::new(manual).err(),
        Some(crate::tls::LocalKeyRequired)
    );
    let ec = LocalSigner::new(SigningKey::Ecdsa(ecdsa_p256_identity().0)).unwrap();
    let rsa = LocalSigner::new(SigningKey::Rsa(
        straumr_crypto::rsa::RsaPrivateKey::from_pkcs1_der(
            &crate::test_util::rsa_test_key_a().to_pkcs1_der(),
        )
        .unwrap(),
    ))
    .unwrap();
    for (signer, scheme) in [(&ec, 0x0503), (&ec, 0x0807), (&rsa, 0x0401), (&rsa, 0xffff)] {
        assert_eq!(
            signer
                .start_sign(SignatureScheme::numbered(scheme), b"message", &Unavailable)
                .err()
                .and_then(|failure| core::error::Error::source(&failure)?
                    .downcast_ref::<Error>()
                    .cloned()),
            Some(Error::UnsupportedSignatureScheme(
                SignatureScheme::numbered(scheme)
            ))
        );
    }
    assert_eq!(
        rsa.start_sign(SignatureScheme::numbered(0x0806), b"message", &Unavailable)
            .err()
            .and_then(|failure| core::error::Error::source(&failure)?
                .downcast_ref::<Error>()
                .cloned()),
        Some(Error::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable
        )))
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
        key: EcdsaPrivateKey,
    }
    struct DeviceOp {
        key: EcdsaPrivateKey,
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
        ) -> Result<Box<dyn SignOp>, crate::tls::SignerFailure> {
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
        fn resume(&mut self) -> Result<SignProgress, crate::tls::SignerFailure> {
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
        .start_sign(
            ECDSA_SECP256R1_SHA256,
            b"test",
            &straumr_base::entropy::OsRng,
        )
        .unwrap();
    let token = op.readiness().unwrap();
    drop(op);
    let mut byte = [0];
    let mut socket = UnixStream::from(token.as_fd().try_clone_to_owned().unwrap());
    std::io::Read::read_exact(&mut socket, &mut byte).unwrap();
    assert_eq!(&byte, b"x");
    let server_cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::with_signer(alloc::vec![leaf], Arc::new(DeviceKey { key })).unwrap(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .build()
    .unwrap();
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .server_name("ext.example")
    .build()
    .unwrap();

    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut waited = false;
    let drive = |server: &mut Connection| {
        let step = server.drive();
        if let Ok(Step::WantSigner(Some(r))) = &step {
            // Exercise the async-facing seam too: the std fd
            // traits must yield the same valid descriptor an
            // `AsyncFd`/`SourceFd` would register.
            assert!(r.as_raw_fd() >= 0);
            assert_eq!(r.as_fd().as_raw_fd(), r.as_raw_fd());
            // Then the sync path: block until readable.
            r.wait().unwrap();
            waited = true;
        }
        step
    };
    let conn = &mut server;
    drive_pair(&mut client, &mut Driven { conn, drive });
    assert!(waited, "the device SignOp must have suspended on its fd");
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "device-signed handshake must complete and verify"
    );
}

/// One TLS 1.3 handshake per ECDSA curve that may sign one:
/// the chain signature (`ecdsa-with-SHA*`, any-curve entry) and the
/// `CertificateVerify` (strict curve/hash entry) both go through the
/// registry, so a completed handshake pins the curve <-> hash <-> scheme
/// mapping end to end for P-256 and P-384.
#[test]
fn ecdsa_server_certificates_of_both_curves() {
    for served in [p256_server(V13), p384_server(V13)] {
        run_with(
            V13,
            served,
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
    let (server_config, server_cert_der) = p384_server(V12);
    let (client_cert_der, client_key) = p384_identity(b"p384-both-ends", "audit-client");
    let (mut roots, mut server_roots) = (RootCertStore::new(), RootCertStore::new());
    roots.add_der(server_cert_der).unwrap();
    server_roots.add_der(client_cert_der.clone()).unwrap();
    let server_config =
        server_config.client_auth(ClientAuth::new(server_roots, ClientAuthMode::Required).unwrap());
    let identity = Identity::new(alloc::vec![client_cert_der], client_key).unwrap();
    let client_cfg = client_of(V12, roots).identity(identity);
    let mut client = Peer::client(client_cfg);
    let mut server = Peer::server(server_config);
    drive_pair(&mut client, &mut server);
    // Every suite offered: the first of the default order, an ECDSA one.
    let suite = client.negotiated_cipher_suite().unwrap();
    assert_eq!(
        suite,
        crate::tls::crypto::default_suites(ProtocolVersion::TLSv1_2)[0].id
    );
    assert_eq!(
        suite.params().authentication(),
        Some(crate::signature_registry::SigKind::Ecdsa)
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
        let (server_config, server_cert_der) = p256_server(V12);
        let roots = roots_of(&server_cert_der);
        let (client_cert_der, client_key) = p384_identity(b"cv-scheme-client", "cv-scheme-client");
        let server_roots = roots_of(&client_cert_der);
        let server_config = server_config
            .client_auth(ClientAuth::new(server_roots, ClientAuthMode::Required).unwrap());
        let cc = Identity::new(alloc::vec![client_cert_der], client_key).unwrap();
        let client_cfg = client_of(V12, roots).identity(cc);
        let mut client = Peer::client(client_cfg);
        let mut server = Peer::server(server_config);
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
    use crate::signature_registry::{AlgorithmId as Id, SignaturePolicy};
    for (offer, expected) in [
        (&[Id::Pkcs1Sha256, Id::Pkcs1Sha384][..], 0x0401),
        (&[Id::Pkcs1Sha256, Id::PssRsaeSha256], 0x0804),
    ] {
        let offer = offer.iter().copied();
        let policy = offer.fold(SignaturePolicy::empty(), SignaturePolicy::permit);
        let (mut client, mut server) =
            connected_with(V12, |c| c.policy(|p| p.with_signatures(policy)), |s| s);
        let scheme = SignatureScheme::numbered(expected);
        assert_eq!(client.peer_signature_scheme(), Some(scheme));
        exchange(&mut client, &mut server);
    }

    // RSA suites and no scheme for them, which no policy comes to.
    let (mut client, mut server) = ends(V12);
    let hello = rewrite_hello(&client.pop(), |hello| {
        let schemes = alloc::vec![0, 4, 4, 3, 8, 7];
        *extension(hello, ExtensionType::SIGNATURE_ALGORITHMS) = schemes;
    });
    assert_eq!(
        server.feed(&hello),
        Err(Error::NothingInCommon(Mismatch::SignatureScheme))
    );
    assert_eq!(server.pop(), [21, 3, 3, 0, 2, 2, 40]);
}

/// The vector that the signature is in belongs to the message, and one that is cut off or
/// followed by something is a `decode_error`. What is in it belongs to the signature: an
/// empty one was read, and is not the peer's.
#[test]
fn tls12_tells_a_broken_message_from_a_broken_signature() {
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
            let (server_config, server_cert_der) = p256_server(V12);
            let (client_cert_der, client_key) = p384_identity(b"vectors", "audit-client");
            let (mut roots, mut server_roots) = (RootCertStore::new(), RootCertStore::new());
            roots.add_der(server_cert_der).unwrap();
            server_roots.add_der(client_cert_der.clone()).unwrap();
            let server_config = server_config
                .client_auth(ClientAuth::new(server_roots, ClientAuthMode::Required).unwrap());
            let identity = Identity::new(alloc::vec![client_cert_der], client_key).unwrap();
            let client_config = client_of(V12, roots).identity(identity);
            let mut client = Peer::client(client_config);
            let mut server = Peer::server(server_config);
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
    let (server, _) = p384_server(V12);
    let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let policy = {
        use crate::signature_registry::{AlgorithmId as Id, SignaturePolicy};
        let policy = SignaturePolicy::empty().permit(Id::EcdsaP256Sha256);
        policy.permit(Id::EcdsaP384Sha256)
    };
    // The certificate is signed with SHA-384, which such a client would not take.
    let client = credulous(V12).policy(|p| p.with_signatures(policy));
    let mut client = Peer::client(client);
    let mut server = Peer::server(server);
    let hello = client.pop();
    assert_eq!(
        ext::find(
            &client_hello(&hello).extensions,
            ExtensionType::SIGNATURE_ALGORITHMS
        ),
        Some(&[0, 2, 4, 3][..])
    );
    server.feed(&hello).unwrap();
    pair::run(&mut client, &mut server).completed();
    assert_eq!(client.peer_signature_scheme(), Some(scheme));
}
