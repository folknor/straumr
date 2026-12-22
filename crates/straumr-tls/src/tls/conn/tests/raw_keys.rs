use super::*;
use crate::tls::refusal::expect::*;

/// RFC 7250 server-side raw public key: the server advertises an SPKI
/// directly in its `Certificate` message and the client accepts it via
/// an SPKI allowlist (no PKI). The handshake completes and application
/// data round-trips, demonstrating that the negotiation, echo, send,
/// and verify paths all line up.
#[test]
fn server_raw_public_key_loopback() {
    use crate::tls::{CertType, CertTypePreference};
    use crate::x509::AnyPublicKey;

    // Generate an Ed25519 server identity. The SPKI is the public key
    // wrapped in a PKIX SubjectPublicKeyInfo (RFC 8410); that's the
    // exact byte string the server will hand back as its
    // CertificateEntry body when RawPublicKey is negotiated.
    let mut keygen_rng = HmacDrbg::<Sha256>::new(b"rpk-server-key", b"nonce", &[]);
    let key = Ed25519PrivateKey::generate(&mut keygen_rng);
    let spki = AnyPublicKey::Ed25519(key.public_key()).to_spki_der();

    let server_config = ServerConfig::with_ed25519(alloc::vec::Vec::new(), key)
        .configure(|opts| opts.raw_public_key_spki = Some(spki.clone()))
        .configure(|opts| {
            opts.server_cert_type_preference =
                CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
        });

    let mut crng = HmacDrbg::<Sha256>::new(b"rpk-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"rpk-server", b"nonce", &[]);

    // The client offers RawPublicKey ahead of X.509 and pins the
    // server's SPKI on an allowlist. `RootCertStore` stays empty -
    // there's no PKI to consult when RPK is in use.
    let client_cfg = client_config(RootCertStore::new())
        .configure(|opts| {
            opts.server_cert_type_preference =
                CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
        })
        .configure(|opts| opts.expected_raw_public_keys.push(spki.clone()));
    let mut client = ClientConnection::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(
        !client.is_handshaking(),
        "client did not finish RPK handshake"
    );
    assert!(
        !server.is_handshaking(),
        "server did not finish RPK handshake"
    );

    // App data round-trips both ways under the RPK-authenticated
    // session.
    client.send_application_data(b"ping rpk").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"ping rpk");

    server.send_application_data(b"pong rpk").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"pong rpk");
}

/// RFC 7250 client-side raw public key (mTLS): the server requests a
/// client certificate and accepts `RawPublicKey`; the client presents a
/// bare SPKI (no X.509 chain) and signs `CertificateVerify` with the
/// matching key. The handshake completes, the server recovers the SPKI as
/// the peer identity, and application data round-trips - exercising the
/// client send path that previously only emitted X.509.
#[test]
fn client_raw_public_key_mtls_loopback() {
    use crate::tls::RootCertStore;
    use crate::tls::opts::EngineIdentity;
    use crate::tls::{CertType, CertTypePreference};
    use crate::x509::AnyPublicKey;

    // Normal X.509 server identity; the client trusts it via roots.
    let (server_config, server_cert_der) = rsa_server();

    // Client RPK identity: a bare Ed25519 key and its SPKI.
    let mut ckeygen = HmacDrbg::<Sha256>::new(b"client-rpk-key", b"nonce", &[]);
    let client_key = Ed25519PrivateKey::generate(&mut ckeygen);
    let client_spki = AnyPublicKey::Ed25519(client_key.public_key()).to_spki_der();

    // Server: require client auth and accept RawPublicKey. RPK skips PKI,
    // so the client-auth root store is unused - pass an empty one; the
    // client's raw key is authenticated against the SPKI allowlist
    // instead (without one the server refuses to negotiate RPK at all).
    let server_config = server_config
        .configure(|opts| {
            opts.client_auth = Some(crate::tls::ClientAuth::new(RootCertStore::new(), true));
        })
        .configure(|opts| {
            opts.client_cert_type_preference =
                CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
        })
        .configure(|opts| {
            opts.expected_client_raw_public_keys
                .push(client_spki.clone());
        });

    // Client: trust the server cert; present RPK (no X.509 chain sent).
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    let cc = EngineIdentity::with_ed25519(alloc::vec::Vec::new(), client_key);
    let client_cfg = client_config(roots)
        .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)))
        .configure(|opts| {
            opts.client_cert_type_preference =
                CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
        })
        .configure(|opts| opts.raw_public_key_spki = Some(client_spki.clone()));

    let mut crng = HmacDrbg::<Sha256>::new(b"crpk-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"crpk-server", b"nonce", &[]);
    let mut client = ClientConnection::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(
        !client.is_handshaking() && !server.is_handshaking(),
        "client-RPK mTLS handshake did not complete"
    );
    // The server recovered exactly the client's SPKI as the leaf identity.
    assert_eq!(
        server.peer_certificates().unwrap().as_slice(),
        &[client_spki]
    );

    client.send_application_data(b"crpk-ping").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"crpk-ping");
}

/// RFC 7250 §4.4 fail-closed: a client raw public key carries no chain,
/// so the only thing that can authenticate it is the server's SPKI
/// allowlist. A client key that is not on the list must be rejected -
/// it used to satisfy `client_auth.required` outright. And with no
/// allowlist configured the server must not even negotiate
/// `client_certificate_type = RawPublicKey`.
#[test]
fn server_rejects_untrusted_client_raw_public_key() {
    use crate::tls::RootCertStore;
    use crate::tls::opts::EngineIdentity;
    use crate::tls::{CertType, CertTypePreference};
    use crate::x509::AnyPublicKey;

    // `allowlist`: what the server is configured to trust (empty = none).
    // Returns whether the handshake completed with the server having
    // authenticated the client.
    fn attempt(allowlist: Option<Vec<u8>>) -> bool {
        let (server_config, server_cert_der) = rsa_server();
        let mut ckeygen = HmacDrbg::<Sha256>::new(b"crpk-untrusted-key", b"nonce", &[]);
        let client_key = Ed25519PrivateKey::generate(&mut ckeygen);
        let client_spki = AnyPublicKey::Ed25519(client_key.public_key()).to_spki_der();

        let mut server_config = server_config
            .configure(|opts| {
                opts.client_auth = Some(crate::tls::ClientAuth::new(RootCertStore::new(), true));
            })
            .configure(|opts| {
                opts.client_cert_type_preference =
                    CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
            });
        if let Some(spki) = allowlist {
            server_config =
                server_config.configure(|opts| opts.expected_client_raw_public_keys.push(spki));
        }

        let mut roots = RootCertStore::new();
        roots.add_der(server_cert_der).unwrap();
        let cc = EngineIdentity::with_ed25519(alloc::vec::Vec::new(), client_key);
        let client_cfg = client_config(roots)
            .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)))
            .configure(|opts| {
                opts.client_cert_type_preference =
                    CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
            })
            .configure(|opts| opts.raw_public_key_spki = Some(client_spki));

        let mut crng = HmacDrbg::<Sha256>::new(b"crpk-untrusted-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"crpk-untrusted-s", b"nonce", &[]);
        let mut client = ClientConnection::new(client_cfg, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        for _ in 0..16 {
            let c = client.write_tls();
            if !c.is_empty() {
                server.read_tls(&c);
                if server.process_new_packets().is_err() {
                    return false;
                }
            }
            let s = server.write_tls();
            if !s.is_empty() {
                client.read_tls(&s);
                if client.process_new_packets().is_err() {
                    return false;
                }
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        !client.is_handshaking() && !server.is_handshaking()
    }

    // A key the server does not know: rejected.
    let mut other_rng = HmacDrbg::<Sha256>::new(b"crpk-other-key", b"nonce", &[]);
    let other_spki =
        AnyPublicKey::Ed25519(Ed25519PrivateKey::generate(&mut other_rng).public_key())
            .to_spki_der();
    assert!(
        !attempt(Some(other_spki)),
        "a client raw public key outside the allowlist must not authenticate"
    );
    // No allowlist at all: RawPublicKey must not be selected, and the
    // client has no X.509 chain to fall back to, so the handshake fails.
    assert!(
        !attempt(None),
        "RawPublicKey must not be negotiated for the client direction without an allowlist"
    );
}

/// RFC 7250 SPKI allowlist mismatch: the client offers RawPublicKey and
/// the server agrees, but the client's expected SPKI doesn't match
/// what the server actually sends. The handshake aborts at
/// `CertificateVerify` time.
#[test]
fn server_raw_public_key_allowlist_mismatch() {
    use crate::tls::{CertType, CertTypePreference};
    use crate::x509::AnyPublicKey;

    let mut keygen_rng = HmacDrbg::<Sha256>::new(b"rpk-server-key", b"nonce", &[]);
    let key = Ed25519PrivateKey::generate(&mut keygen_rng);
    let real_spki = AnyPublicKey::Ed25519(key.public_key()).to_spki_der();

    // A different key - its SPKI is what the client pins, so the
    // server's SPKI will not match the allowlist.
    let mut other_rng = HmacDrbg::<Sha256>::new(b"rpk-other-key", b"nonce", &[]);
    let other_key = Ed25519PrivateKey::generate(&mut other_rng);
    let pinned_spki = AnyPublicKey::Ed25519(other_key.public_key()).to_spki_der();
    assert_ne!(real_spki, pinned_spki);

    let server_config = ServerConfig::with_ed25519(alloc::vec::Vec::new(), key)
        .configure(|opts| opts.raw_public_key_spki = Some(real_spki))
        .configure(|opts| {
            opts.server_cert_type_preference = CertTypePreference::new(&[CertType::RawPublicKey]);
        });

    let mut crng = HmacDrbg::<Sha256>::new(b"rpk-mismatch-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"rpk-mismatch-server", b"nonce", &[]);

    let client_cfg = client_config(RootCertStore::new())
        .configure(|opts| {
            opts.server_cert_type_preference = CertTypePreference::new(&[CertType::RawPublicKey]);
        })
        .configure(|opts| opts.expected_raw_public_keys.push(pinned_spki));
    let mut client = ClientConnection::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    assert_eq!(
        why_err(drive_until_client_error(&mut client, &mut server)),
        Fault::at(Reason::KeyNotPinned, 0)
    );
}

/// When the client opts into RPK but never adds anything to the SPKI
/// allowlist, the engine refuses the key, with certificate verification on
/// or off: there is no way to establish trust over a bare key without an
/// out-of-band identity policy.
#[test]
fn server_raw_public_key_empty_allowlist_rejects() {
    use crate::tls::{CertType, CertTypePreference};
    use crate::x509::AnyPublicKey;

    for status in [
        crate::tls::config::ChainStatus::Verified,
        crate::tls::config::ChainStatus::Unchecked,
    ] {
        let mut keygen_rng = HmacDrbg::<Sha256>::new(b"rpk-server-key", b"nonce", &[]);
        let key = Ed25519PrivateKey::generate(&mut keygen_rng);
        let spki = AnyPublicKey::Ed25519(key.public_key()).to_spki_der();
        let server_config =
            ServerConfig::with_ed25519(alloc::vec::Vec::new(), key).configure(|opts| {
                opts.raw_public_key_spki = Some(spki);
                opts.server_cert_type_preference =
                    CertTypePreference::new(&[CertType::RawPublicKey]);
            });
        let mut crng = HmacDrbg::<Sha256>::new(b"rpk-empty-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk-empty-server", b"nonce", &[]);
        // No add_expected_raw_public_key - allowlist intentionally empty.
        let client_cfg = client_config(RootCertStore::new()).configure(|opts| {
            opts.server_cert_type_preference = CertTypePreference::new(&[CertType::RawPublicKey]);
            opts.chain_status = status;
        });
        let mut client = ClientConnection::new(client_cfg, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        assert_eq!(
            why_err(drive_until_client_error(&mut client, &mut server)),
            Fault::at(Reason::KeyNotPinned, 0),
            "{status:?}"
        );
    }
}

/// RFC 7250 §4.2: a server that does not implement raw public keys
/// ignores the client's `server_certificate_type` offer and sends an
/// EncryptedExtensions without it - which means X.509. A client that
/// offered *only* RawPublicKey never offered X.509, so it must abort
/// (`unsupported_certificate`) instead of assuming X.509 and trying to read
/// the server's leaf as a certificate. Loopback against a server that
/// negotiates RPK but is told to stay silent about it.
#[test]
fn client_offering_only_raw_public_key_aborts_when_server_is_silent() {
    use crate::tls::{CertType, CertTypePreference};
    use crate::x509::AnyPublicKey;

    let mut keygen_rng = HmacDrbg::<Sha256>::new(b"rpk-silent-key", b"nonce", &[]);
    let key = Ed25519PrivateKey::generate(&mut keygen_rng);
    let spki = AnyPublicKey::Ed25519(key.public_key()).to_spki_der();
    let server_config = ServerConfig::with_ed25519(alloc::vec::Vec::new(), key)
        .configure(|opts| opts.raw_public_key_spki = Some(spki.clone()))
        .configure(|opts| {
            opts.server_cert_type_preference =
                CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
        });

    let mut crng = HmacDrbg::<Sha256>::new(b"rpk-silent-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"rpk-silent-server", b"nonce", &[]);
    let client_cfg = client_config(RootCertStore::new())
        .configure(|opts| {
            opts.server_cert_type_preference = CertTypePreference::new(&[CertType::RawPublicKey]);
        })
        .configure(|opts| opts.expected_raw_public_keys.push(spki));
    let mut client = ClientConnection::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    server.suppress_server_cert_type_echo_for_test();

    // CH → server flight (SH, EE without server_certificate_type, ...).
    let ch = client.write_tls();
    server.read_tls(&ch);
    server.process_new_packets().unwrap();
    let flight = server.write_tls();
    client.read_tls(&flight);
    let err = client.process_new_packets().unwrap_err();
    assert!(
        matches!(err, crate::tls::Error::NoCommonCertificateType),
        "silent server + RPK-only offer have no type in common, got {err:?}"
    );
    // The engine is closed by the failure: never `Connected`, so no
    // application data is accepted.
    assert!(
        matches!(
            client.send_application_data(b"x"),
            Err(crate::tls::Error::InappropriateState)
        ),
        "the failed client accepts no application data"
    );
    // The server sees the fatal unsupported_certificate alert.
    let alert = client.write_tls();
    assert!(!alert.is_empty(), "the client tells the server why");
    server.read_tls(&alert);
    assert!(matches!(
        server.process_new_packets(),
        Err(crate::tls::Error::AlertReceived(
            crate::tls::AlertDescription::UnsupportedCertificate
        ))
    ));
}

/// If the client only offers RawPublicKey but the server has no SPKI
/// configured, negotiation cannot pick a usable type and the server
/// terminates with `unsupported_certificate`.
#[test]
fn server_raw_public_key_no_overlap_fails() {
    use crate::tls::{CertType, CertTypePreference};

    // Server configured with X.509 only (no raw_public_key_spki).
    let (server_config, _cert_der) = ed25519_server();
    let server_config = server_config.configure(|opts| {
        opts.server_cert_type_preference = CertTypePreference::new(&[CertType::X509]);
    });

    let mut crng = HmacDrbg::<Sha256>::new(b"rpk-noov-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"rpk-noov-server", b"nonce", &[]);

    // Client offers RPK only, so no overlap with the server's
    // accept-set.
    let client_cfg = client_config(RootCertStore::new()).configure(|opts| {
        opts.server_cert_type_preference = CertTypePreference::new(&[CertType::RawPublicKey]);
    });
    let mut client = ClientConnection::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    // The server fails the CH; the client sees the resulting alert.
    let mut last_err: Option<crate::tls::Error> = None;
    for _ in 0..16 {
        let c = client.write_tls();
        if !c.is_empty()
            && let Err(e) = {
                server.read_tls(&c);
                server.process_new_packets()
            }
        {
            last_err = Some(e);
            break;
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
    assert_eq!(last_err, Some(crate::tls::Error::NoCommonCertificateType));
}

/// RFC 7250 on TLS 1.2: the server's `Certificate` carries its bare SPKI
/// (§3 - no chain at all), the client authenticates it against its
/// allowlist with an empty trust store and verification on, the
/// `ServerKeyExchange` verifies under that key, and application data
/// round-trips both ways.
#[test]
fn tls12_server_raw_public_key_loopback() {
    use crate::tls::{CertType, CertTypePreference};
    let (server_config, spki) = rpk_server12(CertTypePreference::new(&[
        CertType::RawPublicKey,
        CertType::X509,
    ]));
    let client_cfg = client_config12(RootCertStore::new())
        .configure(|opts| {
            opts.server_cert_type_preference =
                CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
        })
        .configure(|opts| opts.expected_raw_public_keys.push(spki.clone()));
    let mut crng = HmacDrbg::<Sha256>::new(b"rpk12-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"rpk12-server", b"nonce", &[]);
    let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    try_drive_pair(&mut client, &mut server).unwrap();
    assert_eq!(
        client.peer_certificates().unwrap().as_slice(),
        core::slice::from_ref(&spki)
    );

    client.send_application_data(b"ping rpk12").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"ping rpk12");
    server.send_application_data(b"pong rpk12").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"pong rpk12");
}

/// A pinned key that does not match the server's SPKI is refused with
/// `bad_certificate` - with verification on and, since a configured pin
/// is the out-of-band authentication that mode defers to, with it off.
/// No pin at all is refused the same way in both modes: there is
/// nothing to establish trust against.
#[test]
fn tls12_wrong_pinned_raw_public_key_is_refused() {
    use crate::tls::Error;
    use crate::tls::{CertType, CertTypePreference};
    #[expect(
        clippy::unwrap_in_result,
        reason = "Fixture setup and preliminary exchanges must succeed before the handshake outcome can be compared"
    )]
    fn attempt(verify: bool, pin: Option<Vec<u8>>) -> Result<(), Error> {
        let (server_config, _spki) = rpk_server12(CertTypePreference::new(&[
            CertType::RawPublicKey,
            CertType::X509,
        ]));
        let mut client_cfg = client_config12(RootCertStore::new()).configure(|opts| {
            opts.server_cert_type_preference = CertTypePreference::new(&[CertType::RawPublicKey]);
        });
        if let Some(pin) = pin {
            client_cfg = client_cfg.configure(|opts| opts.expected_raw_public_keys.push(pin));
        }
        client_cfg.options().chain_status = if verify {
            crate::tls::config::ChainStatus::Verified
        } else {
            crate::tls::config::ChainStatus::Unchecked
        };
        let mut crng = HmacDrbg::<Sha256>::new(b"rpk12-wrong-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk12-wrong-s", b"nonce", &[]);
        let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        try_drive_pair(&mut client, &mut server)
    }
    let (_, spki) = rpk_server12(CertTypePreference::new(&[CertType::RawPublicKey]));
    let mut wrong = spki.clone();
    let last = wrong.len() - 1;
    wrong[last] ^= 0x01;
    assert_eq!(
        why(attempt(true, Some(wrong.clone()))),
        Fault::at(Reason::KeyNotPinned, 0)
    );
    assert_eq!(
        why(attempt(false, Some(wrong))),
        Fault::at(Reason::KeyNotPinned, 0)
    );
    assert_eq!(why(attempt(true, None)), Fault::at(Reason::KeyNotPinned, 0));
    assert_eq!(
        why(attempt(false, None)),
        Fault::at(Reason::KeyNotPinned, 0)
    );
    // The matching pin succeeds in either mode (control).
    attempt(true, Some(spki.clone())).unwrap();
    attempt(false, Some(spki)).unwrap();
}

/// RFC 7250 §4.4 on TLS 1.2 (mTLS): the server requires a client
/// certificate and accepts `RawPublicKey`; the client presents its bare
/// SPKI (no chain) and signs `CertificateVerify` with the matching key.
/// The raw key is authenticated only against the server's allowlist: a
/// key not on it is `bad_certificate`, and with no allowlist at all the
/// server never selects `RawPublicKey` - X.509 is assumed, the client
/// has no chain to send, and `required` refuses that.
#[test]
fn tls12_client_raw_public_key_mtls_loopback() {
    use crate::tls::Error;
    use crate::tls::opts::EngineIdentity;
    use crate::tls::{CertType, CertTypePreference};
    #[derive(Clone, Copy)]
    enum Allow {
        Client,
        Other,
        Nobody,
    }
    #[expect(
        clippy::unwrap_in_result,
        reason = "Fixture setup and preliminary exchanges must succeed before the handshake outcome can be compared"
    )]
    fn attempt(allow: Allow) -> Result<Vec<Vec<u8>>, Error> {
        let (server_config, server_der) = ecdsa_server12();
        let mut ckeygen = HmacDrbg::<Sha256>::new(b"crpk12-key", b"nonce", &[]);
        let client_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut ckeygen).unwrap();
        let client_spki = crate::x509::AnyPublicKey::Ecdsa(client_key.public_key()).to_spki_der();
        let mut server_config = server_config
            .configure(|opts| {
                opts.client_auth = Some(crate::tls::ClientAuth::new(RootCertStore::new(), true));
            })
            .configure(|opts| {
                opts.client_cert_type_preference =
                    CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
            });
        match allow {
            Allow::Client => {
                server_config = server_config.configure(|opts| {
                    opts.expected_client_raw_public_keys
                        .push(client_spki.clone());
                });
            }
            Allow::Other => {
                let mut okeygen = HmacDrbg::<Sha256>::new(b"crpk12-other", b"nonce", &[]);
                let other =
                    BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut okeygen).unwrap();
                server_config = server_config.configure(|opts| {
                    opts.expected_client_raw_public_keys
                        .push(crate::x509::AnyPublicKey::Ecdsa(other.public_key()).to_spki_der());
                });
            }
            Allow::Nobody => {}
        }
        let mut roots = RootCertStore::new();
        roots.add_der(server_der).unwrap();
        let client_cfg = client_config12(roots)
            .configure(|opts| {
                opts.identity = Some(alloc::sync::Arc::new(EngineIdentity::with_ecdsa(
                    Vec::new(),
                    client_key,
                )));
            })
            .configure(|opts| {
                opts.client_cert_type_preference =
                    CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
            })
            .configure(|opts| opts.raw_public_key_spki = Some(client_spki));
        let mut crng = HmacDrbg::<Sha256>::new(b"crpk12-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"crpk12-server", b"nonce", &[]);
        let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        try_drive_pair(&mut client, &mut server)?;
        client.send_application_data(b"crpk12").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets()?;
        assert_eq!(server.take_received_plaintext(), b"crpk12");
        Ok(server.peer_certificates().unwrap().as_slice().to_vec())
    }
    let mut ckeygen = HmacDrbg::<Sha256>::new(b"crpk12-key", b"nonce", &[]);
    let client_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut ckeygen).unwrap();
    let client_spki = crate::x509::AnyPublicKey::Ecdsa(client_key.public_key()).to_spki_der();
    assert_eq!(attempt(Allow::Client).unwrap(), alloc::vec![client_spki]);
    assert_eq!(
        why(attempt(Allow::Other)),
        Fault::at(Reason::KeyNotPinned, 0)
    );
    assert!(matches!(
        attempt(Allow::Nobody),
        Err(Error::CertificateRequired)
    ));
}

/// RFC 7250 §4.2 fail-closed on the server: a client that only accepts a
/// raw public key gets `unsupported_certificate` from a server that has none
/// to offer - whether X.509-only by configuration or willing but without
/// an SPKI - instead of an X.509 chain it would not verify. The same
/// willing-but-keyless server does complete with a client whose offer
/// also lists X.509: it selects (and echoes) X.509 and the chain is
/// verified as usual.
#[test]
fn tls12_server_without_a_raw_public_key_refuses_a_raw_key_only_client() {
    use crate::tls::Error;
    use crate::tls::{CertType, CertTypePreference};
    #[expect(
        clippy::unwrap_in_result,
        reason = "Fixture setup and preliminary exchanges must succeed before the handshake outcome can be compared"
    )]
    fn attempt(
        server_prefs: crate::tls::CertTypePreference,
        client_prefs: crate::tls::CertTypePreference,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let (server_config, der) = ecdsa_server12();
        let server_config =
            server_config.configure(|opts| opts.server_cert_type_preference = server_prefs);
        let mut roots = RootCertStore::new();
        roots.add_der(der.clone()).unwrap();
        let client_cfg = client_config12(roots)
            .configure(|opts| opts.server_cert_type_preference = client_prefs)
            .configure(|opts| opts.expected_raw_public_keys.push(alloc::vec![0x30, 0x00]));
        let mut crng = HmacDrbg::<Sha256>::new(b"rpk12-x509-c", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"rpk12-x509-s", b"nonce", &[]);
        let mut client = ClientConnection12::new(client_cfg, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        try_drive_pair(&mut client, &mut server)?;
        assert_eq!(client.peer_certificates().unwrap().as_slice(), &[der][..]);
        Ok(client.peer_certificates().unwrap().as_slice().to_vec())
    }
    let x509_only = CertTypePreference::new(&[CertType::X509]);
    let rpk_first = CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
    let rpk_only = CertTypePreference::new(&[CertType::RawPublicKey]);
    assert!(matches!(
        attempt(x509_only.clone(), rpk_only.clone()),
        Err(Error::NoCommonCertificateType)
    ));
    assert!(matches!(
        attempt(rpk_first.clone(), rpk_only),
        Err(Error::NoCommonCertificateType)
    ));
    assert_eq!(attempt(rpk_first, rpk_first_client()).unwrap().len(), 1);
    assert_eq!(attempt(x509_only, rpk_first_client()).unwrap().len(), 1);

    fn rpk_first_client() -> CertTypePreference {
        CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509])
    }
}

/// Our servers name a type for the client's certificate only if they ask for
/// one, X.509 no more than another. GnuTLS and rustls servers do it all the
/// same: a client goes on, and sends none.
#[test]
fn a_client_certificate_type_nobody_asked_for_is_harmless() {
    use crate::tls::{CertType, CertTypePreference};
    let offer = CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
    for (unasked, named) in [(false, CertType::X509), (true, CertType::RawPublicKey)] {
        let (server_config, der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(der).unwrap();
        let config = client_config(roots).configure(|opts| {
            opts.client_cert_type_preference = offer.clone();
        });
        let mut crng = HmacDrbg::<Sha256>::new(b"unasked-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::new(b"unasked-server", b"nonce", &[]);
        let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config, srng);
        server.answers_unasked = unasked;
        drive_pair(&mut client, &mut server);
        assert_eq!(server.answers_client_cert_type, unasked);
        assert_eq!(client.negotiated_client_cert_type(), named);
        assert!(!client.is_handshaking() && server.peer_certificates().is_none());

        let (server_config, der) = ecdsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(der).unwrap();
        let config = client_config12(roots).configure(|opts| {
            opts.client_cert_type_preference = offer.clone();
        });
        let srng = HmacDrbg::<Sha256>::new(b"unasked-server", b"nonce", &[]);
        let mut client = ClientConnection12::new(config, loopback(), &mut crng).unwrap();
        let mut server = ServerConnection12::new(server_config, srng);
        server.answers_unasked = unasked;
        try_drive_pair(&mut client, &mut server).unwrap();
        assert_eq!(server.answers_client_cert_type, unasked);
        assert_eq!(client.negotiated_client_cert_type, named);
        assert!(!client.is_handshaking() && server.peer_certificates().is_none());
    }
}

/// Resumption in TLS 1.2 sends no certificate, so a server that has no raw key
/// resumes the session of a client that takes nothing else. Without the
/// session it refuses it.
#[test]
fn tls12_resumption_needs_no_certificate_type_in_common() {
    use crate::tls::{CertType, CertTypePreference, Error, Secret32};
    let (_, der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"type-resume-client", b"nonce", &[]);
    let mut connect = |session: Option<super::StoredSession12>, offer: &[CertType]| {
        let mut config = client_config12(roots.clone()).configure(|opts| {
            opts.server_cert_type_preference = CertTypePreference::new(offer);
        });
        if let Some(session) = session {
            config = config.with_session(session);
        }
        let mut client = ClientConnection12::new(config, loopback(), &mut crng).unwrap();
        let config = rsa_server12().0.configure(|opts| {
            opts.ticket_key = Some(Secret32::new([0x77; 32]));
        });
        let srng = HmacDrbg::<Sha256>::new(b"type-resume-server", b"nonce", &[]);
        let mut server = ServerConnection12::new(config, srng);
        try_drive_pair(&mut client, &mut server).map(|()| client)
    };
    let session = connect(None, &[CertType::X509]).unwrap().take_session();
    assert!(session.is_some());
    let raw = [CertType::RawPublicKey];
    assert!(connect(session, &raw).unwrap().did_resume());
    assert!(matches!(
        connect(None, &raw),
        Err(Error::NoCommonCertificateType)
    ));
}

/// A P-256 server identity for the RFC 7250 tests, accepting `prefs` as
/// its `server_certificate_type` set: the config (a self-signed leaf is
/// attached so the X.509 path stays available) and the bare SPKI it
/// presents as a raw public key.
fn rpk_server12(prefs: crate::tls::CertTypePreference) -> (ServerConfig12, Vec<u8>) {
    let mut rng = HmacDrbg::<Sha256>::new(b"loopback-rpk12-key", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let spki = crate::x509::AnyPublicKey::Ecdsa(key.public_key()).to_spki_der();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["loopback.example"],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    let config = ServerConfig12::with_ecdsa(alloc::vec![der], key)
        .configure(|opts| opts.raw_public_key_spki = Some(spki.clone()))
        .configure(|opts| opts.server_cert_type_preference = prefs);
    (config, spki)
}
