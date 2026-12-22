use super::*;
use crate::tls::refusal::expect::*;

/// RFC 7250 through the public `Config`: a client that pins the server's
/// raw public key with `verify_certificates(false)` and is capped at
/// TLS 1.2 authenticates the server over TLS 1.2 exactly as it would
/// over 1.3 - a bare SPKI in the `Certificate`, checked against the pin
/// - and a wrong pin is refused instead of silently accepted.
#[test]
fn pinned_raw_public_key_authenticates_over_tls12() {
    let (server_cfg, spki) = rpk_auto_server_cfg();
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, spki.clone())).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    try_drive_pair(&mut client, &mut server).unwrap();
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(
        client.peer_certificates().unwrap().as_slice(),
        core::slice::from_ref(&spki)
    );
    for peer in [&client, &server] {
        assert_eq!(
            peer.negotiated_server_cert_type(),
            crate::tls::CertType::RawPublicKey
        );
        assert_eq!(
            peer.negotiated_client_cert_type(),
            crate::tls::CertType::X509
        );
    }

    let mut wrong = spki;
    let last = wrong.len() - 1;
    wrong[last] ^= 0x01;
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, wrong)).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    assert_eq!(
        why(try_drive_pair(&mut client, &mut server)),
        Fault::at(Reason::KeyNotPinned, 0)
    );
    assert!(!client.is_handshake_complete());
}

/// Refuses everything, and counts how often it was asked.
struct Refuses(core::sync::atomic::AtomicUsize);
impl crate::tls::CertificateVerifier for Refuses {
    fn verify(
        &self,
        _: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Err(AlertDescription::AccessDenied.into())
    }
}

/// A certificate verifier is asked about certificates and never about a raw
/// key: under one configuration a pinned key is accepted although the verifier
/// would refuse it, and the certificate the same server could send instead is
/// refused. Both versions, a version-spanning client that lands on 1.2, and a
/// server that staples an OCSP response, a message of its own on TLS 1.2.
#[test]
fn the_certificate_verifier_judges_certificates_and_never_raw_keys() {
    use crate::tls::{CertType, CertTypePreference};
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    let (server_cfg, spki) = rpk_auto_server_cfg();
    for (client_max, server_max) in [(TLSv1_2, TLSv1_3), (TLSv1_3, TLSv1_2), (TLSv1_3, TLSv1_3)] {
        for staple in [false, true] {
            for raw in [true, false] {
                let refuses = Arc::new(Refuses(Default::default()));
                let mut config = pinned_client_cfg(client_max, spki.clone());
                config.edit(|config| {
                    config.server_cert_type_preference =
                        CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
                    config.certificate_verifier = Some(Arc::<Refuses>::clone(&refuses));
                });
                let mut server_cfg = server_cfg.clone();
                server_cfg.edit(|config| {
                    config.max_version = server_max;
                    config.stapled_ocsp_response = staple.then(|| alloc::vec![0x30, 0x00]);
                    if !raw {
                        config.raw_public_key_spki = None;
                    }
                });
                let mut client = Connection::client(&config).unwrap();
                let mut server = Connection::server(&server_cfg).unwrap();
                let outcome = try_drive_pair(&mut client, &mut server);
                let calls = refuses.0.load(core::sync::atomic::Ordering::Relaxed);
                let case = (client_max, server_max, staple, raw);
                if raw {
                    assert_eq!((outcome, calls), (Ok(()), 0), "{case:?}");
                } else {
                    let refused = by_alert(AlertDescription::AccessDenied);
                    assert_eq!((outcome, calls), (Err(refused), 1), "{case:?}");
                }
                assert_eq!(client.is_handshake_complete(), raw, "{case:?}");
            }
        }
    }
}

/// A client that offers to accept a raw key must say which. Neither turning
/// certificate verification off nor installing a verifier stands in for that.
/// Its own raw identity needs no such key.
#[test]
fn a_client_offering_raw_public_keys_needs_a_pin() {
    use crate::tls::{CertType, CertTypePreference};
    let offers = [
        CertTypePreference::new(&[CertType::RawPublicKey]),
        CertTypePreference::new(&[CertType::X509, CertType::RawPublicKey]),
    ];
    for max in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        for offer in &offers {
            for checked in [true, false] {
                for verifier in [true, false] {
                    let mut builder = Config::builder()
                        .os_rng()
                        .versions(ProtocolVersion::TLSv1_2, max)
                        .server_name("tls.example")
                        .verify_certificates(checked)
                        .server_cert_type_preference(offer.clone());
                    if verifier {
                        builder =
                            builder.certificate_verifier(Arc::new(Refuses(Default::default())));
                    }
                    let config = builder.build().unwrap();
                    assert!(matches!(
                        Connection::client(&config),
                        Err(Error::Config(ConfigError::MissingRawPublicKeyPin))
                    ));
                }
            }
            let own = Config::builder()
                .os_rng()
                .versions(ProtocolVersion::TLSv1_2, max)
                .server_name("tls.example")
                .client_cert_type_preference(offer.clone())
                .build()
                .unwrap();
            assert!(Connection::client(&own).is_ok());
        }
    }
}

/// A raw-key pin disables both offering and saving client tickets, even
/// when the connection uses X.509. Resumption skips the server's credentials.
#[test]
fn raw_key_pins_preclude_client_tickets() {
    use crate::tls::{CertType, CertTypePreference, RootCertStore};

    let (server, pin) = rpk_auto_server_cfg();
    let server = server.to_builder().ticket_key([0x5a; 32]).build().unwrap();
    let identity = server.identity.as_ref().unwrap();
    let chain = identity.cert_chain.as_ref().unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(chain.leaf().to_vec()).unwrap();
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let connect = |config: &Config| {
            let mut client = Connection::client(config).unwrap();
            drive_pair(&mut client, &mut Connection::server(&server).unwrap());
            client
        };
        let base = Config::builder()
            .os_rng()
            .versions(version, version)
            .server_name("tls.example")
            .verification_time(Time::utc(2026, 1, 1, 0, 0, 0))
            .roots(roots.clone())
            .build()
            .unwrap();
        let ticket = connect(&base).take_session().unwrap();
        let primed = base
            .to_builder()
            .resumption_session(ticket)
            .build()
            .unwrap();
        assert!(connect(&primed).resumed());

        for kind in [CertType::X509, CertType::RawPublicKey] {
            let pinned = primed
                .to_builder()
                .add_expected_raw_public_key(pin.clone())
                .server_cert_type_preference(CertTypePreference::new(&[kind]))
                .build()
                .unwrap();
            let mut client = connect(&pinned);
            assert!(!client.resumed(), "{version:?} {kind:?}");
            assert_eq!(client.negotiated_server_cert_type(), kind);
            assert!(client.take_session().is_none(), "{version:?} {kind:?}");
        }
    }
}

/// The same pinned client, allowed up to TLS 1.3, still negotiates 1.3
/// with the same server - wiring RFC 7250 into the 1.2 engine changed
/// nothing about version selection or the 1.3 raw-key path.
#[test]
fn pinned_raw_public_key_still_negotiates_tls13_when_available() {
    let (server_cfg, spki) = rpk_auto_server_cfg();
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_3, spki.clone())).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    try_drive_pair(&mut client, &mut server).unwrap();
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client.peer_certificates().unwrap().as_slice(),
        core::slice::from_ref(&spki)
    );
    for peer in [&client, &server] {
        assert_eq!(
            peer.negotiated_server_cert_type(),
            crate::tls::CertType::RawPublicKey
        );
        assert_eq!(
            peer.negotiated_client_cert_type(),
            crate::tls::CertType::X509
        );
    }
}

/// A server names a type for the client's certificate only if it asks for one
/// (RFC 7250 section 4.2), so not under a PSK either, and it refuses a client
/// for want of a common type only over a certificate that will be sent.
#[test]
fn a_certificate_type_matters_only_for_a_certificate_that_is_sent() {
    use crate::tls::{CertType, CertTypePreference, ClientAuth, ExternalPsk, RootCertStore};
    use CertType::{RawPublicKey, X509};
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    let both = CertTypePreference::new(&[RawPublicKey, X509]);
    let raw = CertTypePreference::new(&[RawPublicKey]);
    let x509 = CertTypePreference::new(&[X509]);
    let (server_cfg, spki) = rpk_auto_server_cfg();
    let psk = || ExternalPsk::new(b"types".to_vec(), alloc::vec![7; 32]).unwrap();
    // Whether the server asks, whether a PSK authenticates, what the server
    // takes and the client offers, and the type both ends then go by. X.509
    // for a client that did not offer it shows that the server said nothing:
    // the client would refuse such an answer.
    for (version, asks, with_psk, takes, offer, named) in [
        (TLSv1_2, false, false, &both, &both, Ok(X509)),
        (TLSv1_3, false, false, &both, &both, Ok(X509)),
        (TLSv1_2, true, false, &both, &both, Ok(RawPublicKey)),
        (TLSv1_3, true, false, &both, &both, Ok(RawPublicKey)),
        (TLSv1_3, true, true, &both, &both, Ok(X509)),
        (TLSv1_2, false, false, &both, &raw, Ok(X509)),
        (TLSv1_3, false, false, &both, &raw, Ok(X509)),
        (TLSv1_3, true, true, &both, &raw, Ok(X509)),
        (TLSv1_2, false, false, &x509, &raw, Ok(X509)),
        (TLSv1_3, false, false, &x509, &raw, Ok(X509)),
        (TLSv1_3, true, true, &x509, &raw, Ok(X509)),
        (
            TLSv1_2,
            true,
            false,
            &x509,
            &raw,
            Err(Error::NoCommonCertificateType),
        ),
        (
            TLSv1_3,
            true,
            false,
            &x509,
            &raw,
            Err(Error::NoCommonCertificateType),
        ),
    ] {
        let case = (version, asks, with_psk, takes, offer);
        let mut server = server_cfg
            .to_builder()
            .versions(version, version)
            .client_cert_type_preference(takes.clone())
            .add_expected_client_raw_public_key(spki.clone());
        let mut client = Config::builder()
            .os_rng()
            .versions(version, version)
            .server_name("tls.example")
            .verify_certificates(false)
            .client_cert_type_preference(offer.clone());
        if asks {
            server = server.client_auth(ClientAuth::new(RootCertStore::new(), false));
        }
        if with_psk {
            server = server.external_psk(psk());
            client = client.external_psk(psk());
        }
        let mut client = Connection::client(&client.build().unwrap()).unwrap();
        let mut server = Connection::server(&server.build().unwrap()).unwrap();
        let outcome = try_drive_pair(&mut client, &mut server);
        match named {
            Ok(named) => {
                assert_eq!(outcome, Ok(()), "{case:?}");
                assert_eq!(client.psk_key_exchange_mode().is_some(), with_psk);
                for end in [&client, &server] {
                    assert_eq!(end.negotiated_client_cert_type(), named, "{case:?}");
                }
            }
            Err(refusal) => assert_eq!(outcome, Err(refusal), "{case:?}"),
        }
    }

    // The same for the server's own certificate, of which a PSK handshake has
    // none. A type both have is still named there: some clients insist on it.
    for (offer, named) in [(&raw, X509), (&both, RawPublicKey)] {
        let mut server = server_cfg.to_builder().external_psk(psk());
        if named == X509 {
            server = server.server_cert_type_preference(x509.clone());
        }
        let client = Config::builder()
            .os_rng()
            .versions(TLSv1_3, TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .server_cert_type_preference(offer.clone())
            .add_expected_raw_public_key(spki.clone())
            .external_psk(psk())
            .build()
            .unwrap();
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server.build().unwrap()).unwrap();
        assert_eq!(try_drive_pair(&mut client, &mut server), Ok(()));
        assert!(client.external_psk_identity().is_some());
        assert_eq!(client.negotiated_server_cert_type(), named);
    }
}
