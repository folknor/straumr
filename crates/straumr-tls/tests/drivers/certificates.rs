use super::*;
#[test]
fn reject_bad_name_and_dates() {
    use straumr_pki::{CertificateReason, x509::Time};
    // Both endpoints are valid. Each side of the interval has its own refusal.
    for (name, seconds, reason) in [
        ("other.example", VALID_FROM, CertificateReason::NameMismatch),
        (
            "other.example",
            VALID_UNTIL,
            CertificateReason::NameMismatch,
        ),
        (
            "localhost",
            VALID_FROM.checked_sub(1).unwrap(),
            CertificateReason::NotYetValid,
        ),
        ("localhost", EXPIRED, CertificateReason::Expired),
    ] {
        let (cfg, roots) = local();
        let mut server = Connection::server(&cfg);
        let trust = RootTrust::new(roots)
            .unwrap()
            .verification_time(Time::from_unix(seconds));
        let mut client = Connection::client(
            &ClientConfig::builder(ClientPolicy::public(), trust)
                .server_name(name)
                .build()
                .unwrap(),
        )
        .unwrap();
        server.feed(&client.pop()).unwrap();
        let e = client.feed(&server.pop()).unwrap_err();
        assert_eq!(
            e.certificate().unwrap().reason(),
            &reason,
            "{name} at {seconds:?}"
        );
    }
}
/// Each reason for a refusal has its own name, and the alert RFC 8446 section
/// 6.2 has for it.
#[test]
fn tell_certificate_failures_apart() {
    use straumr_base::entropy::OsRng;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    use straumr_pki::{
        CertificatePolicy, CertificateReason, ReferenceName,
        x509::{CertSigner, DistinguishedName, Time},
    };
    use straumr_tls::tls::{AlertDescription, Error, SigningKey};
    let validity = straumr_test_tls::validity();
    let ca_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let ca_name = DistinguishedName::common_name("test CA");
    let ca_signer = CertSigner::Ecdsa(&ca_key);
    let ca = Issuer::self_signed(
        ca_signer,
        Profile::new(
            &ca_name,
            &ca_signer.public_key(),
            &validity,
            1,
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
        ),
    )
    .unwrap();
    let mut ca_roots = RootCertStore::new();
    ca_roots.add_der(ca.to_der()).unwrap();
    let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let signer = CertSigner::Ecdsa(&key);
    let localhost = DistinguishedName::common_name("localhost");
    let issued = Issuer::from_certificate(&ca, ca_signer)
        .unwrap()
        .issue(
            Profile::new(
                &localhost,
                &signer.public_key(),
                &validity,
                2,
                straumr_pki::x509::DeclaredRole::EndEntity,
            )
            .with_names(&straumr_pki::x509::GeneralName::hosts(["localhost"]).unwrap())
            .unwrap(),
        )
        .unwrap();
    let own = Issuer::self_signed(
        signer,
        Profile::new(
            &localhost,
            &signer.public_key(),
            &validity,
            3,
            straumr_pki::x509::DeclaredRole::EndEntity,
        )
        .with_names(&straumr_pki::x509::GeneralName::hosts(["localhost"]).unwrap())
        .unwrap(),
    )
    .unwrap();
    // Trusts another certificate of the same name.
    let (_, _, _, namesake) = straumr_test_tls::identity(straumr_test_tls::KeyKind::Ec(
        straumr_crypto::ec::CurveId::P256,
    ));
    let stranger = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let stranger = Issuer::self_signed(
        CertSigner::Ecdsa(&stranger),
        Profile::new(
            &DistinguishedName::common_name("another CA"),
            &CertSigner::Ecdsa(&stranger).public_key(),
            &validity,
            1,
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
        ),
    )
    .unwrap();
    let mut elsewhere = RootCertStore::new();
    elsewhere.add_der(stranger.to_der()).unwrap();
    let unknown = AlertDescription::UnknownCa;
    for version in [TLSv1_2, TLSv1_3] {
        for (cert, roots, name, seconds, reason, alert) in [
            (
                &issued,
                ca_roots.clone(),
                "other.example",
                VALID_FROM,
                CertificateReason::NameMismatch,
                AlertDescription::BadCertificate,
            ),
            (
                &issued,
                ca_roots.clone(),
                "localhost",
                EXPIRED,
                CertificateReason::Expired,
                AlertDescription::CertificateExpired,
            ),
            (
                &issued,
                elsewhere.clone(),
                "localhost",
                VALID_FROM,
                CertificateReason::UnknownIssuer,
                unknown,
            ),
            (
                &own,
                elsewhere.clone(),
                "localhost",
                VALID_FROM,
                CertificateReason::SelfSigned,
                unknown,
            ),
            (
                &own,
                namesake.clone(),
                "localhost",
                VALID_FROM,
                CertificateReason::SelfSigned,
                unknown,
            ),
        ] {
            let server = ServerConfig::builder(
                ServerPolicy::public(),
                Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key.clone()))
                    .unwrap(),
            )
            .build()
            .unwrap();
            let time = Time::from_unix(seconds);
            let alone = CertificatePolicy::new(roots.clone())
                .verify_server_chain(
                    &[cert.to_der().to_vec()],
                    &ReferenceName::parse(name).unwrap(),
                    &time,
                )
                .unwrap_err();
            let client = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                RootTrust::new(roots).unwrap().verification_time(time),
            )
            .server_name(name)
            .build()
            .unwrap();
            let mut server = Connection::server(&server);
            let mut client = Connection::client(&client).unwrap();
            server.feed(&client.pop()).unwrap();
            let got = client.feed(&server.pop()).unwrap_err();
            assert_eq!(got, Error::from(alone));
            let refusal = got.certificate().unwrap();
            assert_eq!(refusal.reason(), &reason);
            assert_eq!(refusal.position().map(|i| i.0), Some(0));
            assert_eq!(refusal.alert(), alert);
            assert_eq!(
                server.feed(&client.pop()).unwrap_err(),
                Error::AlertReceived(alert),
                "{reason:?}"
            );
        }
    }
}

/// A platform verifier may answer with an alert only. The wrong name and the
/// self-signed certificate are still told apart.
#[test]
fn tell_platform_failures_apart() {
    use std::sync::Arc;
    use straumr_pki::CertificateReason;
    use straumr_tls::tls::{
        AlertDescription, CertificateVerifier, PeerCertificates, VerifierError,
    };
    struct Unknown;
    impl CertificateVerifier for Unknown {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            Err(AlertDescription::UnknownCa.into())
        }
    }
    for version in [TLSv1_2, TLSv1_3] {
        for (name, reason) in [
            ("other.example", CertificateReason::NameMismatch),
            ("localhost", CertificateReason::SelfSigned),
        ] {
            let (cfg, _) = local();
            let client = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                Trust::platform_verifier(Arc::new(Unknown)),
            )
            .server_name(name)
            .build()
            .unwrap();
            let mut server = Connection::server(&cfg);
            let mut client = Connection::client(&client).unwrap();
            server.feed(&client.pop()).unwrap();
            let error = client.feed(&server.pop()).unwrap_err();
            let refusal = error.certificate().unwrap();
            assert_eq!(
                (refusal.reason(), refusal.position().map(|i| i.0)),
                (&reason, Some(0))
            );
        }
    }
}
