use super::*;
use crate::test_dates::validity;
use crate::tls::refusal::expect::*;

/// A `LocalSigner` around an RSA key advertises both RSA-PSS families,
/// and the server engine narrows them to the one the leaf's SPKI form
/// permits (RFC 8446 §4.2.3): installed with an `id-RSASSA-PSS` leaf
/// pinned to SHA-384 the server signs `rsa_pss_pss_sha384`, with an
/// `rsaEncryption` leaf the client can select any PSS digest. It verifies the
/// CertificateVerify under the leaf key - which refuses the other
/// family - so a completed handshake pins the choice.
#[test]
fn local_signer_rsa_follows_the_leaf_spki_form() {
    use crate::tls::signer::{HandshakeSigner, LocalSigner};
    use crate::x509::{CertSigner, Certificate, DistinguishedName};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct CountingEntropy(AtomicUsize);
    impl EntropySource for CountingEntropy {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            straumr_base::entropy::OsRng.try_fill(dest)
        }
    }

    let key = crate::test_util::rsa_test_key_a();
    let boxed = key.clone();
    let name = DistinguishedName::common_name("ext.example");
    let validity = validity();
    let pss_leaf = Certificate::fixture_self_hosts(
        &CertSigner::RsaPss(&boxed, straumr_crypto::hash::HashId::Sha384),
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["ext.example"],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let rsae_leaf = Certificate::fixture_self_hosts(
        &CertSigner::Rsa(&boxed),
        &name,
        &validity,
        2,
        crate::x509::DeclaredRole::EndEntity,
        &["ext.example"],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let signer: Arc<dyn HandshakeSigner> =
        Arc::new(LocalSigner::new(crate::tls::SigningKey::Rsa(boxed)).unwrap());
    assert_eq!(
        signer.schemes(),
        [0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B].map(SignatureScheme::numbered)
    );

    use crate::signature_registry::SignaturePolicy;
    for (leaf, policy, expected) in [
        (pss_leaf, SignaturePolicy::modern(), 0x080a),
        (rsae_leaf.clone(), SignaturePolicy::modern(), 0x0804),
        (
            rsae_leaf.clone(),
            SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::PssRsaeSha384),
            0x0805,
        ),
        (
            rsae_leaf,
            SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::PssRsaeSha512),
            0x0806,
        ),
    ] {
        let entropy = Arc::new(CountingEntropy(AtomicUsize::new(0)));
        let source = Arc::clone(&entropy);
        let server_cfg = ServerConfig::builder(
            ServerPolicy::public(),
            Identity::with_signer(alloc::vec![leaf], Arc::clone(&signer)).unwrap(),
        )
        .rng(source)
        .policy(|p| p.between(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3))
        .build()
        .unwrap();
        let client_cfg = ClientConfig::builder(
            ClientPolicy::public(),
            Trust::dangerously_accept_invalid_certificates(),
        )
        .policy(|p| p.between(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3))
        .policy(|p| p.with_signatures(policy))
        .server_name("ext.example")
        .build()
        .unwrap();
        let mut server = Connection::server(&server_cfg);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut observed_signature = false;
        let drive = |server: &mut Connection| {
            let signing = server.signature_request().is_some();
            let before = entropy.0.load(Ordering::Relaxed);
            let step = server.drive();
            if signing {
                observed_signature = true;
                assert!(entropy.0.load(Ordering::Relaxed) > before);
            }
            assert!(
                !matches!(step, Ok(Step::WantSigner(_))),
                "LocalSigner never yields WantSigner"
            );
            step
        };
        let conn = &mut server;
        drive_pair(&mut client, &mut Driven { conn, drive });
        assert!(observed_signature);
        assert_eq!(
            client.peer_signature_scheme(),
            Some(SignatureScheme::numbered(expected))
        );
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }
}

/// A platform verifier needs a name to compare, compares it, and stands beside
/// no other source of trust.
#[test]
fn platform_verifier_requires_a_name() {
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let server = if version == ProtocolVersion::TLSv1_2 {
            tls12_server_cfg()
        } else {
            tls13_server_cfg()
        };
        let cfg = |ok| {
            ClientConfig::builder(
                ClientPolicy::public(),
                Trust::platform_verifier(Arc::new(TestPlatform(ok))),
            )
            .policy(|p| p.between(version, version))
        };
        assert!(matches!(
            cfg(true).build().unwrap().unnamed(),
            Err(crate::tls::ConfigError::NameRequired)
        ));
        assert!(matches!(
            cfg(true).server_name("").build(),
            Err(crate::tls::ConfigError::InvalidServerName(_))
        ));
        for (name, ok) in [
            ("tls.example", true),
            ("TLS.Example.", true),
            ("other.example", true),
            ("tls.example", false),
        ] {
            let mut client =
                Connection::client(&cfg(ok).server_name(name).build().unwrap()).unwrap();
            let mut peer = Connection::server(&server);
            if ok && matches!(name, "tls.example" | "TLS.Example.") {
                drive_pair(&mut client, &mut peer);
                assert_eq!(
                    peer.peer_server_name().map(crate::tls::OfferedName::as_str),
                    Some("tls.example")
                );
            } else {
                let expected = if ok {
                    refused(Reason::NameMismatch)
                } else {
                    by_alert(AlertDescription::BadCertificate)
                };
                let error = pair::run(&mut client, &mut peer)
                    .refused_by(End::Client, AlertDescription::BadCertificate);
                assert_eq!(error, expected);
            }
        }
        // Another setting that decides trust is refused, whether it came before the verifier
        // or after it.
        let pinned = |builder: crate::tls::ClientConfigBuilder| {
            builder.verification_time(Time::utc(2030, 1, 1, 0, 0, 0))
        };
        let later = pinned(ClientConfig::builder(
            ClientPolicy::public(),
            Trust::in_a_stranger(),
        ));
        assert_eq!(later.check(), Ok(()));
        let verifier = Trust::platform_verifier(Arc::new(TestPlatform(true)));
        for builder in [pinned(cfg(true)), later.trust(verifier)] {
            let conflict = ConfigError::PlatformVerifierConflict(
                crate::tls::PlatformConflict::VerificationTime,
            );
            assert_eq!(builder.check(), Err(conflict.clone()));
            assert_eq!(builder.build().err(), Some(conflict));
        }
    }
}

/// Under the hostname exemption a platform verifier decides without the name
/// comparison. Choosing the verifier again brings the comparison back. The name is
/// sent all the same, with its underscore.
#[test]
fn platform_verifier_hostname_exemption() {
    struct Exempt(Result<(), AlertDescription>);
    impl crate::tls::CertificateVerifier for Exempt {
        fn verify(
            &self,
            peer: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            assert!(peer.name_exempt() && peer.kind() == crate::tls::PeerKind::Server);
            assert_eq!(
                peer.verification(),
                crate::tls::CertificateVerification::Unchecked
            );
            assert_eq!(
                peer.server_name(),
                crate::tls::ReferenceName::parse("mail_internal.example")
                    .ok()
                    .as_ref()
            );
            Ok(self.0?)
        }
    }
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let server = if version == ProtocolVersion::TLSv1_2 {
            tls12_server_cfg()
        } else {
            tls13_server_cfg()
        };
        let connect = |builder: crate::tls::ClientTargetBuilder| {
            let config = builder.build().unwrap();
            let mut client = Connection::client(&config).unwrap();
            let mut peer = Connection::server(&server);
            let result = pair::run(&mut client, &mut peer).client.err();
            (
                result,
                peer.peer_server_name()
                    .map(|s| alloc::string::String::from(s.as_str())),
            )
        };
        let exempt = |verdict| {
            ClientConfig::builder(
                ClientPolicy::public(),
                Trust::platform_verifier(Arc::new(Exempt(verdict)))
                    .dangerously_accept_invalid_hostnames(),
            )
            .policy(|p| p.between(version, version))
            .server_name("mail_internal.example")
        };
        assert_eq!(
            connect(exempt(Ok(()))),
            (None, Some("mail_internal.example".into()))
        );
        for alert in [
            AlertDescription::BadCertificate,
            AlertDescription::UnknownCa,
        ] {
            assert!(connect(exempt(Err(alert))).0.is_some());
        }
        assert_eq!(
            why_err(
                connect(exempt(Ok(())).trust(Trust::platform_verifier(Arc::new(Exempt(Ok(()))))))
                    .0
                    .unwrap()
            ),
            Fault::positioned(Reason::NameMismatch, crate::tls::ChainIndex(0))
        );
    }
}
