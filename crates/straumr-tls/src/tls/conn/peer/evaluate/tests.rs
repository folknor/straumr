use super::*;

#[test]
fn the_same_leaf_keeps_the_source_of_its_verdict() {
    use crate::tls::connection::tests::fixtures::LOOPBACK;
    use crate::tls::{ClientConfig, ClientPolicy, RootCertStore, RootTrust, SoleVerifier, Trust};
    use crate::x509::{Certificate, DistinguishedName};
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Accept(AtomicUsize);
    impl crate::tls::CertificateVerifier for Accept {
        fn verify(&self, _: &crate::tls::PeerCertificates<'_>) -> Result<(), VerifierError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    let cert = Certificate::rsa_server_cert(
        &straumr_test_crypto::rsa_test_key_a(),
        &DistinguishedName::common_name(LOOPBACK),
        &crate::test_dates::validity(),
        LOOPBACK,
    );
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der()).unwrap();
    let evidence =
        ServerCertificates::bare(CertChain::new(alloc::vec![cert.to_der().to_vec()]).unwrap());
    let verifier = Arc::new(Accept::default());
    let judge = |trust: Trust| {
        let target = ClientConfig::builder(ClientPolicy::public(), trust)
            .server_name(LOOPBACK)
            .dated(Time::from_unix(straumr_test_support::VALID_FROM))
            .build()
            .unwrap();
        let common = &target.engines.common;
        judge_server(common, target.server_name(), &evidence, |_| Ok(()))
            .unwrap()
            .0
    };
    let asked = || Arc::<Accept>::clone(&verifier);

    let beside = RootTrust::new(roots).unwrap().certificate_verifier(asked());
    assert!(matches!(judge(beside.into()), Source::Builtin(_)));
    let opaque = Trust::platform_verifier(asked());
    assert!(matches!(judge(opaque), Source::Opaque(_)));
    let sole = SoleVerifier::dangerously_trust(asked());
    assert!(matches!(judge(sole.into()), Source::Unchecked(_)));
    assert_eq!(verifier.0.load(Ordering::Relaxed), 3);
    let unchecked = Trust::dangerously_accept_invalid_certificates();
    assert!(matches!(judge(unchecked), Source::Unchecked(_)));
    assert_eq!(verifier.0.load(Ordering::Relaxed), 3);
}
