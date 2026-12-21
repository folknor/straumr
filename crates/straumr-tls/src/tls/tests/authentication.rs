use super::*;

/// A `LocalSigner` around an RSA key advertises both RSA-PSS families,
/// and the server engine narrows them to the one the leaf's SPKI form
/// permits (RFC 8446 §4.2.3): installed with an `id-RSASSA-PSS` leaf
/// pinned to SHA-384 the server signs `rsa_pss_pss_sha384`, with an
/// `rsaEncryption` leaf the client can select any PSS digest. It verifies the
/// CertificateVerify under the leaf key - which refuses the other
/// family - so a completed handshake pins the choice.
#[test]
fn local_signer_rsa_follows_the_leaf_spki_form() {
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::tls::signer::{HandshakeSigner, LocalSigner};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct CountingEntropy(AtomicUsize);
    impl EntropySource for CountingEntropy {
        fn fill(&self, dest: &mut [u8]) {
            self.try_fill(dest).unwrap();
        }

        fn try_fill(&self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            crate::rng::OsRng.try_fill_bytes(dest)
        }
    }

    let key = crate::test_util::rsa_test_key_a();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let name = DistinguishedName::common_name("ext.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let pss_leaf = Certificate::self_signed_general(
        &CertSigner::RsaPss(&boxed, crate::hash::HashId::Sha384),
        &name,
        &validity,
        1,
        false,
        &["ext.example"],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let rsae_leaf = Certificate::self_signed_general(
        &CertSigner::Rsa(&boxed),
        &name,
        &validity,
        2,
        false,
        &["ext.example"],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let signer: Arc<dyn HandshakeSigner> =
        Arc::new(LocalSigner::new(crate::tls::config::SigningKey::Rsa(boxed)));
    assert_eq!(
        signer.schemes(),
        [0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B].map(SignatureScheme)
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
        let server_cfg = Config::builder()
            .rng(source)
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .try_private_key(alloc::vec![leaf], Arc::clone(&signer))
            .unwrap()
            .build()
            .unwrap();
        let client_cfg = Config::builder()
            .rng(Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .signature_policy(policy)
            .verify_certificates(false)
            .server_name("ext.example")
            .build()
            .unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        // The server side goes through `drive()`, which brokers the
        // signer; the client through the plain loop.
        let mut observed_signature = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                let signing = server.signature_request().is_some();
                let before = entropy.0.load(Ordering::Relaxed);
                let step = server.drive().unwrap();
                if signing {
                    observed_signature = true;
                    assert!(entropy.0.load(Ordering::Relaxed) > before);
                }
                match step {
                    Step::WantWrite => {
                        let out = server.pop().unwrap();
                        if out.is_empty() {
                            break;
                        }
                        client.feed(&out).unwrap();
                    }
                    Step::WantSigner(_) => panic!("LocalSigner never yields WantSigner"),
                    Step::WantRead | Step::Complete => break,
                }
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(observed_signature);
        assert_eq!(
            client.peer_signature_scheme(),
            Some(SignatureScheme(expected))
        );
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }
}
