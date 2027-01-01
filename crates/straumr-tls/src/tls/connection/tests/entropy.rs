use super::*;
use crate::test_dates::validity;
use crate::tls::{PrivateAuthentication, PrivateExchange};
use straumr_crypto::rng::RngCore;

#[test]
fn client_reports_entropy_failure_during_key_generation() {
    use straumr_crypto::rng::RngError;

    struct Unavailable;
    impl EntropySource for Unavailable {
        fn try_fill(&self, _: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
            Err(straumr_base::entropy::EntropyError::Unavailable)
        }
    }

    let retry = ClientConfig::builder(
        ClientPolicy::private_with(
            PrivateExchange::Secp384r1MlKem1024,
            PrivateAuthentication::P384,
        )
        .first_shares(&[]),
        Trust::in_a_stranger(),
    )
    .server_name(super::options::HOST)
    .build()
    .unwrap();
    for config in [tls13_client_cfg(), tls12_client_cfg(), retry] {
        let config = config
            .to_builder()
            .rng(straumr_base::entropy::SharedEntropy::new(Unavailable));
        let config = config.build().unwrap();
        assert!(matches!(
            Connection::client(&config),
            Err(Error::Entropy(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable
            )))
        ));
    }
}

/// The source answers every request, so nobody may say that there was no entropy.
#[test]
fn a_source_that_gives_nothing_usable_is_not_called_unavailable() {
    use alloc::string::ToString;

    struct Zeros;
    impl EntropySource for Zeros {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
            dest.fill(0);
            Ok(())
        }
    }
    for config in [tls13_client_cfg(), tls12_client_cfg()] {
        let config = config
            .to_builder()
            .rng(straumr_base::entropy::SharedEntropy::new(Zeros))
            .build()
            .unwrap();
        let error = Connection::client(&config).err().unwrap();
        assert_eq!(error, Error::ScalarExhausted);
        assert_eq!(
            error.to_string(),
            "EC key generation exhausted its scalar draws"
        );
    }
}

/// The hybrid scalar and both ML-KEM seeds have to be reserved even if
/// the client will first send an empty key_share.
#[test]
fn a_p384_hybrid_retry_needs_no_more_entropy() {
    use super::options::{HOST, now, roots_of, self_signed, validity};
    use crate::tls::connection::tests::pair::run;
    use alloc::vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use straumr_crypto::rng::RngError;

    struct Script {
        draws: AtomicUsize,
        fail_at_seeds: bool,
    }
    impl EntropySource for Script {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
            match self.draws.fetch_add(1, Ordering::Relaxed) {
                0 => assert_eq!(dest.len(), 48), // P-384 scalar
                1 => {
                    assert_eq!(dest.len(), 64); // ML-KEM seeds
                    if self.fail_at_seeds {
                        return Err(straumr_base::entropy::EntropyError::Unavailable);
                    }
                }
                2 => assert_eq!(dest.len(), 32), // client random
                _ => panic!("no entropy after CH1"),
            }
            dest.fill(1);
            Ok(())
        }
    }
    let key = straumr_test_crypto::p384_key(b"retry");
    let leaf = self_signed(&CertSigner::Ecdsa(&key), &validity());
    let config = ClientConfig::builder(
        ClientPolicy::private_with(
            PrivateExchange::Secp384r1MlKem1024,
            PrivateAuthentication::P384,
        )
        .first_shares(&[]),
        Trust::roots(roots_of(&leaf)).unwrap(),
    )
    .dated(now())
    .server_name(HOST)
    .build()
    .unwrap();
    let start = |fail_at_seeds| {
        let source = Arc::new(Script {
            draws: AtomicUsize::new(0),
            fail_at_seeds,
        });
        let config = config
            .to_builder()
            .rng(straumr_base::entropy::SharedEntropy::from_arc(
                Arc::clone(&source) as Arc<dyn EntropySource>,
            ))
            .build()
            .unwrap();
        let client = Connection::client(&config);
        assert_eq!(
            source.draws.load(Ordering::Relaxed),
            if fail_at_seeds { 2 } else { 3 }
        );
        client
    };
    assert!(matches!(
        start(true),
        Err(Error::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable
        )))
    ));
    let mut client = start(false).unwrap();
    let own = Identity::new(vec![leaf], crate::tls::SigningKey::Ecdsa(key)).unwrap();
    let server = ServerConfig::builder(
        ServerPolicy::private_with(
            PrivateExchange::Secp384r1MlKem1024,
            PrivateAuthentication::P384,
        ),
        own,
    )
    .dated(now())
    .build()
    .unwrap();
    let out = run(&mut client, &mut Connection::server(&server));
    assert_eq!((out.client, out.server), (Ok(()), Ok(())));
    assert!(client.handshake_info().unwrap().retried());
}

/// A caller-supplied [`EntropySource`] (here an HMAC-DRBG behind a mutex)
/// feeds the server in place of the default `OsRng`: its random is the first
/// thing drawn, and the handshake completes.
#[test]
fn server_drives_handshake_from_injected_entropy_source() {
    struct DrbgSource(std::sync::Mutex<FixtureDrbg<Sha256>>);
    impl EntropySource for DrbgSource {
        #[expect(
            clippy::unwrap_in_result,
            reason = "a poisoned lock is a bug of the test"
        )]
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
            self.0
                .lock()
                .unwrap()
                .try_fill_bytes(dest)
                .map_err(|_| straumr_base::entropy::EntropyError::Unavailable)
        }
    }

    let mut kg = straumr_test_crypto::drbg(b"rng-inject-leaf", b"nonce");
    let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut kg).unwrap();
    let name = DistinguishedName::common_name("rng.example");
    let validity = validity();
    let cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["rng.example"],
    )
    .unwrap();

    let mut drbg = straumr_test_crypto::drbg(b"entropy-source", b"nonce");
    let source = Arc::new(DrbgSource(std::sync::Mutex::new(drbg.clone())));
    let mut server_random = [0; 32];
    drbg.try_fill_bytes(&mut server_random).unwrap();
    let server_cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(
            alloc::vec![cert.to_der().to_vec()],
            crate::tls::SigningKey::Ecdsa(key),
        )
        .unwrap(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .rng(straumr_base::entropy::SharedEntropy::from_arc(source))
    .build()
    .unwrap();
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .server_name("rng.example")
    .build()
    .unwrap();

    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut sent = alloc::vec::Vec::new();
    pair::run_watched(&mut client, &mut server, |from, flight| {
        if from == End::Server {
            sent.extend_from_slice(flight);
        }
    })
    .completed();
    // A HelloRetryRequest has a fixed value in the place of the random.
    assert!(!server.hello_retry_request_used());
    // After the record header, the handshake header and the legacy version.
    assert_eq!(sent[11..43], server_random);
}
