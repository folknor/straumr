use super::*;
use crate::tls::{PrivateAuthentication, PrivateExchange};

#[test]
fn client_reports_entropy_failure_during_key_generation() {
    use straumr_crypto::rng::RngError;

    struct Unavailable;
    impl EntropySource for Unavailable {
        fn try_fill(&self, _: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Unavailable)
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
        let config = config.to_builder().rng(Arc::new(Unavailable));
        let config = config.build().unwrap();
        assert!(matches!(
            Connection::client(&config),
            Err(Error::Entropy(RngError::Unavailable))
        ));
    }
}

/// The source answers every request, so nobody may say that there was no entropy.
#[test]
fn a_source_that_gives_nothing_usable_is_not_called_unavailable() {
    use alloc::string::ToString;
    use straumr_crypto::rng::RngError;

    struct Zeros;
    impl EntropySource for Zeros {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
            dest.fill(0);
            Ok(())
        }
    }
    for config in [tls13_client_cfg(), tls12_client_cfg()] {
        let config = config.to_builder().rng(Arc::new(Zeros)).build().unwrap();
        let error = Connection::client(&config).err().unwrap();
        assert_eq!(error, Error::Entropy(RngError::RetryLimitExceeded));
        assert_eq!(
            error.to_string(),
            "no usable randomness for the TLS connection"
        );
    }
}

/// The hybrid scalar and both ML-KEM seeds have to be reserved even if
/// the client will first send an empty key_share.
#[test]
fn a_p384_hybrid_retry_needs_no_more_entropy() {
    use super::options::{HOST, now, roots_of, self_signed, validity};
    use crate::tls::pair::run;
    use alloc::vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use straumr_crypto::rng::RngError;

    struct Script {
        draws: AtomicUsize,
        fail_at_seeds: bool,
    }
    impl EntropySource for Script {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
            match self.draws.fetch_add(1, Ordering::Relaxed) {
                0 => assert_eq!(dest.len(), 48), // P-384 scalar
                1 => {
                    assert_eq!(dest.len(), 64); // ML-KEM seeds
                    if self.fail_at_seeds {
                        return Err(RngError::Unavailable);
                    }
                }
                2 => assert_eq!(dest.len(), 32), // client random
                _ => panic!("no entropy after CH1"),
            }
            dest.fill(1);
            Ok(())
        }
    }
    let key = crate::test_util::p384_key(b"retry");
    let leaf = self_signed(&CertSigner::Ecdsa(&key), &validity());
    let config = ClientConfig::builder(
        ClientPolicy::private_with(
            PrivateExchange::Secp384r1MlKem1024,
            PrivateAuthentication::P384,
        )
        .first_shares(&[]),
        Trust::roots(roots_of(&leaf)).unwrap(),
    )
    .verification_time(now())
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
            .rng(Arc::clone(&source) as Arc<dyn EntropySource>)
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
        Err(Error::Entropy(RngError::Unavailable))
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
    .verification_time(now())
    .build()
    .unwrap();
    let out = run(&mut client, &mut Connection::server(&server));
    assert_eq!((out.client, out.server), (Ok(()), Ok(())));
    assert!(client.handshake_info().unwrap().retried);
}

/// A caller-supplied [`EntropySource`] (here an HMAC-DRBG behind a mutex)
/// feeds the server in place of the default `OsRng`: its random is the first
/// thing drawn, and the handshake completes.
#[test]
fn server_drives_handshake_from_injected_entropy_source() {
    struct DrbgSource(std::sync::Mutex<HmacDrbg<Sha256>>);
    impl EntropySource for DrbgSource {
        #[expect(
            clippy::unwrap_in_result,
            reason = "a poisoned lock is a bug of the test"
        )]
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_crypto::rng::RngError> {
            self.0.lock().unwrap().try_fill_bytes(dest)
        }
    }

    let mut kg = crate::test_util::drbg(b"rng-inject-leaf", b"nonce");
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut kg).unwrap();
    let name = DistinguishedName::common_name("rng.example");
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
        &["rng.example"],
    )
    .unwrap();

    let mut drbg = crate::test_util::drbg(b"entropy-source", b"nonce");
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
    .policy(|p| p.between(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3))
    .rng(source)
    .build()
    .unwrap();
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.between(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3))
    .server_name("rng.example")
    .build()
    .unwrap();

    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut sent = alloc::vec::Vec::new();
    // Pump client <-> server until both sides finish (TLS 1.3 is 1-RTT, so
    // a handful of iterations is plenty).
    for _ in 0..16 {
        loop {
            let out = client.pop();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        loop {
            let out = server.pop();
            if out.is_empty() {
                break;
            }
            sent.extend_from_slice(&out);
            client.feed(&out).unwrap();
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "TLS 1.3 handshake must complete using the injected EntropySource"
    );
    // A HelloRetryRequest has a fixed value in the place of the random.
    assert!(!server.hello_retry_request_used());
    // After the record header, the handshake header and the legacy version.
    assert_eq!(sent[11..43], server_random);
}
