use super::*;
use crate::tls::{PrivateAuthentication, PrivateExchange};

#[test]
fn client_reports_entropy_failure_during_key_generation() {
    use crate::rng::RngError;

    struct Unavailable;
    impl EntropySource for Unavailable {
        fn fill(&self, _: &mut [u8]) {
            panic!("handshake called the infallible entropy API");
        }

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

/// The hybrid scalar and both ML-KEM seeds have to be reserved even if
/// the client will first send an empty key_share.
#[test]
fn a_p384_hybrid_retry_needs_no_more_entropy() {
    use super::options::{HOST, now, roots_of, self_signed, validity};
    use crate::rng::RngError;
    use crate::tls::pair::run;
    use alloc::vec;
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct Script {
        draws: AtomicUsize,
        fail_at_seeds: bool,
    }
    impl EntropySource for Script {
        fn fill(&self, _: &mut [u8]) {
            panic!("expected fallible entropy");
        }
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
    )
    .roots(roots_of(&leaf))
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
/// must feed every server-side random draw - server random, ephemeral
/// (EC)DHE key, signature salts - so a full TLS 1.3 handshake completes
/// with `rng` set instead of the default `OsRng`.
#[test]
fn server_drives_handshake_from_injected_entropy_source() {
    struct DrbgSource(std::sync::Mutex<HmacDrbg<Sha256>>);
    impl EntropySource for DrbgSource {
        fn fill(&self, dest: &mut [u8]) {
            self.0.lock().unwrap().fill_bytes(dest);
        }
    }

    let mut kg = HmacDrbg::<Sha256>::new(b"rng-inject-leaf", b"nonce", &[]);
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

    let source: alloc::sync::Arc<dyn EntropySource> = alloc::sync::Arc::new(DrbgSource(
        std::sync::Mutex::new(HmacDrbg::<Sha256>::new(b"entropy-source", b"nonce", &[])),
    ));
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
    let client_cfg = ClientConfig::builder(ClientPolicy::public())
        .policy(|p| p.between(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3))
        .verify_certificates(false)
        .server_name("rng.example")
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    // Pump client <-> server until both sides finish (TLS 1.3 is 1-RTT, so
    // a handful of iterations is plenty).
    for _ in 0..16 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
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
        client.is_handshake_complete() && server.is_handshake_complete(),
        "TLS 1.3 handshake must complete using the injected EntropySource"
    );
}
