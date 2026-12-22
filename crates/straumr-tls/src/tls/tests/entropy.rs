use super::*;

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

    for config in [tls13_client_cfg(), tls12_client_cfg()] {
        let config = config.to_builder().rng(Arc::new(Unavailable));
        let config = config.build().unwrap();
        assert!(matches!(
            Connection::client(&config),
            Err(Error::Entropy(RngError::Unavailable))
        ));
    }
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
