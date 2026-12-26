//! The observer is one for the whole process, so this has a test binary of its own.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use straumr_crypto::{
    rng::{EntropySource, OsRng, RngError},
    rsa::BoxedRsaPrivateKey,
};
use straumr_diagnostics::{Event, TlsRole};
use straumr_tls::{
    signature_registry::SignatureScheme,
    tls::{
        ClientConfig, ClientPolicy, Connection, Error, HandshakeSigner, Identity, KeyLog,
        LocalSigner, ServerConfig, ServerPolicy, SignOp, SigningKey, Trust,
    },
    x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
};

/// Gives random bytes until it is dry.
#[derive(Default)]
struct Well(AtomicBool);
impl EntropySource for Well {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
        if self.0.load(Ordering::Relaxed) {
            return Err(RngError::Unavailable);
        }
        OsRng.try_fill(dest)
    }
}

/// What a device does with the source it is given.
#[derive(Clone, Copy, Debug)]
enum Device {
    /// It goes by the source.
    Relies,
    /// It tries twice, and signs with random bytes of its own.
    Copes,
    /// It fails for want of its own.
    Ignores,
}
struct Signer(LocalSigner, Device);
impl HandshakeSigner for Signer {
    fn schemes(&self) -> Vec<SignatureScheme> {
        self.0.schemes()
    }
    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        entropy: &dyn EntropySource,
    ) -> Result<Box<dyn SignOp>, Error> {
        match self.1 {
            Device::Relies => self.0.start_sign(scheme, message, entropy),
            Device::Copes => {
                for _ in 0..2 {
                    assert_eq!(entropy.try_fill(&mut [0; 8]), Err(RngError::Unavailable));
                }
                self.0.start_sign(scheme, message, &OsRng)
            }
            Device::Ignores => Err(Error::Entropy(RngError::Unavailable)),
        }
    }
}

#[test]
fn the_observer_hears_of_failed_draws_key_logs_and_skipped_roots() {
    static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());
    straumr_diagnostics::set_observer(|event| {
        if matches!(
            event,
            Event::EntropyUnavailable
                | Event::TlsKeyLogEnabled { .. }
                | Event::TlsInstalledRootsSkipped { .. }
        ) {
            EVENTS.lock().unwrap().push(event);
        }
    })
    .unwrap();
    let events = || std::mem::take(&mut *EVENTS.lock().unwrap());
    let reported = || events().len();

    let key = || {
        BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../straumr-crypto/testdata/rsa2048_test_a.pem"
        ))
        .unwrap()
    };
    let valid = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2045, 1, 1, 0, 0, 0),
    );
    let name = DistinguishedName::common_name("localhost");
    let cert = Certificate::self_signed_general(
        &CertSigner::Rsa(&key()),
        &name,
        &valid,
        1,
        false,
        &["localhost"],
    )
    .unwrap();
    let chain = || vec![cert.to_der().to_vec()];
    let hello = || {
        let client = ClientConfig::builder(
            ClientPolicy::public().tls13_only(),
            Trust::dangerously_accept_invalid_certificates(),
        )
        .server_name("localhost")
        .build()
        .unwrap();
        Connection::client(&client).unwrap().pop()
    };
    let server = |identity| {
        let well = Arc::new(Well::default());
        let source: Arc<dyn EntropySource> = Arc::<Well>::clone(&well);
        let config = ServerConfig::builder(ServerPolicy::public().tls13_only(), identity)
            .rng(source)
            .build()
            .unwrap();
        (well, Connection::server(&config))
    };
    let local = || LocalSigner::new(SigningKey::Rsa(key()));
    let unavailable = Error::Entropy(RngError::Unavailable);

    // The engine draws by itself.
    let (well, mut conn) = server(Identity::new(chain(), SigningKey::Rsa(key())).unwrap());
    well.0.store(true, Ordering::Relaxed);
    assert_eq!(conn.feed(&hello()), Err(unavailable.clone()));
    assert_eq!(reported(), 1);

    let of = |signer: Arc<dyn HandshakeSigner>| Identity::with_signer(chain(), signer).unwrap();
    let mut signers: Vec<(String, Identity, usize, bool)> =
        vec![("local".into(), of(Arc::new(local())), 1, false)];
    for (device, events, signs) in [
        (Device::Relies, 1, false),
        (Device::Copes, 2, true),
        (Device::Ignores, 0, false),
    ] {
        let signer = Arc::new(Signer(local(), device));
        signers.push((format!("{device:?}"), of(signer), events, signs));
    }
    for (signer, identity, events, signs) in signers {
        let (well, mut conn) = server(identity);
        conn.feed(&hello()).unwrap();
        assert!(conn.signature_request().is_some(), "{signer}");
        assert_eq!(reported(), 0, "{signer}");
        well.0.store(true, Ordering::Relaxed);
        match conn.drive() {
            Ok(_) => assert!(signs, "{signer}"),
            Err(Error::SignerFailed(failure)) => {
                assert!(!signs, "{signer}");
                let cause = std::error::Error::source(&failure).unwrap();
                assert_eq!(cause.downcast_ref(), Some(&unavailable), "{signer}");
            }
            Err(other) => panic!("{signer}: {other:?}"),
        }
        assert_eq!(reported(), events, "{signer}");
    }
    // Asked by somebody else, with a source that is no connection's.
    let dry = Well(AtomicBool::new(true));
    let asked = local().start_sign(SignatureScheme(0x0804), b"m", &dry);
    assert_eq!(asked.err(), Some(unavailable));
    assert_eq!(reported(), 0);

    struct Sink;
    impl KeyLog for Sink {
        fn log(&self, _: &str, _: &[u8; 32], _: &[u8]) {}
    }
    let trust = Trust::dangerously_accept_invalid_certificates();
    let client = ClientConfig::builder(ClientPolicy::public(), trust);
    // Asking is not building.
    let asked = ClientConfig::builder_without_trust(ClientPolicy::public());
    asked.key_log(Arc::new(Sink)).check().unwrap();
    client.key_log(Arc::new(Sink)).build().unwrap();
    let role = TlsRole::Client;
    assert_eq!(events(), [Event::TlsKeyLogEnabled { role }]);
    let identity = Identity::new(chain(), SigningKey::Rsa(key())).unwrap();
    let server = ServerConfig::builder(ServerPolicy::public(), identity);
    server.key_log(Arc::new(Sink)).build().unwrap();
    let role = TlsRole::Server;
    assert_eq!(events(), [Event::TlsKeyLogEnabled { role }]);

    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    {
        let scratch = straumr_test_support::Scratch::new("skipped-roots");
        let bundle = scratch.path().join("bundle.pem");
        let bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        std::fs::write(&bundle, bad.repeat(2)).unwrap();
        let mut roots = straumr_tls::tls::RootCertStore::new();
        let report = roots.add_native_roots_from(Some(&bundle), Some(&[]));
        let count = report.skipped.len();
        assert_eq!(count, 2);
        assert_eq!(events(), [Event::TlsInstalledRootsSkipped { count }]);
    }
}
