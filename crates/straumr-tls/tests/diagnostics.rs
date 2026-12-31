//! What a connection and its configuration tell, apart from the judgement of a peer.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use straumr_base::entropy::{EntropySource, OsRng};
use straumr_crypto::{rng::RngError, rsa::RsaPrivateKey};
use straumr_test_support::observed;
use straumr_tls::model::TlsRole;
use straumr_tls::telemetry::Event;
use straumr_tls::{
    signature_registry::SignatureScheme,
    tls::{
        ClientConfig, ClientPolicy, Connection, Error, HandshakeSigner, Identity, KeyLog,
        LocalSigner, ServerConfig, ServerPolicy, SignOp, SigningKey, Trust,
    },
    x509::{CertSigner, DistinguishedName, Issuer, Profile},
};

/// Gives random bytes until it is dry.
#[derive(Default)]
struct Well(AtomicBool);
impl EntropySource for Well {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
        if self.0.load(Ordering::Relaxed) {
            return Err(straumr_base::entropy::EntropyError::Unavailable);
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
    ) -> Result<Box<dyn SignOp>, straumr_tls::tls::SignerFailure> {
        match self.1 {
            Device::Relies => self.0.start_sign(scheme, message, entropy),
            Device::Copes => {
                for _ in 0..2 {
                    assert_eq!(
                        entropy.try_fill(&mut [0; 8]),
                        Err(straumr_base::entropy::EntropyError::Unavailable)
                    );
                }
                self.0.start_sign(scheme, message, &OsRng)
            }
            Device::Ignores => Err(straumr_tls::tls::SignerFailure::new(Error::Entropy(
                RngError::Entropy(straumr_base::entropy::EntropyError::Unavailable),
            ))),
        }
    }
}

fn key() -> RsaPrivateKey {
    let pem = straumr_test_support::pem::RSA_2048;
    straumr_crypto::keys::PrivateKeyReadOptions::new()
        .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
        .read_pem_as::<RsaPrivateKey>(pem)
        .unwrap()
}

/// A certificate of [`key`] for localhost.
fn chain() -> Vec<Vec<u8>> {
    let valid = straumr_test_tls::validity();
    let name = DistinguishedName::common_name("localhost");
    let key = key();
    let signer = CertSigner::Rsa(&key);
    let cert = Issuer::self_signed(
        signer,
        Profile::new(
            &name,
            &signer.public_key(),
            &valid,
            1,
            straumr_tls::x509::DeclaredRole::EndEntity,
        )
        .with_names(&straumr_tls::x509::GeneralName::hosts(["localhost"]).unwrap())
        .unwrap(),
    );
    vec![cert.unwrap().to_der().to_vec()]
}

/// How many failed draws `work` tells, and that it tells nothing else.
fn draws<T>(work: impl FnOnce() -> T) -> (T, usize) {
    let (outcome, events) = observed(work);
    assert_eq!(
        events,
        vec![straumr_diagnostics::EntropyEvent::EntropyUnavailable; events.len()]
    );
    (outcome, events.len())
}

#[test]
fn a_draw_that_fails_is_told_by_the_connection_that_it_is_for() {
    let chain = chain();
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
    let local = || LocalSigner::new(SigningKey::Rsa(key())).unwrap();
    let unavailable = Error::Entropy(RngError::Entropy(
        straumr_base::entropy::EntropyError::Unavailable,
    ));

    // The engine draws by itself.
    let (well, mut conn) = server(Identity::new(chain.clone(), SigningKey::Rsa(key())).unwrap());
    well.0.store(true, Ordering::Relaxed);
    let (fed, told) = draws(|| conn.feed(&hello()));
    assert_eq!(fed, Err(unavailable.clone()));
    assert_eq!(told, 1);

    let of =
        |signer: Arc<dyn HandshakeSigner>| Identity::with_signer(chain.clone(), signer).unwrap();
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
        let ((well, mut conn), before) = draws(|| {
            let (well, mut conn) = server(identity);
            conn.feed(&hello()).unwrap();
            (well, conn)
        });
        assert!(conn.signature_request().is_some(), "{signer}");
        assert_eq!(before, 0, "{signer}");
        well.0.store(true, Ordering::Relaxed);
        let (driven, told) = draws(|| conn.drive().map(drop));
        match driven {
            Ok(()) => assert!(signs, "{signer}"),
            Err(Error::SignerFailed(failure)) => {
                assert!(!signs, "{signer}");
                let cause = std::error::Error::source(&failure).unwrap();
                assert_eq!(cause.downcast_ref(), Some(&unavailable), "{signer}");
            }
            Err(other) => panic!("{signer}: {other:?}"),
        }
        assert_eq!(told, events, "{signer}");
    }
    // Asked by somebody else, with a source that is no connection's.
    let dry = Well(AtomicBool::new(true));
    let scheme = SignatureScheme::RSA_PSS_RSAE_SHA256;
    let (asked, told) = draws(|| local().start_sign(scheme, b"m", &dry).err());
    let failure = asked.unwrap();
    assert_eq!(
        std::error::Error::source(&failure).unwrap().downcast_ref(),
        Some(&unavailable)
    );
    assert_eq!(told, 0);
}

#[test]
fn a_configuration_with_a_key_log_is_told_as_it_is_built() {
    struct Sink;
    impl KeyLog for Sink {
        fn log(&self, _: straumr_tls::tls::KeyLogRecord<'_>) {}
    }
    // Asking is not building.
    let ((), told) = observed(|| {
        let asked = ClientConfig::builder_without_trust(ClientPolicy::public());
        asked.key_log(Arc::new(Sink)).check().unwrap();
    });
    assert!(told.is_empty());
    let ((), told) = observed(|| {
        let trust = Trust::dangerously_accept_invalid_certificates();
        let client = ClientConfig::builder(ClientPolicy::public(), trust);
        client.key_log(Arc::new(Sink)).build().unwrap();
    });
    let role = TlsRole::Client;
    assert_eq!(told, [Event::TlsKeyLogEnabled { role }]);
    let ((), told) = observed(|| {
        let identity = Identity::new(chain(), SigningKey::Rsa(key())).unwrap();
        let server = ServerConfig::builder(ServerPolicy::public(), identity);
        server.key_log(Arc::new(Sink)).build().unwrap();
    });
    let role = TlsRole::Server;
    assert_eq!(told, [Event::TlsKeyLogEnabled { role }]);
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[test]
fn installed_roots_that_cannot_be_read_are_told_with_their_number() {
    let scratch = straumr_test_support::Scratch::new("skipped-roots");
    let bundle = scratch.path().join("bundle.pem");
    let bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(&bundle, bad.repeat(2)).unwrap();
    let (count, told) = observed(|| {
        let mut roots = straumr_tls::tls::RootCertStore::new();
        let report = roots.add_native_roots_from(Some(&bundle), Some(&[]));
        report.skipped().len()
    });
    assert_eq!(count, 2);
    assert_eq!(
        told,
        [Event::TlsInstalledRootsSkipped {
            count,
            load: straumr_tls::model::TlsRootLoad {
                refused: 2,
                ..Default::default()
            }
        }]
    );
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[test]
fn installed_roots_report_duplicates_and_rollback() {
    let scratch = straumr_test_support::Scratch::new("installed-roots");
    let bundle = scratch.path().join("bundle.pem");
    let pem = straumr_tls::x509::Certificate::loopback_server(&straumr_test_tls::validity(), &[])
        .unwrap()
        .0
        .to_pem();
    let mut store = straumr_tls::tls::RootCertStore::new();
    store.add_pem(&pem).unwrap();
    std::fs::write(&bundle, "").unwrap();
    assert!(
        store
            .add_native_roots_from(Some(&bundle), Some(&[]))
            .outcome()
            .is_err()
    );
    std::fs::write(&bundle, &pem).unwrap();
    let duplicate = store.add_native_roots_from(Some(&bundle), Some(&[]));
    assert_eq!((duplicate.accepted(), duplicate.outcome().unwrap()), (1, 0));
    std::fs::write(
        &bundle,
        format!("{pem}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
    )
    .unwrap();
    let mixed = store.add_native_roots_from(Some(&bundle), Some(&[]));
    assert_eq!(
        (
            mixed.accepted(),
            mixed.skipped().len(),
            mixed.outcome().unwrap()
        ),
        (1, 1, 0)
    );
    let failed =
        store.add_native_roots_from(Some(&bundle), Some(&[scratch.path().join("missing")]));
    assert!(failed.outcome().is_err());
    assert_eq!(
        (failed.loaded(), failed.accepted(), failed.rolled_back()),
        (0, 0, 1)
    );
}
