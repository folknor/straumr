//! Certificates of servers on this host, for the tests of the crates above straumr-tls. Those of
//! straumr-tls itself have fixtures of their own: a unit test there has other types than this
//! crate, which stands on the finished library.
#![forbid(unsafe_code)]

use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    rng::OsRng,
};
use straumr_test_support::{VALID_FROM, VALID_UNTIL};
use straumr_tls::{
    tls::{Identity, RootCertStore, SigningKey, Trust},
    x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
};

/// For a certificate whose dates are not what a test is about.
pub fn validity() -> Validity {
    between((VALID_FROM, VALID_UNTIL))
}

/// Around now, and short enough for whatever a system asks.
pub fn recent_validity() -> Validity {
    between(straumr_test_support::recent_validity())
}

fn between((from, until): (u64, u64)) -> Validity {
    Validity::new(Time::from_unix(from), Time::from_unix(until))
}

/// A certificate that signed itself, with its key. Each one is new.
pub struct ServerCertificate {
    pub certificate: Certificate,
    pub key: EcdsaPrivateKey,
}

impl ServerCertificate {
    /// On P-256, for the name `localhost` and no address.
    pub fn localhost() -> Self {
        let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
        let certificate = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("localhost"),
            &validity(),
            1,
            false,
            &["localhost"],
        )
        .unwrap();
        Self { certificate, key }
    }

    /// On P-384, for 127.0.0.1 and these names: [`Certificate::loopback_server`].
    pub fn loopback(names: &[&str]) -> Self {
        let (certificate, key) = Certificate::loopback_server(&validity(), names).unwrap();
        Self { certificate, key }
    }

    pub fn identity(&self) -> Identity {
        let chain = vec![self.certificate.to_der().to_vec()];
        Identity::new(chain, SigningKey::Ecdsa(self.key.clone())).unwrap()
    }

    /// This one alone.
    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::new();
        roots.add_der(self.certificate.to_der().to_vec()).unwrap();
        roots
    }

    /// In this one alone.
    pub fn trust(&self) -> Trust {
        Trust::roots(self.roots()).unwrap()
    }
}

#[test]
fn the_dates_are_what_they_are_called() {
    let begins = Time::utc_checked(2024, 1, 1, 0, 0, 0).expect("valid fixture date");
    let ends = Time::utc_checked(2049, 12, 31, 0, 0, 0).expect("valid fixture date");
    assert_eq!(
        (validity().not_before, validity().not_after),
        (begins, ends)
    );
}
