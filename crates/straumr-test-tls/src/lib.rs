//! Certificates of servers on this host, for the tests of the crates above straumr-tls. Those of
//! straumr-tls itself have fixtures of their own: a unit test there has other types than this
//! crate, which stands on the finished library.
#![forbid(unsafe_code)]

use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    rng::{CryptoRng, OsRng, RngCore},
};
use straumr_test_support::{FIXTURE, UnixValidity};
use straumr_tls::{
    tls::{Identity, RootCertStore, SigningKey, Trust},
    x509::{CertSigner, Certificate, DistinguishedName, Error, Time, Validity},
};

/// For a certificate whose dates are not what a test is about.
pub fn validity() -> Validity {
    between(FIXTURE)
}

/// Around now, and short enough for whatever a system asks.
pub fn recent_validity() -> Validity {
    between(straumr_test_support::recent_validity())
}

pub fn between(dates: UnixValidity) -> Validity {
    Validity::new(
        Time::from_unix(dates.from()),
        Time::from_unix(dates.until()),
    )
}

/// A certificate that signed itself, with its key. Each one is new.
pub struct ServerCertificate {
    certificate: Certificate,
    key: EcdsaPrivateKey,
}

impl ServerCertificate {
    /// On P-256, for the name `localhost` and no address.
    pub fn localhost() -> Self {
        Self::localhost_with(&validity(), &mut OsRng).unwrap()
    }

    pub fn localhost_with(
        dates: &Validity,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        let key = EcdsaPrivateKey::try_generate(CurveId::P256, rng).map_err(Error::Entropy)?;
        let certificate = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("localhost"),
            dates,
            1,
            straumr_tls::x509::DeclaredRole::EndEntity,
            &["localhost"],
        )?;
        Ok(Self { certificate, key })
    }

    /// On P-384, for 127.0.0.1 and these names: [`Certificate::loopback_server`].
    pub fn loopback(names: &[&str]) -> Self {
        Self::loopback_with(names, &validity(), &mut OsRng).unwrap()
    }

    pub fn loopback_with(
        names: &[&str],
        dates: &Validity,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        let (certificate, key) = Certificate::loopback_server_with_rng(dates, names, rng)?;
        Ok(Self { certificate, key })
    }

    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }
    pub fn key(&self) -> &EcdsaPrivateKey {
        &self.key
    }
    pub fn into_parts(self) -> (Certificate, EcdsaPrivateKey) {
        (self.certificate, self.key)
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

#[test]
fn certificate_builders_propagate_entropy_failure() {
    use straumr_crypto::rng::RngError;
    struct NoneAvailable;
    impl CryptoRng for NoneAvailable {}
    impl RngCore for NoneAvailable {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Unavailable)
        }
    }
    for result in [
        ServerCertificate::localhost_with(&validity(), &mut NoneAvailable),
        ServerCertificate::loopback_with(&[], &validity(), &mut NoneAvailable),
    ] {
        assert!(matches!(result, Err(Error::Entropy(RngError::Unavailable))));
    }
}
