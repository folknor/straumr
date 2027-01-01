//! Certificates for loopback servers and TLS integration tests.
#![forbid(unsafe_code)]

use straumr_base::entropy::OsRng;
use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    rng::CryptoRng,
    rsa::RsaPrivateKey,
};
use straumr_pki::{
    RootCertStore,
    x509::{CertSigner, Certificate, DistinguishedName, Error, Time, Validity},
};
use straumr_test_support::{FIXTURE, UnixValidity};
use straumr_tls::tls::{Identity, SigningKey, Trust};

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
    .unwrap()
}

/// The server crate depends on this fixture in tests. Resolve its type at
/// the call site to keep the fixture independent of the server.
#[macro_export]
macro_rules! server_identity {
    ($names:expr) => {{
        let fixture = $crate::ServerCertificate::loopback($names);
        ::straumr_server::tls::Identity::from_der(
            vec![fixture.certificate().to_der().to_vec()],
            &fixture.key().to_pkcs8_der(),
        )
        .unwrap()
    }};
}

/// The certificate, private key and matching trust for an OpenSSL interop case.
pub fn identity(kind: &str) -> (SigningKey, Certificate, String, RootCertStore) {
    use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
    let key = match kind {
        "mldsa44" | "mldsa65" | "mldsa87" => {
            let set = match kind {
                "mldsa44" => ParameterSet::MlDsa44,
                "mldsa65" => ParameterSet::MlDsa65,
                _ => ParameterSet::MlDsa87,
            };
            SigningKey::MlDsa(PrivateKey::try_generate(set, &mut OsRng).unwrap())
        }
        "rsa" | "pss256" | "pss384" | "pss512" => SigningKey::Rsa(
            straumr_crypto::keys::PrivateKeyReadOptions::new()
                .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
                .read_pem_as::<RsaPrivateKey>(straumr_test_support::pem::RSA_2048)
                .unwrap(),
        ),
        curve => SigningKey::Ecdsa(
            EcdsaPrivateKey::try_generate(
                match curve {
                    "p256" => CurveId::P256,
                    "p384" => CurveId::P384,
                    "p521" => CurveId::P521,
                    _ => panic!(),
                },
                &mut OsRng,
            )
            .unwrap(),
        ),
    };
    let (signer, pem) = match &key {
        SigningKey::Rsa(k) if kind.starts_with("pss") => {
            use straumr_crypto::{der::*, hash::HashId};
            let signer = CertSigner::RsaPss(
                k,
                match kind {
                    "pss256" => HashId::Sha256,
                    "pss384" => HashId::Sha384,
                    "pss512" => HashId::Sha512,
                    _ => unreachable!(),
                },
            );
            // Give OpenSSL the same PSS restrictions in PrivateKeyInfo and SPKI.
            let spki = signer.public_key().to_spki_der();
            let mut seq = Reader::new(&spki).read_sequence().unwrap();
            let alg = encode_sequence(seq.read_tlv(0x30).unwrap());
            let der = encode_sequence(
                &[
                    encode_integer(&[0]),
                    alg,
                    encode_octet_string(&k.to_pkcs1_der()),
                ]
                .concat(),
            );
            (
                signer,
                pem_encode_secret(straumr_crypto::der::PemLabel::PrivateKey, &der),
            )
        }
        SigningKey::MlDsa(k) => (CertSigner::MlDsa(k), k.to_pkcs8_pem()),
        SigningKey::Rsa(k) => (CertSigner::Rsa(k), k.to_pkcs8_pem()),
        SigningKey::Ecdsa(k) => (CertSigner::Ecdsa(k), k.to_pkcs8_pem()),
        _ => panic!(),
    };
    let cert = Issuer::self_signed(
        signer,
        Profile::new(
            &DistinguishedName::common_name("localhost"),
            &signer.public_key(),
            &validity(),
            1,
            straumr_pki::x509::DeclaredRole::EndEntity,
        )
        .with_names(&straumr_pki::x509::GeneralName::hosts(["localhost"]).unwrap())
        .unwrap(),
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der()).unwrap();
    (key, cert, pem.to_string(), roots)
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
        rng: &mut impl CryptoRng,
    ) -> Result<Self, straumr_pki::issue::IssueError> {
        let key = EcdsaPrivateKey::try_generate(CurveId::P256, rng).map_err(Error::Entropy)?;
        let certificate = Issuer::self_signed(
            CertSigner::Ecdsa(&key),
            Profile::new(
                &DistinguishedName::common_name("localhost"),
                &CertSigner::Ecdsa(&key).public_key(),
                dates,
                1,
                straumr_pki::x509::DeclaredRole::EndEntity,
            )
            .with_names(&straumr_pki::x509::GeneralName::hosts(["localhost"])?)?,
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
        rng: &mut impl CryptoRng,
    ) -> Result<Self, straumr_pki::issue::IssueError> {
        let names = straumr_pki::ReferenceName::parse_hosts(names)?;
        let (certificate, key) = Certificate::loopback_server_with_rng(dates, &names, rng)?;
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
        roots.add_der(self.certificate.to_der()).unwrap();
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
        (validity().not_before(), validity().not_after()),
        (begins, ends)
    );
}

#[test]
fn certificate_builders_propagate_entropy_failure() {
    use straumr_crypto::rng::RngError;
    struct NoneAvailable;
    impl CryptoRng for NoneAvailable {}
    impl straumr_crypto::rng::RngCore for NoneAvailable {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable,
            ))
        }
    }
    for result in [
        ServerCertificate::localhost_with(&validity(), &mut NoneAvailable),
        ServerCertificate::loopback_with(&[], &validity(), &mut NoneAvailable),
    ] {
        assert!(matches!(
            result,
            Err(straumr_pki::issue::IssueError::Invalid(Error::Entropy(
                RngError::Entropy(straumr_base::entropy::EntropyError::Unavailable)
            )))
        ));
    }
}

use straumr_pki::issue::{Issuer, Profile};
