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

// Only the calling test knows whether system-trust is enabled. Enabling
// it on this fixture would change the feature sets under test.
#[doc(hidden)]
pub use straumr_pki as __pki;
#[doc(hidden)]
pub use straumr_test_support::TestMachine;

/// Load system trust within on_test_machine, checking the bundle at use.
#[macro_export]
macro_rules! test_trust {
    ($machine:expr, $roots:expr) => {{
        $crate::TestMachine::check($machine);
        $crate::__pki::SystemTrust::with_extra_roots($roots).unwrap()
    }};
}

/// A localhost client with the caller's trust and the public policy.
pub fn localhost_client(trust: Trust) -> straumr_tls::tls::ClientTarget {
    use straumr_tls::tls::{ClientConfig, ClientPolicy};
    ClientConfig::builder(ClientPolicy::public(), trust)
        .server_name("localhost")
        .build()
        .unwrap()
}

pub struct Loopback {
    pub client: straumr_tls::tls::ClientTarget,
    pub server: straumr_tls::tls::ServerConfig,
}

/// For transport tests that deliberately bypass certificate verification.
pub fn unverified_loopback() -> Loopback {
    use straumr_tls::tls::{ServerConfig, ServerPolicy};
    let client = localhost_client(Trust::dangerously_accept_invalid_certificates());
    let identity = ServerCertificate::loopback(&[]).identity();
    let server = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    Loopback { client, server }
}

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

/// The key and, for restricted RSA, the signature hash of a test identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Ec(CurveId),
    Rsa,
    Pss(straumr_crypto::hash::HashId),
    MlDsa(straumr_crypto::mldsa::ParameterSet),
}

/// The certificate, private key and matching trust for an OpenSSL interop case.
pub fn identity(kind: KeyKind) -> (SigningKey, Certificate, String, RootCertStore) {
    use straumr_crypto::mldsa::MlDsaPrivateKey;
    let key = match kind {
        KeyKind::MlDsa(set) => {
            SigningKey::MlDsa(MlDsaPrivateKey::try_generate(set, &mut OsRng).unwrap())
        }
        KeyKind::Rsa | KeyKind::Pss(_) => SigningKey::Rsa(
            straumr_crypto::keys::PrivateKeyReadOptions::new()
                .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
                .read_pem_as::<RsaPrivateKey>(straumr_test_base::pem::RSA_2048)
                .unwrap(),
        ),
        KeyKind::Ec(curve) => {
            SigningKey::Ecdsa(EcdsaPrivateKey::try_generate(curve, &mut OsRng).unwrap())
        }
    };
    let (signer, pem) = match (&key, kind) {
        (SigningKey::Rsa(k), KeyKind::Pss(hash)) => {
            use straumr_crypto::der::*;
            let signer = CertSigner::RsaPss(k, hash);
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
        (SigningKey::MlDsa(k), _) => (CertSigner::MlDsa(k), k.to_pkcs8_pem()),
        (SigningKey::Rsa(k), _) => (CertSigner::Rsa(k), k.to_pkcs8_pem()),
        (SigningKey::Ecdsa(k), _) => (CertSigner::Ecdsa(k), k.to_pkcs8_pem()),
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
        let key = EcdsaPrivateKey::try_generate(CurveId::P256, rng).map_err(Error::from)?;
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
