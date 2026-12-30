//! Round trips through the public [`Connection`] for the per-configuration
//! policy knobs: the RSA key-size floor, server cipher-suite selection and
//! the fatal alerts a rejected certificate produces.
//!
//! The harness draws entropy from `rng::OsRng`, so the module needs `std`.

pub(super) use crate::test_dates::validity;
use crate::tls::refusal::expect::*;
use alloc::vec;
use alloc::vec::Vec;

use crate::tls::{
    AlertDescription, CertificateVerification, ClientConfig, ClientConfigBuilder, ClientPolicy,
    Connection, Error, Identity, ProtocolVersion, RootCertStore, ServerConfig, ServerConfigBuilder,
    ServerIdentity, ServerPolicy, SigningKey, Trust,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
use straumr_crypto::rsa::RsaPrivateKey;

pub(super) const HOST: &str = "tls.example";

/// Fixed verification clock inside every fixture's validity window.
pub(super) fn now() -> Time {
    Time::utc(2030, 6, 1, 0, 0, 0)
}

/// A deterministic P-256 key.
pub(super) fn ecdsa_key(seed: &[u8]) -> EcdsaPrivateKey {
    let mut rng = crate::test_util::drbg(seed, b"nonce");
    EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap()
}

/// Two RSA keys of 1024 bits, less than the default policy takes.
pub(super) fn small_rsa_keys() -> [RsaPrivateKey; 2] {
    let keys = [
        include_str!("../../../testdata/rsa1024_test_a.pem"),
        include_str!("../../../testdata/rsa1024_test_b.pem"),
    ]
    .map(|pem| {
        straumr_crypto::keys::PrivateKeyReadOptions::new()
            .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
            .read_pem_as::<RsaPrivateKey>(pem)
            .unwrap()
    });
    assert!(keys.iter().all(|key| key.modulus().bit_len() == 1024));
    assert_ne!(keys[0].modulus(), keys[1].modulus());
    keys
}

/// Self-signed leaf for [`HOST`] over `signer`, as DER.
pub(super) fn self_signed(signer: &CertSigner, validity: &Validity) -> Vec<u8> {
    Certificate::self_signed_general(
        signer,
        &DistinguishedName::common_name(HOST),
        validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[HOST],
    )
    .unwrap()
    .to_der()
    .to_vec()
}

/// A trust store holding exactly `der`.
pub(super) fn roots_of(der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(der).unwrap();
    roots
}

/// Server builder for `version` with the given identity.
pub(super) fn server_builder(
    min: ProtocolVersion,
    max: ProtocolVersion,
    chain: Vec<Vec<u8>>,
    key: SigningKey,
) -> ServerConfigBuilder {
    ServerConfig::builder(ServerPolicy::public(), Identity::new(chain, key).unwrap())
        .policy(|p| p.between(min, max))
}

/// Client builder for `min..=max` that verifies against `roots` at [`now`].
pub(super) fn verifying_client(
    min: ProtocolVersion,
    max: ProtocolVersion,
    roots: RootCertStore,
) -> ClientConfigBuilder {
    ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .policy(|p| p.between(min, max))
        .server_name(HOST)
        .verification_time(now())
}

/// Client builder for `min..=max` with verification off.
pub(super) fn unverifying_client(
    min: ProtocolVersion,
    max: ProtocolVersion,
) -> ClientConfigBuilder {
    ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.between(min, max))
    .server_name(HOST)
}

use crate::tls::pair::{self, End, Endpoint, run};

/// A 1024-bit RSA server certificate is refused under the default 2048-bit
/// floor, and accepted once the client opts in with `min_rsa_key_bits` -
/// for TLS 1.3 (`CertificateVerify`) and TLS 1.2 (`ServerKeyExchange`). The
/// override is per configuration: a second client without it still refuses.
#[test]
fn min_rsa_key_bits_admits_small_rsa_keys_per_config() {
    let [key, _] = small_rsa_keys();
    let leaf = self_signed(&CertSigner::Rsa(&key), &validity());
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let server_cfg = server_builder(v, v, vec![leaf.clone()], SigningKey::Rsa(key.clone()))
            .policy(|p| p.with_rsa_from(1024))
            .build()
            .unwrap();

        let strict = verifying_client(v, v, roots_of(&leaf)).build().unwrap();
        let mut client = Connection::client(&strict).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(
            why(out.client.clone()),
            Fault::at(Reason::DisallowedKey, crate::tls::ChainIndex(0)),
            "{v:?}: {:?}",
            out.client
        );
        assert!(
            matches!(
                out.server,
                Err(Error::AlertReceived(AlertDescription::BadCertificate))
            ),
            "{v:?}: {:?}",
            out.server
        );

        let relaxed = verifying_client(v, v, roots_of(&leaf))
            .policy(|p| p.with_rsa_from(1024))
            .build()
            .unwrap();
        assert_eq!(relaxed.engines.common.rules.signatures().min_rsa_bits, 1024);
        let mut client = Connection::client(&relaxed).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        out.client.unwrap();
        out.server.unwrap();
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_version(), Some(v));
    }
}

/// The floor also governs client certificates a server verifies (mTLS).
#[test]
fn min_rsa_key_bits_applies_to_client_certificates() {
    let server_key = ecdsa_key(b"mtls-server");
    let server_leaf = self_signed(&CertSigner::Ecdsa(&server_key), &validity());
    let [_, client_key] = small_rsa_keys();
    let client_leaf = self_signed(&CertSigner::Rsa(&client_key), &validity());
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        for (relax, ok) in [(false, false), (true, true)] {
            let mut b = server_builder(
                v,
                v,
                vec![server_leaf.clone()],
                SigningKey::Ecdsa(server_key.clone()),
            )
            .client_auth(
                crate::tls::ClientAuth::new(
                    roots_of(&client_leaf),
                    crate::tls::ClientAuthMode::Required,
                )
                .unwrap(),
            )
            .verification_time(now());
            if relax {
                b = b.policy(|p| p.with_rsa_from(1024));
            }
            let server_cfg = b.build().unwrap();
            let client_cfg = unverifying_client(v, v)
                .identity(
                    Identity::new(
                        vec![client_leaf.clone()],
                        SigningKey::Rsa(client_key.clone()),
                    )
                    .unwrap(),
                )
                .policy(|p| p.with_rsa_from(1024))
                .build()
                .unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&server_cfg);
            let out = run(&mut client, &mut server);
            if ok {
                out.server.unwrap();
                out.client.unwrap();
                assert!(server.is_handshake_complete());
            } else {
                let refusal = out.refused_by(End::Server, AlertDescription::BadCertificate);
                assert_eq!(
                    why_err(refusal),
                    Fault::at(Reason::DisallowedKey, crate::tls::ChainIndex(0)),
                    "{v:?}"
                );
            }
        }
    }
}

/// A P-256 server identity for [`HOST`].
fn ecdsa_identity() -> (Vec<Vec<u8>>, SigningKey) {
    let key = ecdsa_key(b"cipher-order-server");
    let leaf = self_signed(&CertSigner::Ecdsa(&key), &validity());
    (vec![leaf], SigningKey::Ecdsa(key))
}

/// A CA (P-256, self-signed) and a leaf for [`HOST`] it issued with
/// `serial` and `validity`, plus the leaf's key.
pub(super) struct CaFixture {
    pub(super) ca_key: EcdsaPrivateKey,
    pub(super) ca_name: DistinguishedName,
    ca_der: Vec<u8>,
}

impl CaFixture {
    pub(super) fn new(seed: &[u8]) -> Self {
        let ca_key = ecdsa_key(seed);
        // Named after the seed: two fixtures are two distinct CAs.
        let ca_name = DistinguishedName::common_name(core::str::from_utf8(seed).unwrap());
        let ca_der = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&ca_key),
            &ca_name,
            &validity(),
            1,
            crate::x509::DeclaredRole::Ca { path_len: None },
            &[],
        )
        .unwrap()
        .to_der()
        .to_vec();
        CaFixture {
            ca_key,
            ca_name,
            ca_der,
        }
    }

    /// A leaf for `name` under this CA.
    pub(super) fn issue(
        &self,
        seed: &[u8],
        name: &str,
        serial: u64,
        validity: &Validity,
    ) -> (Vec<u8>, SigningKey) {
        let key = ecdsa_key(seed);
        let public = straumr_crypto::keys::AnyPublicKey::Ecdsa(key.public_key());
        let der = self.certify(&public, name, serial, validity);
        (der, SigningKey::Ecdsa(key))
    }

    /// The same for a key of the caller's.
    pub(super) fn certify(
        &self,
        key: &straumr_crypto::keys::AnyPublicKey,
        name: &str,
        serial: u64,
        validity: &Validity,
    ) -> Vec<u8> {
        Certificate::issue_general(
            &CertSigner::Ecdsa(&self.ca_key),
            crate::x509::Issue {
                issuer: &self.ca_name,
                subject: &DistinguishedName::common_name(name),
                subject_key: key,
                validity,
                serial,
                role: crate::x509::DeclaredRole::EndEntity,
                dns_names: &[name],
            },
        )
        .unwrap()
        .to_der()
        .to_vec()
    }

    pub(super) fn roots(&self) -> RootCertStore {
        roots_of(&self.ca_der)
    }

    /// A CRL signed by this CA revoking `serial`.
    pub(super) fn crl_revoking(&self, serial: u8) -> crate::tls::CrlStore {
        let mut store = crate::tls::CrlStore::new();
        store.add_der(self.crl_der_revoking(serial)).unwrap();
        store
    }

    pub(super) fn crl_der_revoking(&self, serial: u8) -> Vec<u8> {
        let mut b = crate::x509::CrlBuilder::new(
            &self.ca_name,
            1.into(),
            Time::utc(2030, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            crate::x509::SerialNumber::from_magnitude(&[serial]),
            Time::utc(2030, 1, 2, 0, 0, 0),
            None,
        );
        let crl = b.sign(&CertSigner::Ecdsa(&self.ca_key)).unwrap();
        crl.to_der().to_vec()
    }

    /// An OCSP response for the certificate `leaf` signed by this CA.
    pub(super) fn ocsp(&self, leaf: &[u8], revoked: bool) -> Vec<u8> {
        use crate::x509::OcspResponseBuilder;
        let cert = Certificate::from_der(leaf.to_vec()).unwrap();
        let issuer = Certificate::from_der(self.ca_der.clone()).unwrap();
        let from = Time::utc(2030, 1, 1, 0, 0, 0);
        let until = Some(Time::utc(2033, 1, 1, 0, 0, 0));
        let builder = if revoked {
            OcspResponseBuilder::revoked(&cert, &issuer, from, until, from, None)
        } else {
            OcspResponseBuilder::good(&cert, &issuer, from, until)
        };
        builder
            .unwrap()
            .sign(&CertSigner::Ecdsa(&self.ca_key))
            .unwrap()
            .to_der()
            .to_vec()
    }
}

/// OpenSSL-generated 512-bit RSA self-signed certificate for [`HOST`]
/// (`openssl req -x509 -newkey rsa:512 -sha256`, CA:FALSE, serverAuth +
/// clientAuth, valid 2026-10-29..2046-10-24) and its PKCS#8 key.
const RSA512_CERT_PEM: &str = include_str!("../../../testdata/rsa512_selfsigned_cert.pem");
const RSA512_KEY_PEM: &str = straumr_test_support::pem::RSA_512;

/// End to end over TLS 1.2 (`ECDHE-RSA` with an `rsa_pkcs1_sha256`
/// `ServerKeyExchange`): a 512-bit RSA server certificate is refused by
/// default - the root still loads, but the chain signature fails the
/// 2048-bit policy floor - and by a client that lowered the floor only to
/// 1024, and accepted with `min_rsa_key_bits(512)`, both verifying and with
/// verification off. TLS 1.3 cannot carry such a key at all:
/// `rsa_pss_rsae_sha256` needs a modulus of at least 522 bits, and TLS 1.3
/// has no PKCS#1 v1.5 handshake signature to fall back to.
#[test]
fn min_rsa_key_bits_512_admits_openssl_512_bit_certificate() {
    let leaf = Certificate::from_pem(RSA512_CERT_PEM)
        .unwrap()
        .to_der()
        .to_vec();
    let key = straumr_crypto::keys::PrivateKeyReadOptions::new()
        .rsa_policy(straumr_crypto::rsa::RsaPolicy::LEGACY)
        .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
        .read_pem_as::<RsaPrivateKey>(RSA512_KEY_PEM)
        .unwrap();
    assert!(
        straumr_crypto::keys::PrivateKeyReadOptions::new()
            .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs8)
            .read_pem_as::<RsaPrivateKey>(RSA512_KEY_PEM)
            .is_err()
    );
    let v = ProtocolVersion::TLSv1_2;
    let server_cfg = server_builder(v, v, vec![leaf.clone()], SigningKey::Rsa(key))
        .policy(|p| p.with_rsa_from(512))
        .build()
        .unwrap();

    for (floor, ok) in [(None, false), (Some(1024), false), (Some(512), true)] {
        for verify in [true, false] {
            let mut b = if verify {
                verifying_client(v, v, roots_of(&leaf))
            } else {
                unverifying_client(v, v)
            };
            if let Some(bits) = floor {
                b = b.policy(|p| p.with_rsa_from(bits));
            }
            let client_cfg = b.build().unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&server_cfg);
            let out = run(&mut client, &mut server);
            if ok {
                out.server.unwrap();
                out.client.unwrap();
                assert!(client.is_handshake_complete() && server.is_handshake_complete());
                assert_eq!(client.negotiated_version(), Some(v));
            } else {
                assert_eq!(
                    why(out.client.clone()),
                    Fault::at(Reason::DisallowedKey, crate::tls::ChainIndex(0)),
                    "floor {floor:?} verify={verify}: {:?}",
                    out.client
                );
            }
        }
    }
}

/// A verifier that checks the peer against a policy of its own, for either
/// role, and keeps the verdict.
pub(super) struct Delegate {
    policy: crate::tls::CertificatePolicy,
    verdicts: std::sync::Mutex<Vec<Result<(), Error>>>,
}

impl Delegate {
    pub(super) fn new(policy: crate::tls::CertificatePolicy) -> alloc::sync::Arc<Self> {
        alloc::sync::Arc::new(Self {
            policy,
            verdicts: std::sync::Mutex::default(),
        })
    }
    /// The verdict of the only call, if there was one.
    pub(super) fn verdict(&self) -> Option<Result<(), Error>> {
        let verdicts = self.verdicts.lock().unwrap();
        assert!(verdicts.len() <= 1);
        verdicts.first().cloned()
    }
}

impl crate::tls::CertificateVerifier for Delegate {
    #[expect(
        clippy::unwrap_in_result,
        reason = "A poisoned fixture lock must fail the test"
    )]
    fn verify(
        &self,
        peer: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        let verdict = peer
            .verify_with(&self.policy)
            .map(|_| ())
            .map_err(Error::from);
        self.verdicts.lock().unwrap().push(verdict.clone());
        Ok(verdict?)
    }
}

/// A CA, one leaf of it for [`HOST`] with serial 70, and handshakes about it.
pub(super) struct Stapling {
    pub(super) ca: CaFixture,
    pub(super) leaf: Vec<u8>,
    pub(super) key: SigningKey,
}

const V13: ProtocolVersion = ProtocolVersion::TLSv1_3;

impl Stapling {
    pub(super) fn new(seed: &[u8]) -> Self {
        let ca = CaFixture::new(seed);
        let (leaf, key) = ca.issue(b"stapling-leaf", HOST, 70, &validity());
        Self { ca, leaf, key }
    }

    /// A server that staples `crl`, readable or not.
    pub(super) fn server(&self, crl: Option<Vec<u8>>) -> ServerConfig {
        let server = server_builder(
            ProtocolVersion::TLSv1_2,
            V13,
            vec![self.leaf.clone()],
            self.key.clone(),
        );
        server.with_unchecked_crl(crl).build().unwrap()
    }

    /// Trusts the CA and asks for a CRL.
    pub(super) fn client(&self) -> ClientConfigBuilder {
        verifying_client(V13, V13, self.ca.roots()).request_stapled_crl(true)
    }

    /// Trusts the leaf itself, which leaves its issuer's CRLs unconsulted.
    fn pinned(&self) -> ClientConfigBuilder {
        verifying_client(V13, V13, roots_of(&self.leaf)).request_stapled_crl(true)
    }

    fn list(&self, serial: u8) -> crate::x509::CrlBuilder {
        let from = Time::utc(2030, 1, 1, 0, 0, 0);
        let until = Time::utc(2099, 1, 1, 0, 0, 0);
        let mut list =
            crate::x509::CrlBuilder::new(&self.ca.ca_name, 1.into(), from, until).unwrap();
        list.revoke(
            crate::x509::SerialNumber::from_magnitude(&[serial]),
            from,
            None,
        );
        list
    }
    fn signed(&self, list: crate::x509::CrlBuilder) -> Vec<u8> {
        let crl = list.sign(&CertSigner::Ecdsa(&self.ca.ca_key)).unwrap();
        crl.to_der().to_vec()
    }
    pub(super) fn crl(&self, serial: u8) -> Vec<u8> {
        self.signed(self.list(serial))
    }
    /// One that was current until some months before [`now`].
    pub(super) fn expired_crl(&self) -> Vec<u8> {
        let month = |month| Time::utc(2030, month, 1, 0, 0, 0);
        let list = crate::x509::CrlBuilder::new(&self.ca.ca_name, 1.into(), month(1), month(2));
        self.signed(list.unwrap())
    }
    /// One without a nextUpdate.
    pub(super) fn undated_crl(&self, serial: u8) -> Vec<u8> {
        self.signed(self.list(serial).undated())
    }
}

pub(super) fn connect(
    client: ClientConfigBuilder,
    server: &ServerConfig,
) -> (Result<(), Error>, Connection) {
    let mut client = Connection::client(&client.build().unwrap()).unwrap();
    let out = run(&mut client, &mut Connection::server(server));
    (out.client, client)
}

/// A CRL store as an application configures it.
pub(super) fn store_of(crl: Vec<u8>) -> crate::tls::CrlStore {
    let mut store = crate::tls::CrlStore::new();
    store.add_der(crl).unwrap();
    store
}

mod alerts;
mod stapling;
mod suites;
mod verification;
