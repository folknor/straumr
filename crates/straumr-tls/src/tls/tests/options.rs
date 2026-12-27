//! Round trips through the public [`Connection`] for the per-configuration
//! policy knobs: the RSA key-size floor, server cipher-suite selection and
//! the fatal alerts a rejected certificate produces.
//!
//! The harness draws entropy from `rng::OsRng`, so the module needs `std`.

use crate::tls::SupportedCipherSuite;
use crate::tls::refusal::expect::*;
use alloc::vec;
use alloc::vec::Vec;

use crate::tls::{
    AlertDescription, CertificateVerification, ClientConfig, ClientConfigBuilder, ClientPolicy,
    Connection, Error, Identity, Negotiated, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConfigBuilder, ServerIdentity, ServerPolicy, SigningKey, Trust,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use straumr_crypto::rsa::BoxedRsaPrivateKey;

pub(super) const HOST: &str = "tls.example";

/// Fixed verification clock inside every fixture's validity window.
pub(super) fn now() -> Time {
    Time::utc(2030, 6, 1, 0, 0, 0)
}

pub(super) fn validity() -> Validity {
    Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    )
}

/// A deterministic P-256 key.
pub(super) fn ecdsa_key(seed: &[u8]) -> BoxedEcdsaPrivateKey {
    let mut rng = crate::test_util::drbg(seed, b"nonce");
    BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap()
}

/// Two RSA keys of 1024 bits, less than the default policy takes.
pub(super) fn small_rsa_keys() -> [BoxedRsaPrivateKey; 2] {
    let keys = [
        include_str!("../../../testdata/rsa1024_test_a.pem"),
        include_str!("../../../testdata/rsa1024_test_b.pem"),
    ]
    .map(|pem| BoxedRsaPrivateKey::from_pkcs1_pem(pem).unwrap());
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
        false,
        &[HOST],
    )
    .unwrap()
    .to_der()
    .to_vec()
}

/// A trust store holding exactly `der`.
pub(super) fn roots_of(der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(der.to_vec()).unwrap();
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

use crate::tls::pair::run;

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
            Fault::at(Reason::DisallowedKey, 0),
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
        assert_eq!(relaxed.engines.common.signature_policy.min_rsa_bits, 1024);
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
            .client_auth(crate::tls::ClientAuth::new(roots_of(&client_leaf), true).unwrap())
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
            assert_eq!(
                out.server.is_ok(),
                ok,
                "{v:?} relax={relax}: {:?}",
                out.server
            );
            if ok {
                assert!(server.is_handshake_complete());
            }
        }
    }
}

const TLS13_AES_128: SupportedCipherSuite = SupportedCipherSuite::Aes128GcmSha256;
const TLS13_AES_256: SupportedCipherSuite = SupportedCipherSuite::Aes256GcmSha384;
const TLS13_CHACHA20: SupportedCipherSuite = SupportedCipherSuite::ChaCha20Poly1305Sha256;
const ECDSA_AES_128: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaAes128GcmSha256;
const ECDSA_AES_256: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaAes256GcmSha384;
const ECDSA_CHACHA20: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaChaCha20Poly1305Sha256;

/// A P-256 server identity for [`HOST`].
fn ecdsa_identity() -> (Vec<Vec<u8>>, SigningKey) {
    let key = ecdsa_key(b"cipher-order-server");
    let leaf = self_signed(&CertSigner::Ecdsa(&key), &validity());
    (vec![leaf], SigningKey::Ecdsa(key))
}

/// Runs one handshake between `server_cfg` and `client_cfg` and returns
/// the suite both sides agreed on, or the server's error.
#[expect(
    clippy::unwrap_in_result,
    reason = "The fixture client must construct before negotiation can be checked"
)]
fn negotiate(
    server_cfg: &ServerConfig,
    client_cfg: &ClientConfig,
) -> Result<SupportedCipherSuite, Error> {
    let mut client = Connection::client(client_cfg).unwrap();
    let mut server = Connection::server(server_cfg);
    let out = run(&mut client, &mut server);
    out.server?;
    out.client.unwrap();
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    let suite = server.negotiated_cipher_suite().unwrap();
    assert_eq!(client.negotiated_cipher_suite(), Some(suite));
    Ok(suite)
}

/// TLS 1.3 and TLS 1.2 servers prefer their own cipher order by default.
/// `ServerPolicy::follow_client_cipher_order` selects the client's order
/// (OpenSSL's default, PHP's `honor_cipher_order = false`).
#[test]
fn server_can_follow_the_client_cipher_order() {
    let (chain, key) = ecdsa_identity();
    for (v, server_list, client_list) in [
        (
            ProtocolVersion::TLSv1_3,
            &[TLS13_AES_128, TLS13_AES_256, TLS13_CHACHA20][..],
            &[TLS13_AES_256, TLS13_CHACHA20, TLS13_AES_128][..],
        ),
        (
            ProtocolVersion::TLSv1_2,
            &[ECDSA_AES_128, ECDSA_AES_256, ECDSA_CHACHA20][..],
            &[ECDSA_AES_256, ECDSA_CHACHA20, ECDSA_AES_128][..],
        ),
    ] {
        let client_cfg = unverifying_client(v, v)
            .policy(|p| p.cipher_suites(client_list))
            .build()
            .unwrap();
        for (server_order, expect) in [(true, server_list[0]), (false, client_list[0])] {
            // With an explicit server list...
            let server_cfg = server_builder(v, v, chain.clone(), key.clone())
                .policy(|p| p.cipher_suites(server_list))
                .policy(|p| {
                    if server_order {
                        p
                    } else {
                        p.follow_client_cipher_order()
                    }
                })
                .build()
                .unwrap();
            assert_eq!(
                negotiate(&server_cfg, &client_cfg).unwrap(),
                expect,
                "{v:?} server_order={server_order}"
            );
        }
        // ...and with the engine's built-in order: the client's first choice
        // wins once the server follows the client.
        let server_cfg = server_builder(v, v, chain.clone(), key.clone())
            .policy(ServerPolicy::follow_client_cipher_order)
            .build()
            .unwrap();
        assert_eq!(negotiate(&server_cfg, &client_cfg).unwrap(), client_list[0]);
    }
    assert!(!ServerPolicy::default().follows_client_order());
}

/// The same switch through a version-spanning server (the deferred engine
/// that picks TLS 1.2 or 1.3 from the ClientHello).
#[test]
fn auto_server_follows_the_client_cipher_order() {
    let (chain, key) = ecdsa_identity();
    let server_cfg = server_builder(
        ProtocolVersion::TLSv1_2,
        ProtocolVersion::TLSv1_3,
        chain,
        key,
    )
    .policy(ServerPolicy::follow_client_cipher_order)
    .build()
    .unwrap();
    for (v, client_list) in [
        (
            ProtocolVersion::TLSv1_3,
            &[TLS13_CHACHA20, TLS13_AES_128][..],
        ),
        (
            ProtocolVersion::TLSv1_2,
            &[ECDSA_CHACHA20, ECDSA_AES_128][..],
        ),
    ] {
        let client_cfg = unverifying_client(v, v)
            .policy(|p| p.cipher_suites(client_list))
            .build()
            .unwrap();
        assert_eq!(negotiate(&server_cfg, &client_cfg).unwrap(), client_list[0]);
    }
}

/// The policy's cipher suites restrict the TLS 1.2 server too. It used
/// to ignore that restriction and negotiate AES-128-GCM with a client
/// offering both suites even when configured for AES-256-GCM only.
#[test]
fn tls12_server_honours_cipher_suites_restriction() {
    let (chain, key) = ecdsa_identity();
    let v = ProtocolVersion::TLSv1_2;
    let server_cfg = server_builder(v, v, chain.clone(), key.clone())
        .policy(|p| p.cipher_suites(&[ECDSA_AES_256]))
        .build()
        .unwrap();

    let both = unverifying_client(v, v)
        .policy(|p| p.cipher_suites(&[ECDSA_AES_128, ECDSA_AES_256]))
        .build()
        .unwrap();
    assert_eq!(negotiate(&server_cfg, &both).unwrap(), ECDSA_AES_256);

    // A client offering only an excluded suite is refused, and told so.
    let excluded = unverifying_client(v, v)
        .policy(|p| p.cipher_suites(&[ECDSA_AES_128]))
        .build()
        .unwrap();
    let mut client = Connection::client(&excluded).unwrap();
    let mut server = Connection::server(&server_cfg);
    let out = run(&mut client, &mut server);
    assert_eq!(
        out.server,
        Err(Error::NothingInCommon(Negotiated::CipherSuite))
    );
    // All that the client knows is the alert and what it had offered.
    let Err(Error::OfferRefused(refusal)) = out.client else {
        panic!("{:?}", out.client)
    };
    assert_eq!(refusal.alert(), AlertDescription::HandshakeFailure);
    assert_eq!(refusal.offer(), excluded.offer());
    assert_eq!(refusal.after_retry(), None);

    // Fail closed: a list naming no suite this engine implements.
    let tls13_only = server_builder(v, v, chain, key)
        .policy(|p| p.cipher_suites(&[TLS13_AES_128]))
        .build();
    assert_eq!(
        tls13_only.err(),
        Some(crate::tls::ConfigError::NoUsableCipherSuites)
    );
}

/// A version-spanning server whose suite list covers only one version
/// negotiates that version - without a TLS 1.3 downgrade sentinel when the
/// list has no TLS 1.3 suite, which a 1.3-capable client would otherwise
/// abort on - and a list covering neither fails at construction.
#[test]
fn version_spanning_server_follows_its_suite_list() {
    let (chain, key) = ecdsa_identity();
    let (lo, hi) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    let default_client = unverifying_client(lo, hi).build().unwrap();

    let only12 = server_builder(lo, hi, chain.clone(), key.clone())
        .policy(|p| p.cipher_suites(&[ECDSA_AES_256]))
        .build()
        .unwrap();
    assert_eq!(only12.versions(), &[lo]);
    assert_eq!(only12.cipher_suites().collect::<Vec<_>>(), [ECDSA_AES_256]);
    assert!(only12.key_exchange_groups().iter().all(|g| g.in_tls12()));
    assert!(only12.requires_extended_master_secret());
    let mut client = Connection::client(&default_client).unwrap();
    let mut server = Connection::server(&only12);
    let out = run(&mut client, &mut server);
    out.client.unwrap();
    out.server.unwrap();
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(server.negotiated_cipher_suite(), Some(ECDSA_AES_256));

    let only13 = server_builder(lo, hi, chain.clone(), key.clone())
        .policy(|p| p.cipher_suites(&[TLS13_AES_256]))
        .build()
        .unwrap();
    assert_eq!(only13.versions(), &[hi]);
    assert_eq!(only13.cipher_suites().collect::<Vec<_>>(), [TLS13_AES_256]);
    assert_eq!(negotiate(&only13, &default_client).unwrap(), TLS13_AES_256);
    let client12 = unverifying_client(lo, lo).build().unwrap();
    assert!(negotiate(&only13, &client12).is_err());

    let neither = server_builder(lo, hi, chain, key)
        .policy(|p| p.cipher_suites(&[]))
        .build();
    assert_eq!(
        neither.err(),
        Some(crate::tls::ConfigError::NoUsableCipherSuites)
    );
}

/// A CA (P-256, self-signed) and a leaf for [`HOST`] it issued with
/// `serial` and `validity`, plus the leaf's key.
pub(super) struct CaFixture {
    pub(super) ca_key: BoxedEcdsaPrivateKey,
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
            true,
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
            &self.ca_name,
            &DistinguishedName::common_name(name),
            key,
            validity,
            serial,
            false,
            &[name],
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

/// A client whose built-in verification rejects the server
/// certificate sends the alert OpenSSL / rustls would - `unknown_ca`,
/// `certificate_expired`, `certificate_revoked`, `bad_certificate` - and
/// the server reports exactly that alert instead of an unexpected EOF.
#[test]
fn client_verification_failures_send_matching_alerts() {
    let ca = CaFixture::new(b"alert-ca");
    let other_ca = CaFixture::new(b"alert-other-ca");
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    );
    let not_yet = Validity::new(
        Time::utc(2031, 1, 1, 0, 0, 0),
        Time::utc(2040, 1, 1, 0, 0, 0),
    );
    let (good, good_key) = ca.issue(b"alert-leaf", HOST, 77, &validity());
    let (old, old_key) = ca.issue(b"alert-leaf-old", HOST, 78, &expired);
    let (young, young_key) = ca.issue(b"alert-leaf-young", HOST, 79, &not_yet);
    let (wrong_name, wrong_key) = ca.issue(b"alert-leaf-name", "other.example", 80, &validity());
    let self_signed_leaf = self_signed(&CertSigner::Ecdsa(&ecdsa_key(b"alert-ss")), &validity());

    struct Case {
        what: &'static str,
        chain: Vec<Vec<u8>>,
        key: SigningKey,
        roots: RootCertStore,
        crls: Option<crate::tls::CrlStore>,
        local: Error,
        alert: AlertDescription,
    }
    let cases = [
        Case {
            what: "issuer not trusted",
            chain: vec![good.clone()],
            key: good_key.clone(),
            roots: other_ca.roots(),
            crls: None,
            local: refused(Reason::UnknownIssuer),
            alert: AlertDescription::UnknownCa,
        },
        Case {
            what: "untrusted self-signed leaf",
            chain: vec![self_signed_leaf],
            key: SigningKey::Ecdsa(ecdsa_key(b"alert-ss")),
            roots: ca.roots(),
            crls: None,
            local: refused(Reason::SelfSigned),
            alert: AlertDescription::UnknownCa,
        },
        Case {
            what: "expired",
            chain: vec![old],
            key: old_key,
            roots: ca.roots(),
            crls: None,
            local: refused(Reason::Expired),
            alert: AlertDescription::CertificateExpired,
        },
        Case {
            what: "not yet valid",
            chain: vec![young],
            key: young_key,
            roots: ca.roots(),
            crls: None,
            local: refused(Reason::Expired),
            alert: AlertDescription::CertificateExpired,
        },
        Case {
            what: "revoked by CRL",
            chain: vec![good.clone()],
            key: good_key.clone(),
            roots: ca.roots(),
            crls: Some(ca.crl_revoking(77)),
            local: refused(Reason::Revoked),
            alert: AlertDescription::CertificateRevoked,
        },
        Case {
            what: "host name mismatch",
            chain: vec![wrong_name],
            key: wrong_key,
            roots: ca.roots(),
            crls: None,
            local: refused(Reason::NameMismatch),
            alert: AlertDescription::BadCertificate,
        },
    ];
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        for case in &cases {
            let server_cfg = server_builder(v, v, case.chain.clone(), case.key.clone())
                .build()
                .unwrap();
            let mut b = verifying_client(v, v, case.roots.clone());
            if let Some(crls) = &case.crls {
                b = b.crls(crls.clone());
            }
            let client_cfg = b.build().unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&server_cfg);
            let out = run(&mut client, &mut server);
            assert_eq!(out.client, Err(case.local.clone()), "{v:?} {}", case.what);
            assert_eq!(case.local.certificate().unwrap().alert(), case.alert);
            assert_eq!(
                out.server,
                Err(Error::AlertReceived(case.alert)),
                "{v:?} {}",
                case.what
            );
        }
        // Control: the good chain under the right roots completes.
        let server_cfg = server_builder(v, v, vec![good.clone()], good_key.clone())
            .build()
            .unwrap();
        let client_cfg = verifying_client(v, v, ca.roots()).build().unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        out.client.unwrap();
        out.server.unwrap();
    }
}

/// The hostname exemption drops the name comparison and nothing else: with
/// the built-in verification a certificate for another name passes, and one
/// that has any other fault as well is refused for that fault.
#[test]
fn hostname_exemption_forgives_the_name_alone() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    const OTHER: &str = "other.example";
    let ca = CaFixture::new(b"exempt-ca");
    let stranger = CaFixture::new(b"exempt-stranger");
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    );
    let (leaf, key) = ca.issue(b"exempt-leaf", OTHER, 90, &validity());
    let (old, old_key) = ca.issue(b"exempt-old", OTHER, 91, &expired);
    let staple = |revoked: bool| ca.ocsp(&leaf, revoked);
    // The versions of the client and the server. The last pair downgrades.
    for (min, max, server_max) in [
        (TLSv1_2, TLSv1_2, TLSv1_2),
        (TLSv1_3, TLSv1_3, TLSv1_3),
        (TLSv1_2, TLSv1_3, TLSv1_2),
    ] {
        let connect = |client: ClientConfigBuilder, chain: &[u8], key: &SigningKey, staple| {
            let mut server = server_builder(TLSv1_2, server_max, vec![chain.to_vec()], key.clone());
            if let Some(staple) = staple {
                server = server.staple(|own| own.stapled_ocsp_response(staple));
            }
            let mut client = Connection::client(&client.build().unwrap()).unwrap();
            let mut server = Connection::server(&server.build().unwrap());
            let result = run(&mut client, &mut server).client;
            (
                result,
                server.peer_server_name().map(alloc::string::String::from),
            )
        };
        let strict = |roots| verifying_client(min, max, roots);
        let exempt = |roots| {
            let trust = Trust::roots(roots).unwrap();
            unverifying_client(min, max)
                .trust(trust.dangerously_accept_invalid_hostnames())
                .verification_time(now())
        };

        for good in [None, Some(staple(false))] {
            assert_eq!(
                why(connect(strict(ca.roots()), &leaf, &key, good.clone()).0),
                Fault::at(Reason::NameMismatch, 0)
            );
            let (result, sni) = connect(exempt(ca.roots()), &leaf, &key, good);
            assert_eq!(result, Ok(()));
            assert_eq!(sni.as_deref(), Some(HOST));
        }
        for (client, chain, key, staple, fault) in [
            (
                exempt(stranger.roots()),
                &leaf,
                &key,
                None,
                refused(Reason::UnknownIssuer),
            ),
            (
                exempt(ca.roots()),
                &old,
                &old_key,
                None,
                refused(Reason::Expired),
            ),
            (
                exempt(ca.roots()).crls(ca.crl_revoking(90)),
                &leaf,
                &key,
                None,
                refused(Reason::Revoked),
            ),
            (
                exempt(ca.roots()),
                &leaf,
                &key,
                Some(staple(true)),
                stapled(Reason::Revoked, 0, 0),
            ),
        ] {
            assert_eq!(connect(client, chain, key, staple).0, Err(fault));
        }

        // A second verifier is told that no name was compared.
        struct Told;
        impl crate::tls::CertificateVerifier for Told {
            fn verify(
                &self,
                peer: &crate::tls::PeerCertificates<'_>,
            ) -> Result<(), crate::tls::VerifierError> {
                assert_eq!(peer.verification, CertificateVerification::Chain);
                assert_eq!(
                    peer.server_name,
                    crate::tls::ReferenceName::parse(HOST).as_ref()
                );
                assert!(peer.name_exempt);
                Err(AlertDescription::AccessDenied.into())
            }
        }
        let told = exempt(ca.roots()).certificate_verifier(alloc::sync::Arc::new(Told));
        assert_eq!(
            connect(told, &leaf, &key, None).0,
            Err(by_alert(AlertDescription::AccessDenied))
        );

        // A copy of a strict configuration does not turn lax with its source.
        let base = strict(ca.roots()).build().unwrap();
        let lax = base.trust().clone().dangerously_accept_invalid_hostnames();
        let lax = base.to_builder().trust(lax);
        assert_eq!(connect(lax, &leaf, &key, None).0, Ok(()));
        assert_eq!(
            why(connect(base.to_builder(), &leaf, &key, None).0),
            Fault::at(Reason::NameMismatch, 0)
        );
    }
    assert!(matches!(
        Connection::client(
            &ClientConfig::builder(
                ClientPolicy::public(),
                Trust::roots(ca.roots())
                    .unwrap()
                    .dangerously_accept_invalid_hostnames()
            )
            .build()
            .unwrap()
        ),
        Err(Error::MissingServerName)
    ));
}

/// The same mapping on the server side of mTLS: an untrusted or expired
/// client certificate is answered with `unknown_ca` / `certificate_expired`.
#[test]
fn server_client_auth_failures_send_matching_alerts() {
    let ca = CaFixture::new(b"mtls-alert-ca");
    let other_ca = CaFixture::new(b"mtls-alert-other");
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    );
    let (server_leaf, server_key) = ca.issue(b"mtls-alert-server", HOST, 2, &validity());
    let (client_leaf, client_key) =
        ca.issue(b"mtls-alert-client", "client.example", 3, &validity());
    let (old_leaf, old_key) = ca.issue(b"mtls-alert-old", "client.example", 4, &expired);
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        for (what, roots, chain, key, local, alert) in [
            (
                "untrusted",
                other_ca.roots(),
                client_leaf.clone(),
                client_key.clone(),
                refused(Reason::UnknownIssuer),
                AlertDescription::UnknownCa,
            ),
            (
                "expired",
                ca.roots(),
                old_leaf.clone(),
                old_key.clone(),
                refused(Reason::Expired),
                AlertDescription::CertificateExpired,
            ),
        ] {
            let server_cfg = server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
                .client_auth(crate::tls::ClientAuth::new(roots, true).unwrap())
                .verification_time(now())
                .build()
                .unwrap();
            let client_cfg = unverifying_client(v, v)
                .identity(Identity::new(vec![chain], key).unwrap())
                .build()
                .unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&server_cfg);
            let out = run(&mut client, &mut server);
            assert_eq!(out.server, Err(local), "{v:?} {what}");
            assert_eq!(out.client, Err(Error::AlertReceived(alert)), "{v:?} {what}");
        }
    }
}

/// What [`Recorder`] keeps of one call: chain, server name, `verification`,
/// `peer_is_server`.
type Seen = (
    Vec<Vec<u8>>,
    Option<crate::tls::ReferenceName>,
    CertificateVerification,
    bool,
);

/// A [`CertificateVerifier`](crate::tls::CertificateVerifier) that records
/// what it was shown and answers with a fixed verdict.
struct Recorder {
    verdict: Result<(), AlertDescription>,
    seen: std::sync::Mutex<Vec<Seen>>,
}

impl Recorder {
    fn new(verdict: Result<(), AlertDescription>) -> alloc::sync::Arc<Self> {
        alloc::sync::Arc::new(Recorder {
            verdict,
            seen: std::sync::Mutex::new(Vec::new()),
        })
    }
    fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl crate::tls::CertificateVerifier for Recorder {
    #[expect(
        clippy::unwrap_in_result,
        reason = "A poisoned fixture lock must fail the test independently of certificate verification"
    )]
    fn verify(
        &self,
        peer: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        self.seen.lock().unwrap().push((
            peer.chain.as_slice().to_vec(),
            peer.server_name.cloned(),
            peer.verification,
            peer.peer_is_server,
        ));
        Ok(self.verdict?)
    }
}

#[test]
fn client_name_is_required_for_verification_and_optional_otherwise() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    let (chain, key) = ecdsa_identity();
    for (min, max) in [(TLSv1_2, TLSv1_2), (TLSv1_3, TLSv1_3), (TLSv1_2, TLSv1_3)] {
        let base = ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
            .policy(|p| p.between(min, max))
            .build()
            .unwrap();
        assert!(matches!(
            Connection::client(&base),
            Err(Error::MissingServerName)
        ));
        let verifier = Recorder::new(Ok(()));
        let unchecked = base
            .to_builder()
            .trust(Trust::dangerously_accept_invalid_certificates())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&verifier))
            .build()
            .unwrap();
        let server = server_builder(min, min, chain.clone(), key.clone())
            .build()
            .unwrap();
        let mut client = Connection::client(&unchecked).unwrap();
        let mut peer = Connection::server(&server);
        let out = run(&mut client, &mut peer);
        out.client.unwrap();
        out.server.unwrap();
        assert_eq!(peer.peer_server_name(), None);
        assert_eq!(verifier.seen.lock().unwrap()[0].1, None);
        for name in ["", "[::1]", "010.0.0.1", "bad.example.."] {
            assert!(matches!(
                base.to_builder().server_name(name).build(),
                Err(crate::tls::ConfigError::InvalidServerName)
            ));
        }
    }
}

/// A custom verifier on the client picks the alert: with the built-in
/// verification off it is the whole decision, with it on it runs after
/// (and only if) the built-in checks pass.
#[test]
fn client_certificate_verifier_chooses_the_alert() {
    let ca = CaFixture::new(b"verifier-ca");
    let (leaf, key) = ca.issue(b"verifier-leaf", HOST, 9, &validity());
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let server_cfg = server_builder(v, v, vec![leaf.clone()], key.clone())
            .build()
            .unwrap();

        // Verification off: the verifier alone rejects, with its alert.
        let rejecter = Recorder::new(Err(AlertDescription::UnknownCa));
        let client_cfg = unverifying_client(v, v)
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&rejecter))
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(
            out.client,
            Err(by_alert(AlertDescription::UnknownCa)),
            "{v:?}"
        );
        assert_eq!(
            out.server,
            Err(Error::AlertReceived(AlertDescription::UnknownCa)),
            "{v:?}"
        );
        assert!(!client.is_handshake_complete() && !server.is_handshake_complete());
        let seen = rejecter.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0],
            (
                vec![leaf.clone()],
                crate::tls::ReferenceName::parse(HOST),
                CertificateVerification::Unchecked,
                true
            )
        );
        drop(seen);

        // Verification on and passing: the verifier sees what was checked
        // and its approval lets the handshake complete.
        let approver = Recorder::new(Ok(()));
        let client_cfg = verifying_client(v, v, ca.roots())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&approver))
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        out.client.unwrap();
        out.server.unwrap();
        assert_eq!(
            approver.seen.lock().unwrap()[0].2,
            CertificateVerification::ChainAndName
        );

        // Verification on and failing: the built-in alert wins and the
        // verifier is never consulted (it cannot override a rejection).
        let bystander = Recorder::new(Ok(()));
        let client_cfg = verifying_client(v, v, crate::tls::trust::a_strangers_root())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&bystander))
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(why(out.client.clone()), Fault::at(Reason::UnknownIssuer, 0));
        assert_eq!(bystander.calls(), 0);
    }
}

/// A server-side verifier refuses a client certificate the client-auth
/// roots accepted, with `access_denied`.
#[test]
fn server_certificate_verifier_chooses_the_alert() {
    let ca = CaFixture::new(b"srv-verifier-ca");
    let (server_leaf, server_key) = ca.issue(b"srv-verifier-server", HOST, 2, &validity());
    let (client_leaf, client_key) =
        ca.issue(b"srv-verifier-client", "client.example", 3, &validity());
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let verifier = Recorder::new(Err(AlertDescription::AccessDenied));
        let server_cfg = server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
            .client_auth(crate::tls::ClientAuth::new(ca.roots(), true).unwrap())
            .verification_time(now())
            .certificate_verifier(std::sync::Arc::<Recorder>::clone(&verifier))
            .build()
            .unwrap();
        let client_cfg = unverifying_client(v, v)
            .identity(Identity::new(vec![client_leaf.clone()], client_key.clone()).unwrap())
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(
            out.server,
            Err(by_alert(AlertDescription::AccessDenied)),
            "{v:?}"
        );
        assert_eq!(
            out.client,
            Err(Error::AlertReceived(AlertDescription::AccessDenied)),
            "{v:?}"
        );
        let seen = verifier.seen.lock().unwrap();
        assert_eq!(
            seen[0],
            (
                vec![client_leaf.clone()],
                None,
                CertificateVerification::Chain,
                false
            )
        );
    }
}

#[test]
fn closure_codes_cannot_turn_an_abort_into_eof_or_continuation() {
    use AlertDescription::{CloseNotify, InternalError, Unknown, UserCanceled};
    let v = ProtocolVersion::TLSv1_3;
    let (chain, key) = ecdsa_identity();
    let server_cfg = server_builder(v, v, chain, key).build().unwrap();
    for code in [CloseNotify, Unknown(0), UserCanceled, Unknown(90)] {
        let client_cfg = unverifying_client(v, v).build().unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(out.client, Ok(()));
        assert_eq!(out.server, Ok(()));
        client.abort_with_alert(code);
        assert_eq!(
            server.feed(&client.pop()),
            Err(Error::AlertReceived(InternalError))
        );

        let client_cfg = unverifying_client(v, v)
            .certificate_verifier(Recorder::new(Err(code)))
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);
        let out = run(&mut client, &mut server);
        assert_eq!(out.client, Err(by_alert(code)));
        assert_eq!(out.server, Err(Error::AlertReceived(InternalError)));
    }
}

/// `abort_with_alert` once the client has answered: the caller refuses the
/// connection for a reason of its own. The alert is queued behind the
/// client's final flight, protected, and the server reports it.
#[test]
fn abort_with_alert_after_handshake_reaches_the_peer() {
    let (chain, key) = ecdsa_identity();
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let server_cfg = server_builder(v, v, chain.clone(), key.clone())
            .build()
            .unwrap();
        let client_cfg = unverifying_client(v, v).build().unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg);

        // Run until the client has the server's certificate.
        client.drive().unwrap();
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        // TLS 1.3: the client is done; TLS 1.2: it awaits the server's
        // Finished, and reports no certificate yet. Either way its last
        // flight is queued but not yet sent.
        let done = v == ProtocolVersion::TLSv1_3;
        assert_eq!(client.is_handshake_complete(), done);
        assert_eq!(
            client
                .peer_certificates()
                .map(crate::tls::CertChain::as_slice),
            done.then_some(&chain[..])
        );
        client.abort_with_alert(AlertDescription::UnknownCa);
        // Idempotent; the connection refuses further use.
        client.abort_with_alert(AlertDescription::BadCertificate);
        assert!(matches!(client.drive(), Ok(crate::tls::Step::WantWrite)));
        let out = client.pop();
        assert!(matches!(client.drive(), Err(Error::InappropriateState)));
        assert!(matches!(client.feed(&[]), Err(Error::InappropriateState)));
        assert!(matches!(client.send(b"x"), Err(Error::InappropriateState)));

        assert_eq!(
            server.feed(&out),
            Err(Error::AlertReceived(AlertDescription::UnknownCa)),
            "{v:?}"
        );
    }
}

/// What a peer presented, certificates and staple, is reported once the
/// handshake has completed and not at any record before that, in either role.
/// After a refusal it never is, whoever refused and however late.
#[test]
fn what_a_peer_presented_is_reported_only_after_completion() {
    let denied = || by_alert(AlertDescription::AccessDenied);
    let ca = CaFixture::new(b"report-ca");
    let (server_leaf, server_key) = ca.issue(b"report-server", HOST, 2, &validity());
    let (client_leaf, client_key) = ca.issue(b"report-client", "client.example", 3, &validity());
    let staple = crate::x509::OcspResponseBuilder::good(
        &Certificate::from_der(server_leaf.clone()).unwrap(),
        &Certificate::from_der(ca.ca_der.clone()).unwrap(),
        now(),
        None,
    )
    .unwrap()
    .sign(&CertSigner::Ecdsa(&ca.ca_key))
    .unwrap()
    .to_der()
    .to_vec();
    let refusal = || Recorder::new(Err(AlertDescription::AccessDenied));
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        // The end that refuses first, if any: 0 is the client.
        for (case, refused) in [
            ("accepted", None),
            ("unknown issuer", Some((0, refused(Reason::UnknownIssuer)))),
            ("client verifier", Some((0, denied()))),
            ("server verifier", Some((1, denied()))),
            ("client's last record", Some((1, Error::BadRecordMac))),
        ] {
            let mut server_cfg =
                server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
                    .client_auth(crate::tls::ClientAuth::new(ca.roots(), true).unwrap())
                    .staple(|own| own.stapled_ocsp_response(staple.clone()))
                    .verification_time(now());
            if case == "server verifier" {
                server_cfg = server_cfg.certificate_verifier(refusal());
            }
            let roots = if case == "unknown issuer" {
                CaFixture::new(b"report-other-ca").roots()
            } else {
                ca.roots()
            };
            let mut client_cfg = verifying_client(v, v, roots)
                .identity(Identity::new(vec![client_leaf.clone()], client_key.clone()).unwrap());
            if case == "client verifier" {
                client_cfg = client_cfg.certificate_verifier(refusal());
            }
            let mut ends = [
                Connection::client(&client_cfg.build().unwrap()).unwrap(),
                Connection::server(&server_cfg.build().unwrap()),
            ];
            let mut first_error = None;
            // An end held a certificate that it did not report yet.
            let mut withheld = [false; 2];
            for flight in 0..5 {
                let (from, to) = (flight % 2, (flight + 1) % 2);
                drop(ends[from].drive());
                let mut wire = ends[from].pop();
                if case == "client's last record" && flight == 2 {
                    *wire.last_mut().unwrap() ^= 1;
                }
                while !wire.is_empty() {
                    let len = crate::tls::codec::read_record(&wire).unwrap().unwrap().len;
                    let record: Vec<u8> = wire.drain(..len).collect();
                    if let Err(e) = ends[to].feed(&record) {
                        first_error.get_or_insert((to, e));
                    }
                    let end = &ends[to];
                    let done = end.is_handshake_complete();
                    let (leaf, response) = [
                        (&server_leaf, Some(staple.as_slice())),
                        (&client_leaf, None),
                    ][to];
                    assert_eq!(
                        end.peer_certificates().map(crate::tls::CertChain::leaf),
                        done.then_some(leaf.as_slice()),
                        "{v:?}: {case}"
                    );
                    assert_eq!(
                        end.peer_ocsp_response(0),
                        response.filter(|_| done),
                        "{v:?}: {case}"
                    );
                    withheld[to] |=
                        !done && end.session.seen().negotiated().peer_certificates.is_some();
                }
            }
            assert_eq!(first_error, refused, "{v:?}: {case}");
            assert!(withheld[0], "{v:?}: {case}");
            if case == "accepted" || case == "client's last record" {
                assert!(withheld[1], "{v:?}: {case}");
            }
            // Only a TLS 1.3 client is done before the server judges it.
            let server_refused = refused.is_some_and(|(end, _)| end == 1);
            assert_eq!(
                ends.map(|end| end.is_handshake_complete()),
                [
                    case == "accepted" || (server_refused && v == ProtocolVersion::TLSv1_3),
                    case == "accepted"
                ],
                "{v:?}: {case}"
            );
        }
    }
}

/// `abort_with_alert` before any key exists goes out as a plaintext
/// alert record - from a client that has not seen the ServerHello yet, and
/// from a version-spanning server that has not seen a ClientHello.
/// A failed feed leaves the connection drain-only: its fatal alert can be
/// popped, and nothing else - no close_notify, no second alert, no
/// application data, no KeyUpdate, no signature - is accepted or queued.
#[test]
fn failed_connection_only_drains_its_alert() {
    let v = ProtocolVersion::TLSv1_3;
    let mut client = Connection::client(&unverifying_client(v, v).build().unwrap()).unwrap();
    client.drive().unwrap();
    let _ch = client.pop();
    // A ServerHello with an empty body: a decode error.
    assert!(client.feed(&[22, 3, 3, 0, 4, 2, 0, 0, 0]).is_err());
    assert!(matches!(client.drive(), Ok(crate::tls::Step::WantWrite)));
    assert!(!client.pop().is_empty(), "the fatal alert drains");
    client.close().unwrap();
    client.abort_with_alert(AlertDescription::HandshakeFailure);
    assert!(client.pop().is_empty(), "nothing follows the alert");
    assert_eq!(client.feed(&[22]), Err(Error::InappropriateState));
    assert_eq!(client.send(b"x"), Err(Error::InappropriateState));
    assert_eq!(client.request_key_update(), Err(Error::InappropriateState));
    assert!(client.signature_request().is_none());
    assert_eq!(
        client.provide_signature(alloc::vec![0; 64]),
        Err(Error::InappropriateState)
    );
    assert!(matches!(client.drive(), Err(Error::InappropriateState)));
}

#[test]
fn abort_with_alert_before_keys_is_a_plaintext_record() {
    let (chain, key) = ecdsa_identity();
    // TLS 1.2 client, server flight not processed yet.
    let v = ProtocolVersion::TLSv1_2;
    let server_cfg = server_builder(v, v, chain.clone(), key.clone())
        .build()
        .unwrap();
    let mut client = Connection::client(&unverifying_client(v, v).build().unwrap()).unwrap();
    let mut server = Connection::server(&server_cfg);
    client.drive().unwrap();
    server.feed(&client.pop()).unwrap();
    let _flight = server.pop();
    client.abort_with_alert(AlertDescription::HandshakeFailure);
    let alert = client.pop();
    assert_eq!(alert, [21, 3, 3, 0, 2, 2, 40]);
    assert_eq!(
        server.feed(&alert),
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );

    // Version-spanning server, nothing received.
    let auto_cfg = server_builder(
        ProtocolVersion::TLSv1_2,
        ProtocolVersion::TLSv1_3,
        chain,
        key,
    )
    .build()
    .unwrap();
    let mut server = Connection::server(&auto_cfg);
    server.abort_with_alert(AlertDescription::UnknownCa);
    assert!(matches!(server.drive(), Ok(crate::tls::Step::WantWrite)));
    let alert = server.pop();
    assert_eq!(alert, [21, 3, 3, 0, 2, 2, 48]);
    assert!(matches!(server.feed(&[22]), Err(Error::InappropriateState)));
    let mut client = Connection::client(
        &unverifying_client(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .build()
            .unwrap(),
    )
    .unwrap();
    client.drive().unwrap();
    let _ch = client.pop();
    let error = client.feed(&alert).unwrap_err();
    assert_eq!(error.peer_alert(), Some(AlertDescription::UnknownCa));
}

/// Every alert code the new error variants map to round-trips through the
/// wire encoding.
#[test]
fn certificate_alert_codes() {
    assert_eq!(AlertDescription::UnknownCa.as_u8(), 48);
    assert_eq!(AlertDescription::CertificateRevoked.as_u8(), 44);
    assert_eq!(AlertDescription::AccessDenied.as_u8(), 49);
    assert_eq!(AlertDescription::CertificateExpired.as_u8(), 45);
    for a in [
        AlertDescription::UnknownCa,
        AlertDescription::CertificateRevoked,
        AlertDescription::AccessDenied,
    ] {
        assert_eq!(AlertDescription::from_u8(a.as_u8()), a);
    }
}

/// OpenSSL-generated 512-bit RSA self-signed certificate for [`HOST`]
/// (`openssl req -x509 -newkey rsa:512 -sha256`, CA:FALSE, serverAuth +
/// clientAuth, valid 2026-10-29..2046-10-24) and its PKCS#8 key.
const RSA512_CERT_PEM: &str = include_str!("../../../testdata/rsa512_selfsigned_cert.pem");
const RSA512_KEY_PEM: &str =
    include_str!("../../../../straumr-crypto/testdata/rsa512_selfsigned_key.pem");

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
    let key = BoxedRsaPrivateKey::from_pkcs8_pem_with_policy(
        RSA512_KEY_PEM,
        &straumr_crypto::rsa::RsaPolicy::LEGACY,
    )
    .unwrap();
    assert!(BoxedRsaPrivateKey::from_pkcs8_pem(RSA512_KEY_PEM).is_err());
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
                    Fault::at(Reason::DisallowedKey, 0),
                    "floor {floor:?} verify={verify}: {:?}",
                    out.client
                );
            }
        }
    }
}

/// A wall clock good for one reading once wound: after that every fixture has
/// expired. Before it is wound it reads [`now`].
#[derive(Default)]
struct OneReading(std::sync::Mutex<Option<usize>>);

impl OneReading {
    fn wind(&self) {
        *self.0.lock().unwrap() = Some(0);
    }
}

impl crate::tls::WallClock for OneReading {
    fn unix(&self) -> Option<core::time::Duration> {
        let mut readings = self.0.lock().unwrap();
        if let Some(count) = readings.as_mut() {
            *count += 1;
            if *count > 1 {
                let late = Time::utc(2040, 1, 1, 0, 0, 0).to_unix_checked()?;
                return Some(core::time::Duration::from_secs(late));
            }
        }
        Some(core::time::Duration::from_secs(now().to_unix_checked()?))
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
        let (verdict, wrong_role) = if peer.peer_is_server() {
            (
                peer.verify_server_with(&self.policy),
                peer.verify_client_with(&self.policy),
            )
        } else {
            (
                peer.verify_client_with(&self.policy),
                peer.verify_server_with(&self.policy),
            )
        };
        assert_eq!(wrong_role, Err(Error::InappropriateState));
        self.verdicts.lock().unwrap().push(verdict.clone());
        Ok(verdict?)
    }
}

/// A verifier that checks the server against the policy of a configuration
/// comes to the verdict that configuration comes to, staples included and at
/// the handshake's one reading of the clock.
#[test]
fn a_verifier_with_a_policy_judges_as_the_handshake_does() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    let ca = CaFixture::new(b"policy-ca");
    let stranger = CaFixture::new(b"policy-stranger");
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    );
    let good = ca.issue(b"policy-leaf", HOST, 60, &validity());
    let old = ca.issue(b"policy-old", HOST, 61, &expired);
    let other = ca.issue(b"policy-other", "other.example", 62, &validity());
    let ocsp = |revoked| Some(ca.ocsp(&good.0, revoked));
    let crl = |serial| Some(ca.crl_der_revoking(serial));
    let none = crate::tls::CrlStore::new;
    let revoked = Err(refused(Reason::Revoked));
    for v in [TLSv1_2, TLSv1_3] {
        // TLS 1.2 has no place for a stapled CRL.
        let stapled_crl = if v == TLSv1_3 {
            revoked.clone()
        } else {
            Ok(())
        };
        for (what, identity, roots, crls, ocsp, stapled, expected) in [
            ("good", &good, ca.roots(), none(), None, None, Ok(())),
            (
                "staples",
                &good,
                ca.roots(),
                none(),
                ocsp(false),
                crl(9),
                Ok(()),
            ),
            (
                "issuer",
                &good,
                stranger.roots(),
                none(),
                None,
                None,
                Err(refused(Reason::UnknownIssuer)),
            ),
            (
                "expired",
                &old,
                ca.roots(),
                none(),
                None,
                None,
                Err(refused(Reason::Expired)),
            ),
            (
                "name",
                &other,
                ca.roots(),
                none(),
                None,
                None,
                Err(refused(Reason::NameMismatch)),
            ),
            (
                "configured CRL",
                &good,
                ca.roots(),
                ca.crl_revoking(60),
                None,
                None,
                revoked.clone(),
            ),
            (
                "stapled OCSP",
                &good,
                ca.roots(),
                none(),
                ocsp(true),
                None,
                Err(stapled(Reason::Revoked, 0, 0)),
            ),
            (
                "stapled CRL",
                &good,
                ca.roots(),
                none(),
                None,
                crl(60),
                stapled_crl.clone(),
            ),
            (
                "configured CRL beside a stapled one",
                &good,
                ca.roots(),
                ca.crl_revoking(60),
                None,
                crl(9),
                revoked.clone(),
            ),
            (
                "stapled CRL beside a configured one",
                &good,
                ca.roots(),
                ca.crl_revoking(9),
                None,
                crl(60),
                stapled_crl,
            ),
        ] {
            let mut server = server_builder(v, v, vec![identity.0.clone()], identity.1.clone());
            if let Some(der) = ocsp {
                server = server.staple(|own| own.stapled_ocsp_response(der));
            }
            if let Some(der) = stapled {
                server = server.staple(|own| own.stapled_crl(der));
            }
            let server = server.build().unwrap();
            let connect = |client: ClientConfigBuilder| {
                let clock = alloc::sync::Arc::new(OneReading::default());
                let client = client
                    .clock(std::sync::Arc::<OneReading>::clone(&clock))
                    .request_stapled_crl(true)
                    .build()
                    .unwrap();
                let mut client = Connection::client(&client).unwrap();
                clock.wind();
                run(&mut client, &mut Connection::server(&server)).client
            };
            let direct =
                ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
                    .policy(|p| p.between(v, v))
                    .server_name(HOST)
                    .crls(crls)
                    .build()
                    .unwrap();
            let policy = direct.server_policy().unwrap();
            assert_eq!(
                connect(direct.to_builder()),
                expected,
                "{v:?} {what}: built-in"
            );

            let delegate = Delegate::new(policy);
            let result = connect(
                unverifying_client(v, v)
                    .certificate_verifier(std::sync::Arc::<Delegate>::clone(&delegate)),
            );
            assert_eq!(delegate.verdict(), Some(expected.clone()), "{v:?} {what}");
            // `?` in the verifier loses nothing of it.
            assert_eq!(result, expected, "{v:?} {what}");
        }

        // Only the handshake's own exemption leaves out the name. Turning
        // verification off is not one.
        let server = server_builder(v, v, vec![other.0.clone()], other.1.clone())
            .build()
            .unwrap();
        let trust = Trust::roots(ca.roots()).unwrap();
        let base = verifying_client(v, v, ca.roots())
            .trust(trust.dangerously_accept_invalid_hostnames())
            .build()
            .unwrap();
        let policy = base.server_policy().unwrap();
        for (client, expected) in [
            (base.to_builder(), Ok(())),
            (
                unverifying_client(v, v).verification_time(now()),
                Err(refused(Reason::NameMismatch)),
            ),
        ] {
            let delegate = Delegate::new(policy.clone());
            let client = client
                .certificate_verifier(std::sync::Arc::<Delegate>::clone(&delegate))
                .build()
                .unwrap();
            let mut client = Connection::client(&client).unwrap();
            let out = run(&mut client, &mut Connection::server(&server));
            assert_eq!(delegate.verdict(), Some(expected.clone()), "{v:?}");
            assert_eq!(out.client, expected, "{v:?}");
        }
    }
}

/// A verifier beside the built-in verification judges anew, on everything the
/// server sent: a pinned leaf needs no CRL of its issuer, the issuing CA does.
#[test]
fn a_verifier_with_a_policy_gets_the_staples_after_the_built_in_check() {
    let v = ProtocolVersion::TLSv1_3;
    let ca = CaFixture::new(b"policy-both-ca");
    let (leaf, key) = ca.issue(b"policy-both", HOST, 70, &validity());
    for (serial, expected) in [(9, Ok(())), (70, Err(refused(Reason::Revoked)))] {
        let server = server_builder(v, v, vec![leaf.clone()], key.clone())
            .staple(|own| own.stapled_crl(ca.crl_der_revoking(serial)))
            .build()
            .unwrap();
        let delegate = Delegate::new(crate::tls::CertificatePolicy::new(ca.roots()));
        for (verifier, result) in [
            (None, Ok(())),
            (
                Some(std::sync::Arc::<Delegate>::clone(&delegate)),
                if serial == 70 {
                    Err(refused(Reason::Revoked))
                } else {
                    Ok(())
                },
            ),
        ] {
            let mut client = verifying_client(v, v, roots_of(&leaf)).request_stapled_crl(true);
            if let Some(verifier) = verifier {
                client = client.certificate_verifier(verifier);
            }
            let mut client = Connection::client(&client.build().unwrap()).unwrap();
            let out = run(&mut client, &mut Connection::server(&server));
            assert_eq!(out.client, result, "{serial}");
        }
        assert_eq!(delegate.verdict(), Some(expected), "{serial}");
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
        let mut server = server_builder(
            ProtocolVersion::TLSv1_2,
            V13,
            vec![self.leaf.clone()],
            self.key.clone(),
        );
        // It would not take the unreadable ones otherwise.
        server.settings.unchecked_staples = true;
        server.settings.identity.staple_unchecked(crl);
        server.build().unwrap()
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
        let mut list = crate::x509::CrlBuilder::new(&self.ca.ca_name, from, until).unwrap();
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
        let list = crate::x509::CrlBuilder::new(&self.ca.ca_name, month(1), month(2));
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

/// A CRL the server staples is never thrown away unread: one that cannot be
/// read fails the built-in check and a verifier's own policy alike, for the
/// reason it was refused, whatever else would have sufficed. Every other fault
/// is reported first.
#[test]
fn an_unreadable_stapled_crl_is_refused() {
    use crate::tls::StoreError;
    use crate::x509::{CrlError, Fault as Rule};
    let s = Stapling::new(b"unreadable-crl-ca");
    let garbage = vec![0x30, 0x00];
    // The outer algorithm is no longer the inner one: the last arc of
    // ecdsa-with-SHA256 becomes ecdsa-with-SHA384.
    let mut mismatched = s.crl(9);
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let outer = mismatched.windows(8).rposition(|w| w == oid).unwrap();
    mismatched[outer + 7] = 0x03;
    // The cRLNumber extension, 1, gives way to one of the same length: an
    // issuingDistributionPoint (2.5.29.28) or a critical 2.5.29.99.
    let instead_of_number = |with: [u8; 10]| {
        let mut crl = s.crl(9);
        let number = [0x06, 0x03, 0x55, 0x1d, 0x14, 0x04, 0x03, 0x02, 0x01, 0x01];
        let at = crl.windows(10).position(|w| w == number).unwrap();
        crl[at..at + 10].copy_from_slice(&with);
        crl
    };
    let scoped = instead_of_number([0x06, 0x03, 0x55, 0x1d, 0x1c, 0x04, 0x03, 0x30, 0x01, 0x00]);
    let critical = instead_of_number([0x06, 0x03, 0x55, 0x1d, 0x63, 0x01, 0x01, 0xff, 0x04, 0x00]);
    let extension = |refusal: &StoreError, last: u8| {
        matches!(
            refusal,
            StoreError::Crl(CrlError::UnsupportedExtension(e)) if e.oid().body() == [0x55, 29, last]
        )
    };

    // The nextUpdate goes from after the thisUpdate, of 2030, to before it.
    let mut inverted = {
        let from = Time::utc(2030, 1, 1, 0, 0, 0);
        let until = Time::utc(2031, 1, 1, 0, 0, 0);
        s.signed(crate::x509::CrlBuilder::new(&s.ca.ca_name, from, until).unwrap())
    };
    let next = inverted.windows(13).position(|w| w == b"310101000000Z");
    inverted[next.unwrap()..][..2].copy_from_slice(b"29");
    let unsigned = {
        use straumr_crypto::der::{Reader, encode_bit_string, encode_sequence};
        let crl = s.crl(9);
        let mut parts = Reader::only_sequence(&crl).unwrap();
        let mut body = parts.read_element().unwrap().to_vec();
        body.extend_from_slice(parts.read_element().unwrap());
        body.extend_from_slice(&encode_bit_string(&[]));
        encode_sequence(&body)
    };
    let malformed =
        |fault| StoreError::Crl(CrlError::Invalid(crate::x509::Error::Malformed(fault)));

    let reasons: [&dyn Fn(&StoreError) -> bool; 6] = [
        &|refusal| matches!(refusal, StoreError::Crl(CrlError::Invalid(_))),
        &|refusal| *refusal == malformed(Rule::CrlWindow),
        &|refusal| *refusal == malformed(Rule::EmptySignature),
        &|refusal| *refusal == StoreError::Crl(CrlError::AlgorithmMismatch),
        &|refusal| extension(refusal, 28),
        &|refusal| extension(refusal, 99),
    ];
    let crls = [
        garbage.clone(),
        inverted,
        unsigned,
        mismatched,
        scoped,
        critical,
    ];
    for (crl, reason) in crls.into_iter().zip(reasons) {
        let refusal = crate::tls::CrlStore::from_staple(&crl).err().unwrap();
        assert!(reason(&refusal), "{refusal:?}");
        let expected = Error::from(Fault::from(Reason::StapledCrl(refusal.clone())));
        assert_eq!(expected.alert(), AlertDescription::BadCertificate);
        let server = s.server(Some(crl.clone()));
        let usable = store_of(s.crl(9));
        for client in [s.client(), s.pinned(), s.client().crls(usable)] {
            let (result, client) = connect(client, &server);
            assert_eq!(result, Err(expected.clone()));
            assert!(!client.is_handshake_complete());
        }

        // With verification off it is there to be looked at, and refused by
        // the policy a verifier brings.
        let unchecked = || {
            unverifying_client(V13, V13)
                .verification_time(now())
                .request_stapled_crl(true)
        };
        assert_eq!(connect(unchecked(), &server).0, Ok(()));
        let delegate = Delegate::new(crate::tls::CertificatePolicy::new(s.ca.roots()));
        let verifier = std::sync::Arc::<Delegate>::clone(&delegate);
        let (result, _) = connect(unchecked().certificate_verifier(verifier), &server);
        assert_eq!(result, Err(expected.clone()));
        assert_eq!(delegate.verdict(), Some(Err(expected)));

        // No server is given it.
        let own = Identity::new(vec![s.leaf.clone()], s.key.clone()).unwrap();
        assert_eq!(
            ServerIdentity::new(own).stapled_crl(crl).err(),
            Some(crate::tls::ConfigError::StapledCrl(refusal))
        );
    }

    let server = s.server(Some(garbage.clone()));
    for (client, expected) in [
        (
            verifying_client(V13, V13, CaFixture::new(b"stranger-ca").roots()),
            refused(Reason::UnknownIssuer),
        ),
        (
            s.client().server_name("other.example"),
            refused(Reason::NameMismatch),
        ),
        (
            s.client().crls(s.ca.crl_revoking(70)),
            refused(Reason::Revoked),
        ),
    ] {
        let (result, _) = connect(client.request_stapled_crl(true), &server);
        assert_eq!(result, Err(expected));
    }
    let server = s.server(Some(garbage)).to_builder();
    let server = server.staple(|own| own.stapled_ocsp_response(s.ca.ocsp(&s.leaf, true)));
    let server = server.build().unwrap();
    assert_eq!(
        why(connect(s.client(), &server).0),
        why_err(stapled(Reason::Revoked, 0, 0))
    );
}

/// A server gains nothing by a list without a nextUpdate: it can only speak
/// against the leaf, and a list of the client's own has to vouch for it.
#[test]
fn an_undated_stapled_crl_vouches_for_nobody() {
    let s = Stapling::new(b"undated-crl-ca");
    let undetermined = || Fault::at(Reason::RevocationUndetermined, 0);
    let revoked = || Fault::at(Reason::Revoked, 0);
    for (stapled, own, expected) in [
        (s.undated_crl(9), None, Some(undetermined())),
        (s.undated_crl(9), Some(s.crl(9)), None),
        (s.undated_crl(70), Some(s.crl(9)), Some(revoked())),
        (s.crl(9), Some(s.undated_crl(9)), None),
        (s.crl(9), Some(s.undated_crl(70)), Some(revoked())),
    ] {
        let server = s.server(Some(stapled));
        let client = match own {
            Some(crl) => s.client().crls(store_of(crl)),
            None => s.client(),
        };
        let (result, _) = connect(client, &server);
        assert_eq!(result.err().map(why_err), expected);
    }
}

/// The CRL is stapled for a client that asks and for no other, survives a
/// HelloRetryRequest, and costs a TLS 1.2 fallback nothing.
#[test]
fn a_crl_is_stapled_on_request_only() {
    use crate::tls::NamedGroup::{Secp384r1, X25519};
    /// Accepts, and keeps the CRL it was shown.
    #[derive(Default)]
    struct Seen(std::sync::Mutex<Option<Option<Vec<u8>>>>);
    impl crate::tls::CertificateVerifier for Seen {
        #[expect(
            clippy::unwrap_in_result,
            reason = "A poisoned fixture lock must fail the test"
        )]
        fn verify(
            &self,
            peer: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            *self.0.lock().unwrap() = Some(peer.stapled_crl().map(<[u8]>::to_vec));
            Ok(())
        }
    }
    let s = Stapling::new(b"request-crl-ca");
    let crl = s.crl(9);
    let server = s.server(Some(crl.clone()));
    let taking = |group| {
        let builder = server.to_builder().policy(|p| p.with_groups(&[group]));
        builder.build().unwrap()
    };
    // The client has a key for the first and none for the second.
    let (direct, retrying) = (taking(Secp384r1), taking(X25519));
    for (server, retried) in [(&direct, false), (&retrying, true)] {
        for ask in [true, false] {
            let seen = std::sync::Arc::new(Seen::default());
            let client = s
                .client()
                .request_stapled_crl(ask)
                .certificate_verifier(std::sync::Arc::<Seen>::clone(&seen));
            let (result, client) = connect(client, server);
            assert_eq!(result, Ok(()));
            assert_eq!(client.hello_retry_request_used(), retried);
            let shown = seen.0.lock().unwrap().take().unwrap();
            assert_eq!(shown, ask.then(|| crl.clone()), "{retried}");
        }
    }

    let tls12 = ProtocolVersion::TLSv1_2;
    let old = server
        .to_builder()
        .policy(|p| p.versions(&[tls12]))
        .build()
        .unwrap();
    let spanning = || verifying_client(tls12, V13, s.ca.roots()).request_stapled_crl(true);
    let (result, client) = connect(spanning(), &old);
    assert_eq!(result, Ok(()));
    assert_eq!(client.negotiated_version(), Some(tls12));
}

/// What is said about staples before there is a client: the size of the extension block to
/// the byte, and no request beside a platform verifier unless TLS 1.2 is all
/// there is.
#[test]
fn staples_are_checked_before_there_is_a_client() {
    use crate::tls::ConfigError;
    use crate::tls::codec::extension::staples_fit;
    struct Platform;
    impl crate::tls::CertificateVerifier for Platform {
        fn verify(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            Ok(())
        }
    }
    let der = vec![0u8; 65535];
    let fits = |ocsp: Option<usize>, crl: Option<usize>| {
        staples_fit(ocsp.map(|n| &der[..n]), crl.map(|n| &der[..n]))
    };
    assert!(fits(None, None));
    assert!(fits(None, Some(65531)) && !fits(None, Some(65532)));
    assert!(fits(Some(65527), None) && !fits(Some(65528), None));
    assert!(fits(Some(5000), Some(60523)) && !fits(Some(5000), Some(60524)));

    let s = Stapling::new(b"build-crl-ca");
    let tls12 = ProtocolVersion::TLSv1_2;
    let server = |max| server_builder(tls12, max, vec![s.leaf.clone()], s.key.clone());
    let large = Some(ConfigError::StaplesTooLarge);
    let own = || ServerIdentity::new(Identity::new(vec![s.leaf.clone()], s.key.clone()).unwrap());
    // Its size comes first: this is no CRL either.
    assert_eq!(own().stapled_crl(der.clone()).err(), large);
    let ocsp = |max| {
        let own = own().with_ocsp_size(der.len());
        server(max).identity(own).build()
    };
    assert_eq!(ocsp(V13).err(), large);
    // A message of its own there, with a longer length.
    ocsp(tls12).unwrap();
    // Each fits, and both do not. TLS 1.2 alone does not send the CRL.
    let both = |max, ocsp: usize| {
        let own = own().stapled_crl(s.crl(9)).unwrap();
        let own = own.with_ocsp_size(ocsp);
        server(max).identity(own).build().err()
    };
    assert_eq!(both(V13, 5000), None);
    assert_eq!(both(V13, 65527), large);
    assert_eq!(both(tls12, 65527), None);
    // One that vouches for nobody.
    let undated = own().stapled_crl(s.undated_crl(9)).err();
    assert_eq!(undated, Some(ConfigError::StapledCrlUndated));

    let platform = |max| {
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::platform_verifier(std::sync::Arc::new(Platform)),
        )
        .policy(|p| p.between(tls12, max))
        .server_name(HOST)
        .request_stapled_crl(true)
        .build()
    };
    platform(tls12).unwrap();
    assert_eq!(
        platform(V13).err(),
        Some(ConfigError::PlatformVerifierConflict)
    );
}

/// The same for a client's certificates, which only the client-auth roots
/// certify.
#[test]
fn a_verifier_with_a_policy_judges_clients_too() {
    let ca = CaFixture::new(b"policy-client-ca");
    let stranger = CaFixture::new(b"policy-client-stranger");
    let (server_leaf, server_key) = ca.issue(b"policy-srv", HOST, 2, &validity());
    // Good for clients alone, so the purpose shows.
    let client_key = ecdsa_key(b"policy-cli");
    let client_leaf = Certificate::issue_with_extensions(
        &CertSigner::Ecdsa(&ca.ca_key),
        &ca.ca_name,
        &DistinguishedName::common_name("client.example"),
        &straumr_crypto::keys::AnyPublicKey::Ecdsa(client_key.public_key()),
        &validity(),
        3,
        &[
            crate::x509::extension::extended_key_usage(&[crate::x509::oid::ID_KP_CLIENT_AUTH])
                .unwrap(),
        ],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let client_key = SigningKey::Ecdsa(client_key);
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let config = server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
            .client_auth(crate::tls::ClientAuth::new(ca.roots(), true).unwrap())
            .build()
            .unwrap();
        for (policy, expected) in [
            (config.client_policy(), Ok(())),
            (
                Some(crate::tls::CertificatePolicy::new(stranger.roots())),
                Err(refused(Reason::UnknownIssuer)),
            ),
            (
                config
                    .client_policy()
                    .map(|policy| policy.with_crls(ca.crl_revoking(3))),
                Err(refused(Reason::Revoked)),
            ),
        ] {
            let delegate = Delegate::new(policy.unwrap());
            let clock = alloc::sync::Arc::new(OneReading::default());
            let server = config
                .to_builder()
                .clock(std::sync::Arc::<OneReading>::clone(&clock))
                .certificate_verifier(std::sync::Arc::<Delegate>::clone(&delegate))
                .build()
                .unwrap();
            let client = unverifying_client(v, v)
                .identity(Identity::new(vec![client_leaf.clone()], client_key.clone()).unwrap())
                .build()
                .unwrap();
            let mut server = Connection::server(&server);
            clock.wind();
            let out = run(&mut Connection::client(&client).unwrap(), &mut server);
            assert_eq!(delegate.verdict(), Some(expected.clone()), "{v:?}");
            assert_eq!(out.server, expected, "{v:?}");
        }
    }
}

/// Without a time or without a name there is nothing to judge at or for, and
/// no other time or exemption takes its place.
#[test]
fn a_policy_does_not_supply_a_missing_time_or_name() {
    let ca = CaFixture::new(b"policy-gap-ca");
    let (leaf, _) = ca.issue(b"policy-gap", HOST, 5, &validity());
    let chain = crate::tls::CertChain::new(vec![leaf]).unwrap();
    let name = crate::tls::ReferenceName::parse(HOST).unwrap();
    let now = now();
    let policy = crate::tls::CertificatePolicy::new(ca.roots());
    for name_exempt in [false, true] {
        let peer = crate::tls::PeerCertificates {
            chain: &chain,
            server_name: Some(&name),
            verification: CertificateVerification::Unchecked,
            name_exempt,
            peer_is_server: true,
            stapled: crate::tls::conn::peer::Stapled::default(),
            verification_time: Some(&now),
            judgement: crate::tls::pki::Judgement::begin(),
        };
        assert_eq!(peer.verify_server_with(&policy), Ok(()));
        let mut nameless = peer;
        nameless.server_name = None;
        assert_eq!(
            nameless.verify_server_with(&policy),
            Err(Error::MissingServerName)
        );
        let mut timeless = peer;
        timeless.verification_time = None;
        assert_eq!(
            timeless.verify_server_with(&policy),
            Err(Error::NoVerificationTime)
        );
        timeless.peer_is_server = false;
        assert_eq!(
            timeless.verify_client_with(&policy),
            Err(Error::NoVerificationTime)
        );
    }
}

/// A configuration hands out only a policy it judges with itself.
#[test]
fn a_configuration_gives_the_policies_it_uses() {
    struct Nobody;
    impl crate::tls::CertificateVerifier for Nobody {
        fn verify(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            Err(AlertDescription::UnknownCa.into())
        }
    }
    let ca = CaFixture::new(b"policy-mode-ca");
    let build = |b: ClientConfigBuilder| b.build().unwrap();
    let roots = || ClientConfig::builder(ClientPolicy::public(), Trust::roots(ca.roots()).unwrap());
    let strict = build(roots());
    assert!(strict.server_policy().is_some());
    let any_name = strict.trust().clone();
    let any_name = any_name.dangerously_accept_invalid_hostnames();
    assert!(build(roots().trust(any_name)).server_policy().is_some());
    let dangerous = build(roots().trust(Trust::dangerously_accept_invalid_certificates()));
    assert!(dangerous.server_policy().is_none());
    let platform = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::platform_verifier(alloc::sync::Arc::new(Nobody)),
    );
    assert!(build(platform).server_policy().is_none());

    // The signature policy goes along.
    let without_p256 = crate::signature_registry::SignaturePolicy::empty()
        .permit(crate::signature_registry::AlgorithmId::EcdsaP384Sha384);
    let (leaf, _) = ca.issue(b"policy-mode", HOST, 6, &validity());
    let chain = [leaf];
    let own_key = crate::test_util::p384_key(b"policy-mode-own");
    let own = self_signed(&CertSigner::Ecdsa(&own_key), &validity());
    let own = Identity::new(vec![own], SigningKey::Ecdsa(own_key)).unwrap();
    let serve = |policy: ServerPolicy| {
        let server = ServerConfig::builder(policy, own.clone());
        // Without client authentication there is none to give.
        let quiet = server.build().unwrap();
        assert!(quiet.client_policy().is_none());
        let server = quiet.to_builder();
        let server = server.client_auth(crate::tls::ClientAuth::new(ca.roots(), true).unwrap());
        server.build().unwrap().client_policy().unwrap()
    };
    for (policy, ok) in [(Default::default(), true), (without_p256, false)] {
        let client = build(roots().policy(|p| p.with_signatures(policy.clone())));
        let of_servers = client.server_policy().unwrap();
        let of_clients = serve(ServerPolicy::public().with_signatures(policy));
        assert_eq!(of_servers.verify_server_path(&chain, &now()).is_ok(), ok);
        assert_eq!(of_clients.verify_client_chain(&chain, &now()).is_ok(), ok);
    }
    // So does the rule for issuers.
    let rule = crate::tls::IssuerPolicy::refuse_p256;
    let refusal = Err(Fault::from(Reason::P256Issuer).into());
    let of_servers = build(roots().policy(|p| p.issuers(rule())))
        .server_policy()
        .unwrap();
    assert_eq!(of_servers.verify_server_path(&chain, &now()), refusal);
    let of_clients = serve(ServerPolicy::public().issuers(rule()));
    assert_eq!(of_clients.verify_client_chain(&chain, &now()), refusal);
    // And where the path stays unknown, nobody promises to apply it.
    let opaque = |policy| {
        ClientConfig::builder(
            ClientPolicy::public().issuers(policy),
            Trust::platform_verifier(alloc::sync::Arc::new(Nobody)),
        )
        .build()
        .err()
    };
    use crate::tls::{ConfigError, IssuerPolicy};
    assert_eq!(opaque(IssuerPolicy::accept_p256()), None);
    for policy in [
        IssuerPolicy::refuse_p256(),
        IssuerPolicy::only_private_p256([]),
    ] {
        assert_eq!(opaque(policy), Some(ConfigError::PlatformVerifierConflict));
    }
}

/// Either role refuses a peer over the key of its issuer, in both versions, and
/// takes one below an authority that is named private.
#[test]
fn a_handshake_applies_the_issuer_policy() {
    use crate::tls::{ClientAuth, IssuerPolicy};
    let ca = CaFixture::new(b"issuer-policy-ca");
    let (leaf, key) = ca.issue(b"issuer-policy", HOST, 5, &validity());
    let private = IssuerPolicy::only_private_p256([crate::CertSha256(
        straumr_crypto::hash::sha256(&ca.ca_der),
    )]);
    let refusal = Error::from(Fault::from(Reason::P256Issuer));
    let told = Error::AlertReceived(AlertDescription::BadCertificate);
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let server = || {
            server_builder(v, v, vec![leaf.clone()], key.clone())
                .verification_time(now())
                .client_auth(ClientAuth::new(ca.roots(), true).unwrap())
        };
        let client = || {
            verifying_client(v, v, ca.roots())
                .identity(Identity::new(vec![leaf.clone()], key.clone()).unwrap())
        };
        let run = |client: ClientConfigBuilder, server: ServerConfigBuilder| {
            let mut client = Connection::client(&client.build().unwrap()).unwrap();
            let mut server = Connection::server(&server.build().unwrap());
            let out = run(&mut client, &mut server);
            (out.client, out.server)
        };
        let accepted = (Ok(()), Ok(()));
        assert_eq!(run(client(), server()), accepted);
        let either = run(
            client().policy(|p| p.issuers(private.clone())),
            server().policy(|p| p.issuers(private.clone())),
        );
        assert_eq!(either, accepted);
        // Somebody else being private helps nobody.
        for strict in [
            IssuerPolicy::refuse_p256(),
            IssuerPolicy::only_private_p256([crate::CertSha256(straumr_crypto::hash::sha256(
                &leaf,
            ))]),
        ] {
            for client in [
                client(),
                verifying_client(
                    ProtocolVersion::TLSv1_2,
                    ProtocolVersion::TLSv1_3,
                    ca.roots(),
                )
                .identity(Identity::new(vec![leaf.clone()], key.clone()).unwrap()),
            ] {
                assert_eq!(
                    run(client.policy(|p| p.issuers(strict.clone())), server()),
                    (Err(refusal.clone()), Err(told.clone())),
                    "{v:?}"
                );
            }
            assert_eq!(
                run(client(), server().policy(|p| p.issuers(strict))).1,
                Err(refusal.clone()),
                "{v:?}"
            );
        }
    }
}
