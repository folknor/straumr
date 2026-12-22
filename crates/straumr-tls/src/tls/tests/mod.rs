//! The `Connection` loopback harness seeds its configs from `rng::OsRng` and
//! the external-signer cases model a device over unix fds, so the suite as a
//! whole needs `std`. The engine itself does not.
use super::super::config::EntropySource;
use super::*;
use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
use crate::hash::Sha256;
use crate::rng::HmacDrbg;
use crate::signature_registry::SignatureScheme;
use crate::tls::AlertDescription;
use crate::tls::SupportedCipherSuite;
use crate::tls::conn::ResumptionSessionKind;
use crate::tls::pair::{drive_and_exchange, drive_pair, drive_until_error, try_drive_pair};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

/// Minimal TLS 1.3 server [`Config`] (P-256 ECDSA self-signed leaf for
/// `tls.example`). With `with_tickets`, a ticket key is installed so the
/// server issues `NewSessionTicket` (enabling resumption).
fn tls13_server_cfg(with_tickets: bool) -> Config {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls13-conn-test", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("tls.example");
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
        &["tls.example"],
    )
    .unwrap();
    let mut b = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        );
    if with_tickets {
        b = b.ticket_key([0x5a; 32]);
    }
    b.build().unwrap()
}

struct TestPlatform(bool);
impl crate::tls::CertificateVerifier for TestPlatform {
    fn verify(
        &self,
        peer: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        assert!(peer.peer_is_server && !peer.name_exempt);
        assert_eq!(
            peer.verification,
            crate::tls::CertificateVerification::Unchecked
        );
        assert_eq!(
            peer.server_name,
            crate::tls::ReferenceName::parse("tls.example").as_ref()
        );
        if self.0 {
            Ok(())
        } else {
            Err(AlertDescription::BadCertificate.into())
        }
    }
}

struct TestReject;
impl crate::tls::CertificateVerifier for TestReject {
    fn verify(
        &self,
        _: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        Err(AlertDescription::BadCertificate.into())
    }
}

/// Matching TLS 1.3 client `Config` (verification off, SNI `tls.example`),
/// optionally primed with a resumption session.
fn tls13_client_cfg(session: Option<ResumptionSession>) -> Config {
    let mut b = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false);
    if let Some(s) = session {
        b = b.resumption_session(s);
    }
    b.build().unwrap()
}

/// The builder behind [`tls13_server_cfg`] (no ticket key), for tests
/// that add options of their own.
fn tls13_server_builder() -> super::super::ConfigBuilder {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls13-conn-test", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("tls.example");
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
        &["tls.example"],
    )
    .unwrap();
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
}

/// The builder behind [`tls13_client_cfg`] (no session).
fn tls13_client_builder() -> super::super::ConfigBuilder {
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
}

/// Server `Config` whose version range spans TLS 1.2 and 1.3 (the
/// `Config::default` shape): `Connection::server` builds the deferred
/// `ServerSelector` engine. P-256 ECDSA self-signed leaf for `tls.example`.
fn auto_server_cfg() -> Config {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-test", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("tls.example");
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
        &["tls.example"],
    )
    .unwrap();
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
        .build()
        .unwrap()
}

/// TLS 1.2-only client `Config` (verification off, SNI `tls.example`).
fn tls12_client_cfg() -> Config {
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
        .server_name("tls.example")
        .verify_certificates(false)
        .build()
        .unwrap()
}

/// A version-spanning server `Config` whose identity is also offered as
/// an RFC 7250 raw public key, plus the bare SPKI clients pin.
fn rpk_auto_server_cfg() -> (Config, Vec<u8>) {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-rpk", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let spki = crate::x509::AnyPublicKey::Ecdsa(key.public_key()).to_spki_der();
    let name = DistinguishedName::common_name("tls.example");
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
        &["tls.example"],
    )
    .unwrap();
    let cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
        .raw_public_key_spki(spki.clone())
        .server_cert_type_preference(crate::tls::CertTypePreference::new(&[
            crate::tls::CertType::RawPublicKey,
            crate::tls::CertType::X509,
        ]))
        .build()
        .unwrap();
    (cfg, spki)
}

/// A client `Config` that accepts only a raw public key pinned to `pin`,
/// with X.509 verification off (the pin is its whole authentication),
/// offering TLS 1.2 up to `max`.
fn pinned_client_cfg(max: ProtocolVersion, pin: Vec<u8>) -> Config {
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, max)
        .server_name("tls.example")
        .verify_certificates(false)
        .server_cert_type_preference(crate::tls::CertTypePreference::new(&[
            crate::tls::CertType::RawPublicKey,
        ]))
        .add_expected_raw_public_key(pin)
        .build()
        .unwrap()
}

/// Re-frames the single handshake record `rec` into records carrying
/// `chunk` payload bytes each.
fn refragment_handshake_record(rec: &[u8], chunk: usize) -> Vec<u8> {
    let parsed = super::super::codec::read_record(rec).unwrap().unwrap();
    assert_eq!(parsed.len, rec.len(), "expected exactly one record");
    let mut out = Vec::new();
    for frag in parsed.fragment.chunks(chunk) {
        super::super::codec::write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            frag,
        )
        .unwrap();
    }
    out
}

/// A version-spanning server `Config` (TLS 1.2..=1.3) with a
/// self-signed leaf for `tls.example` issued by `signer` over `key`.
fn auto_server_cfg_with_key(
    signer: &CertSigner<'_>,
    key: super::super::config::SigningKey,
) -> Config {
    let name = DistinguishedName::common_name("tls.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert =
        Certificate::self_signed_general(signer, &name, &validity, 1, false, &["tls.example"])
            .unwrap();
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .identity(alloc::vec![cert.to_der().to_vec()], key)
        .build()
        .unwrap()
}

/// A version-spanning (auto) client `Config`: default min 1.2 / max 1.3,
/// verification off, SNI `tls.example`. Builds a client version selector.
fn auto_client_cfg() -> Config {
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
        .build()
        .unwrap()
}

/// A pinned TLS 1.2-only server `Config` (ECDSA P-256 leaf for `tls.example`).
fn tls12_server_cfg() -> Config {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls12-server-test", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("tls.example");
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
        &["tls.example"],
    )
    .unwrap();
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
        .build()
        .unwrap()
}

/// A self-signed ECDSA P-256 leaf + its key (seeded for reproducibility),
/// for external-signing tests. `cn` is used as both the subject CN and the
/// single DNS SAN.
fn ecdsa_identity(seed: &[u8], cn: &str) -> (BoxedEcdsaPrivateKey, Vec<u8>) {
    let mut kg = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut kg).unwrap();
    let name = DistinguishedName::common_name(cn);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        // This fixture uses a CA certificate trusted by exact fingerprint.
        true,
        &[cn],
    )
    .unwrap();
    (key, cert.to_der().to_vec())
}

/// A self-signed ECDSA P-256 leaf + its key, for external-signing tests.
fn ecdsa_p256_identity() -> (BoxedEcdsaPrivateKey, Vec<u8>) {
    ecdsa_identity(b"ext-sign-leaf", "ext.example")
}

mod alerts;
mod authentication;
mod client_auth;
mod early_data;
mod entropy;
mod exporters;
mod handover;
mod key_update;
mod negotiation;
mod options;
mod raw_keys;
mod records;
mod refusals;
mod resumption;
mod retry;
mod signing;
mod stapling;
mod versions;
