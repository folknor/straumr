//! The `Connection` loopback harness seeds its configs from `straumr_base::entropy::OsRng` and
//! the external-signer cases model a device over unix fds, so the suite as a
//! whole needs `std`. The engine itself does not.
use super::*;
use crate::signature_registry::SignatureScheme;
use crate::test_dates::validity;
use crate::tls::SupportedCipherSuite;
use crate::tls::codec;
use crate::tls::codec::{
    CipherSuite, ClientHello, ExtensionType, GroupCode, ServerHello, extension as ext, hs_type,
    read_handshake, read_record,
};
use crate::tls::connection::tests::pair::{Driven, End, Endpoint, drive_pair};
use crate::tls::{
    AlertDescription, ClientAuth, ClientAuthMode, ClientTargetBuilder, ContentType, ExtensionRule,
    FormRule, HandshakeField as Field, HandshakeMessage as Message, KeyShareRule, ProtocolFault,
    RecordRule, RootCertStore, SigningKey, VersionFault,
};
use crate::tls::{
    ClientPolicy, ConfigError, Identity, Mismatch, ServerConfigBuilder, ServerPolicy, Trust,
};
use crate::x509::{CertSigner, Certificate, DeclaredRole, DistinguishedName};
use fixtures::*;
use peer::{Peer, record};
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
use straumr_crypto::hash::Sha256;
use straumr_test_crypto::FixtureDrbg;

/// Minimal TLS 1.3 server configuration (P-256 ECDSA self-signed leaf for
/// `tls.example`).
fn tls13_server_cfg() -> ServerConfig {
    tls13_server_builder().build().unwrap()
}

struct TestPlatform(bool);
impl crate::tls::CertificateVerifier for TestPlatform {
    fn verify(
        &self,
        peer: &crate::tls::PeerCertificates<'_>,
    ) -> Result<(), crate::tls::VerifierError> {
        assert!(peer.kind() == crate::tls::PeerKind::Server && !peer.name_exempt());
        assert_eq!(
            peer.verification(),
            crate::tls::CertificateVerification::Unchecked
        );
        assert_eq!(
            peer.server_name(),
            crate::tls::ReferenceName::parse("tls.example")
                .ok()
                .as_ref()
        );
        if self.0 {
            Ok(())
        } else {
            Err(AlertDescription::BadCertificate.into())
        }
    }
}

/// Matching TLS 1.3 client configuration (verification off, SNI `tls.example`).
fn tls13_client_cfg() -> crate::tls::ClientTarget {
    tls13_client_builder().build().unwrap()
}

const BOTH: [ProtocolVersion; 2] = [V13, V12];

/// A server for `tls.example` of these versions.
fn example_server(
    versions: &[ProtocolVersion],
    (der, key): (Vec<u8>, SigningKey),
) -> ServerConfigBuilder {
    ServerConfig::builder(
        ServerPolicy::public().versions(versions),
        Identity::new(alloc::vec![der], key).unwrap(),
    )
}

/// A client of `tls.example` of these versions that checks no certificate.
fn example_client(versions: &[ProtocolVersion]) -> ClientTargetBuilder {
    ClientConfig::builder(
        ClientPolicy::public().versions(versions),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name("tls.example")
}

/// The builder behind [`tls13_server_cfg`], for tests that add options of
/// their own.
fn tls13_server_builder() -> ServerConfigBuilder {
    example_server(&[V13], p256_identity(b"tls13-conn-test", "tls.example"))
}

/// The builder behind [`tls13_client_cfg`].
fn tls13_client_builder() -> ClientTargetBuilder {
    example_client(&[V13])
}

/// Server configuration whose version range spans TLS 1.2 and 1.3 (the
/// shape of the public profile). P-256 ECDSA self-signed leaf for `tls.example`.
fn auto_server_cfg() -> ServerConfig {
    let identity = p256_identity(b"tls-auto-test", "tls.example");
    example_server(&BOTH, identity).build().unwrap()
}

/// TLS 1.2-only client configuration (verification off, SNI `tls.example`).
fn tls12_client_cfg() -> crate::tls::ClientTarget {
    example_client(&[V12]).build().unwrap()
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

/// A version-spanning server configuration (TLS 1.2..=1.3) with a
/// self-signed leaf for `tls.example` issued by `signer` over `key`.
fn auto_server_cfg_with_key(signer: &CertSigner<'_>, key: crate::tls::SigningKey) -> ServerConfig {
    let der = self_issued(signer, "tls.example", DeclaredRole::EndEntity);
    example_server(&BOTH, (der, key)).build().unwrap()
}

/// A version-spanning (auto) client configuration: default min 1.2 / max 1.3,
/// verification off, SNI `tls.example`.
fn auto_client_cfg() -> crate::tls::ClientTarget {
    example_client(&BOTH).build().unwrap()
}

/// A pinned TLS 1.2-only server configuration (ECDSA P-256 leaf for `tls.example`).
fn tls12_server_cfg() -> ServerConfig {
    let identity = p256_identity(b"tls12-server-test", "tls.example");
    example_server(&[V12], identity).build().unwrap()
}

/// A self-signed ECDSA P-256 leaf + its key (seeded for reproducibility),
/// for external-signing tests. `cn` is used as both the subject CN and the
/// single DNS SAN.
fn ecdsa_identity(seed: &[u8], cn: &str) -> (EcdsaPrivateKey, Vec<u8>) {
    let key = p256_key(seed);
    // A CA certificate, which is trusted by its exact fingerprint.
    let role = DeclaredRole::Ca { path_len: None };
    let der = self_issued(&CertSigner::Ecdsa(&key), cn, role);
    (key, der)
}

/// A self-signed ECDSA P-256 leaf + its key, for external-signing tests.
fn ecdsa_p256_identity() -> (EcdsaPrivateKey, Vec<u8>) {
    ecdsa_identity(b"ext-sign-leaf", "ext.example")
}

mod alerts;
mod authentication;
mod certificate_message;
mod client_auth;
mod client_hellos;
mod client_signature;
mod configs;
mod encrypted_extensions;
mod endings;
mod entropy;
mod exporters;
pub(crate) mod fixtures;
mod handshake;
mod hello_faults;
mod hellos;
mod judgements;
mod key_shares;
mod key_update;
mod keylog;
mod negotiation;
mod openings;
mod options;
pub(crate) mod pair;
pub(crate) mod peer;
mod phases;
mod pose;
mod profiles;
mod pumps;
mod records;
mod refusals;
mod retry;
mod server_hellos;
mod signers;
mod signing;
mod stapling;
mod trust_settings;
mod versions;

#[test]
fn configs_report_key_logging_without_formatting_the_sink() {
    struct Sink;
    impl crate::tls::KeyLog for Sink {
        fn log(&self, _: crate::tls::KeyLogRecord<'_>) {}
    }

    assert!(!tls13_client_cfg().logs_keys());
    assert!(!tls13_server_cfg().logs_keys());
    let sink = alloc::sync::Arc::new(Sink);
    let client = tls13_client_builder()
        .key_log(alloc::sync::Arc::<Sink>::clone(&sink))
        .build()
        .unwrap();
    let server = tls13_server_builder().key_log(sink).build().unwrap();
    assert!(client.logs_keys() && server.logs_keys());
    for report in [alloc::format!("{client:?}"), alloc::format!("{server:?}")] {
        assert!(report.contains("key_log: true"));
        assert!(!report.contains("Sink"));
    }
}

/// Rewrites the `SignatureAndHashAlgorithm` of the first handshake
/// message of type `msg_type` in a plaintext flight - `ServerKeyExchange`
/// (12) or `CertificateVerify` (15) - to `scheme`, and flips a bit in
/// the middle of the signature when `tamper_sig`. `false` when no such message
/// is in the flight.
fn patch_signature(flight: &mut [u8], msg_type: u8, scheme: u16, tamper_sig: bool) -> bool {
    let Some((_, at, _)) = find_signature(flight, msg_type) else {
        return false;
    };
    flight[at..at + 2].copy_from_slice(&scheme.to_be_bytes());
    if tamper_sig {
        flight[at + 4 + 40] ^= 1;
    }
    true
}

/// Puts `vector` where such a message has its signature with the length in front of it,
/// which is the last thing in it.
fn replace_signature(flight: &mut Vec<u8>, msg_type: u8, vector: &[u8]) -> bool {
    let Some((record, at, end)) = find_signature(flight, msg_type) else {
        return false;
    };
    flight.splice(at + 2..end, vector.iter().copied());
    let len = u16::try_from(at + 2 + vector.len() - record - 5).unwrap();
    flight[record + 3..record + 5].copy_from_slice(&len.to_be_bytes());
    flight[record + 7..record + 9].copy_from_slice(&(len - 4).to_be_bytes());
    true
}

/// Where the record with that message begins, its scheme, and the end of the record. The
/// engines write one handshake message per record.
fn find_signature(flight: &[u8], msg_type: u8) -> Option<(usize, usize, usize)> {
    let mut i = 0;
    while i + 5 <= flight.len() {
        let len = usize::from(u16::from_be_bytes([flight[i + 3], flight[i + 4]]));
        let rec = i + 5;
        if flight[i] == 22 && flight[rec] == msg_type {
            let body = rec + 4;
            let scheme = if msg_type == 12 {
                // ECParameters (3) + point<1..2^8-1>, then the scheme.
                body + 4 + usize::from(flight[body + 3])
            } else {
                body
            };
            return Some((i, scheme, rec + len));
        }
        i = rec + len;
    }
    None
}

#[test]
fn debug_omits_payloads() {
    let request = SignatureRequest {
        scheme: SignatureScheme::ECDSA_SECP384R1_SHA384,
        message: alloc::vec![219;4096],
    };
    let text = alloc::format!("{request:?} {request:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}
