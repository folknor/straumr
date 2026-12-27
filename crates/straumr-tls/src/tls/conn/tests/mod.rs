//! Engine loopbacks share deterministic identities and a bounded flight pump.
use super::*;
use crate::test_util::rsa_test_key_a;
use crate::tls::codec::{
    CipherSuite, ClientHello, NamedGroup, ServerHello, extension as ext, handshake12::HelloRequest,
    hs_type, read_handshake, read_record,
};
use crate::tls::pair::{drive_pair, drive_until_client_error};
use crate::tls::{
    ContentType, Error, ExtensionRule, FormRule, HandshakeField as Field,
    HandshakeMessage as Message, KeyShareRule, ProtocolFault, ProtocolVersion, RecordRule,
    RootCertStore, VersionFault,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use alloc::vec::Vec;
use fixtures::{client_config, client_config12, fixture_time};
use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use straumr_crypto::hash::Sha256;
use straumr_crypto::rng::{HmacDrbg, RngCore};
use straumr_crypto::rsa::BoxedRsaPrivateKey;

/// An RSA self-signed server config plus its certificate DER (for the
/// client's trust store).
fn rsa_server() -> (ServerConfig, Vec<u8>) {
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::rsa_server_cert(&key, &name, &validity, "loopback.example");
    let der = cert.to_der().to_vec();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    (ServerConfig::with_rsa(alloc::vec![der.clone()], boxed), der)
}

/// A P-384 self-signed server config plus its certificate DER.
fn p384_server() -> (ServerConfig, Vec<u8>) {
    let (der, key) = p384_cert(b"loopback-server", "loopback.example");
    (ServerConfig::with_ecdsa(alloc::vec![der.clone()], key), der)
}

/// The same identity for the TLS 1.2 engine.
fn p384_server12() -> (ServerConfig12, Vec<u8>) {
    let (der, key) = p384_cert(b"loopback-server", "loopback.example");
    (
        ServerConfig12::with_ecdsa(alloc::vec![der.clone()], key),
        der,
    )
}

/// A self-signed P-384 client certificate (DER) and its key.
fn p384_client_cert(seed: &[u8]) -> (Vec<u8>, BoxedEcdsaPrivateKey) {
    p384_cert(seed, "audit-client")
}

fn p384_cert(seed: &[u8], name: &str) -> (Vec<u8>, BoxedEcdsaPrivateKey) {
    let key = crate::test_util::p384_key(seed);
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name(name),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &[name],
    )
    .unwrap();
    (cert.to_der().to_vec(), key)
}

/// Every group there is, for servers of tests that pick one through the client.
fn all_groups() -> Vec<NamedGroup> {
    crate::tls::groups::wire(&crate::tls::NamedGroup::ALL)
}

/// Runs a full in-process handshake with an RSA server, then exchanges
/// application data in both directions.
fn run(suites: &[CipherSuite], groups: &[NamedGroup]) {
    run_with(rsa_server(), suites, groups);
}

/// Runs a full in-process handshake against `(server_config, cert_der)`,
/// then exchanges application data in both directions.
fn run_with(server: (ServerConfig, Vec<u8>), suites: &[CipherSuite], groups: &[NamedGroup]) {
    let (server_config, cert_der) = server;
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"loopback-client", b"nonce");
    let srng = crate::test_util::drbg(b"loopback-server", b"nonce");

    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        suites,
        groups,
    );
    let mut server = ServerConnection::new(server_config.with_groups(all_groups()), srng);

    drive_pair(&mut client, &mut server);

    assert!(!client.is_handshaking(), "client did not finish");
    assert!(!server.is_handshaking(), "server did not finish");

    // Application data, client -> server.
    client.send_application_data(b"ping from client").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"ping from client");

    // Application data, server -> client.
    server.send_application_data(b"pong from server").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"pong from server");
}

/// An RSA self-signed server config plus its certificate DER (for the
/// client's trust store).
fn rsa_server12() -> (ServerConfig12, Vec<u8>) {
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::rsa_server_cert(&key, &name, &validity, "loopback.example");
    let der = cert.to_der().to_vec();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    (
        ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed),
        der,
    )
}

/// A P-256 ECDSA self-signed server config plus its certificate DER.
fn ecdsa_server12() -> (ServerConfig12, Vec<u8>) {
    let mut rng = crate::test_util::drbg(b"loopback-ec12-key", b"nonce");
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("loopback.example");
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
        &["loopback.example"],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    (
        ServerConfig12::with_ecdsa(alloc::vec![der.clone()], key),
        der,
    )
}

/// Runs a full in-process TLS 1.2 handshake against `(server_config, cert)`
/// using the given offered suites/groups, then exchanges application data
/// in both directions.
fn run_with12(server: (ServerConfig12, Vec<u8>), suites: &[CipherSuite], groups: &[NamedGroup]) {
    let (mut server_config, cert_der) = server;
    server_config.groups = crate::tls::groups::wire12(&crate::tls::NamedGroup::ALL);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"loopback12-client", b"nonce");
    let srng = crate::test_util::drbg(b"loopback12-server", b"nonce");

    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        suites,
        groups,
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);

    assert!(!client.is_handshaking(), "client did not finish");
    assert!(!server.is_handshaking(), "server did not finish");
    assert_eq!(client.transcript_len_for_test(), 0);
    assert_eq!(server.transcript_len_for_test(), 0);

    // Suite agreement.
    assert_eq!(
        client.negotiated_cipher_suite(),
        server.negotiated_cipher_suite(),
        "client and server disagree on cipher suite",
    );

    // Application data, client -> server.
    client.send_application_data(b"ping from client").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"ping from client");

    // Application data, server -> client.
    server.send_application_data(b"pong from server").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"pong from server");
}

/// Drives `client` and `server` to completion, `tamper` seeing every
/// flight before it is delivered (`true`: the flight is from the
/// server). The first error either side reports ends the exchange, as
/// `(client_side, error)`.
fn pump12_with(
    client: &mut ClientConnection12,
    server: &mut ServerConnection12<HmacDrbg<Sha256>>,
    mut tamper: impl FnMut(bool, &mut Vec<u8>),
) -> Result<(), (bool, crate::tls::Error)> {
    for _ in 0..16 {
        let mut c = client.write_tls();
        if !c.is_empty() {
            tamper(false, &mut c);
            server.read_tls(&c);
            server.process_new_packets().map_err(|e| (false, e))?;
        }
        let mut s = server.write_tls();
        if !s.is_empty() {
            tamper(true, &mut s);
            client.read_tls(&s);
            client.process_new_packets().map_err(|e| (true, e))?;
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    Ok(())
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

// ----- RFC 7627 Extended Master Secret -----

/// Drives a fresh loopback handshake (with the server unmodified) and
/// returns the connected client/server pair. Panics on any handshake
/// error.
fn drive_ems_handshake() -> (ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>) {
    let (server_config, cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"ems-c", b"nonce");
    let srng = crate::test_util::drbg(b"ems-s", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

fn connected_pair_with_identity(
    server_config: ServerConfig,
    cert_der: Vec<u8>,
    tag: &[u8],
) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(tag, b"c");
    let srng = crate::test_util::drbg(tag, b"s");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

fn x25519_client(tag: &[u8]) -> ClientConnection {
    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(tag, b"nonce");
    ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    )
}

/// Decodes the ClientHello inside a plaintext handshake record.
fn decode_ch_record(rec: &[u8]) -> crate::tls::codec::ClientHello {
    use crate::tls::codec::{ClientHello, read_handshake};
    assert_eq!(rec[0], 0x16, "CH2 must be a plaintext handshake record");
    let (ty, body) = read_handshake(&rec[5..]).unwrap();
    assert_eq!(ty, crate::tls::codec::hs_type::CLIENT_HELLO);
    ClientHello::decode(body).unwrap()
}

mod alerts;
mod authentication;
mod client_auth;
mod conformance;
mod exporters;
mod fixtures;
mod handshake;
mod key_shares;
mod key_update;
mod keylog;
mod negotiation;
mod options;
mod records;
mod retry;
mod signing;
mod versions;
