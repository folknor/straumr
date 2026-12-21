//! Engine loopbacks share deterministic identities and a bounded flight pump.
use super::*;
use crate::ec::{BoxedEcdsaPrivateKey, CurveId, Ed25519PrivateKey};
use crate::hash::Sha256;
use crate::rng::{HmacDrbg, RngCore};
use crate::rsa::BoxedRsaPrivateKey;
use crate::test_util::rsa_test_key_a;
use crate::tls::codec::{
    CipherSuite, ClientHello, NamedGroup, ReadCursor, ServerHello, extension as ext,
    handshake12::HelloRequest, hs_type, read_handshake, read_record,
};
use crate::tls::pair::{drive_pair, drive_until_client_error, try_drive_pair};
use crate::tls::{ContentType, Error, ProtocolVersion, RootCertStore};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use fixtures::{client_config, client_config12, fixture_time};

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

/// An Ed25519 self-signed server config plus its certificate DER.
fn ed25519_server() -> (ServerConfig, Vec<u8>) {
    let mut rng = HmacDrbg::<Sha256>::new(b"loopback-ed-key", b"nonce", &[]);
    let key = Ed25519PrivateKey::generate(&mut rng);
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &name,
        &validity,
        1,
        false,
        &["loopback.example"],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    (
        ServerConfig::with_ed25519(alloc::vec![der.clone()], key),
        der,
    )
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

    let mut crng = HmacDrbg::<Sha256>::new(b"loopback-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"loopback-server", b"nonce", &[]);

    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        "loopback.example",
        &mut crng,
        suites,
        groups,
    );
    let mut server = ServerConnection::new(server_config, srng);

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
    let mut rng = HmacDrbg::<Sha256>::new(b"loopback-ec12-key", b"nonce", &[]);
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
    let (server_config, cert_der) = server;
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"loopback12-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"loopback12-server", b"nonce", &[]);

    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
        &mut crng,
        suites,
        groups,
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);

    assert!(!client.is_handshaking(), "client did not finish");
    assert!(!server.is_handshaking(), "server did not finish");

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

/// An Ed25519 self-signed server config plus its certificate DER.
fn eddsa_server12() -> (ServerConfig12, Vec<u8>) {
    use crate::ec::Ed25519PrivateKey;
    let mut rng = HmacDrbg::<Sha256>::new(b"loopback-eddsa12-key", b"nonce", &[]);
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let issue = |signer: &CertSigner<'_>| {
        Certificate::self_signed_general(signer, &name, &validity, 1, false, &["loopback.example"])
            .unwrap()
            .to_der()
            .to_vec()
    };
    let key = Ed25519PrivateKey::generate(&mut rng);
    let der = issue(&CertSigner::Ed25519(&key));
    (
        ServerConfig12::with_ed25519(alloc::vec![der.clone()], key),
        der,
    )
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
/// the middle of the signature when `tamper_sig`. One handshake message
/// per record, as the engines write them. `false` when no such message
/// is in the flight.
fn patch_signature(flight: &mut [u8], msg_type: u8, scheme: u16, tamper_sig: bool) -> bool {
    let mut i = 0;
    while i + 5 <= flight.len() {
        let len = usize::from(u16::from_be_bytes([flight[i + 3], flight[i + 4]]));
        let rec = i + 5;
        if flight[i] == 22 && flight[rec] == msg_type {
            let body = rec + 4;
            let off = if msg_type == 12 {
                // ECParameters (3) + point<1..2^8-1>, then the scheme.
                body + 4 + usize::from(flight[body + 3])
            } else {
                body
            };
            flight[off..off + 2].copy_from_slice(&scheme.to_be_bytes());
            if tamper_sig {
                flight[off + 4 + 40] ^= 1;
            }
            return true;
        }
        i = rec + len;
    }
    false
}

// ----- RFC 7627 Extended Master Secret (HIGH #6) -----

/// Drives a fresh loopback handshake (with the server unmodified) and
/// returns the connected client/server pair. Panics on any handshake
/// error.
fn drive_ems_handshake() -> (ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>) {
    let (server_config, cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"ems-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"ems-s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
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
    let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
    let srng = HmacDrbg::<Sha256>::new(tag, b"s", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        "loopback.example",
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
    let mut crng = HmacDrbg::<Sha256>::new(tag, b"nonce", &[]);
    ClientConnection::new_with_offer(
        client_config(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    )
}

// ----- TLS-CORE-4: ticket domain separation + client-auth binding -----

/// A self-signed Ed25519 client certificate (DER) and its key.
// Only the `std`-gated resumption cases use this.
fn ed25519_client_cert(seed: &[u8]) -> (Vec<u8>, crate::ec::Ed25519PrivateKey) {
    use crate::x509::CertSigner;
    let mut rng = HmacDrbg::<Sha256>::new(seed, b"client-key", &[]);
    let key = crate::ec::Ed25519PrivateKey::generate(&mut rng);
    let name = DistinguishedName::common_name("audit-client");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &name,
        &validity,
        1,
        false,
        &["audit-client"],
    )
    .unwrap();
    (cert.to_der().to_vec(), key)
}
// ---- TLS-CORE-7 leftovers: PSK resumption across a HelloRetryRequest ----

/// Phase 1 of the HRR+PSK tests: a plain handshake that mints a ticket.
/// `max_early_data` > 0 makes the ticket 0-RTT capable.
// Only the `std`-gated resumption cases use this.
fn hrr_psk_session(seed: &[u8], max_early_data: u32) -> (super::StoredSession, Vec<u8>) {
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x7cu8; 32])))
        .with_max_early_data(max_early_data);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(seed, b"c1", &[]);
    let srng = HmacDrbg::<Sha256>::new(seed, b"s1", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    try_drive_pair(&mut client, &mut server).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
    let session = client.take_session().expect("ticket issued");
    (session, cert_der)
}

/// Phase 2 setup: a server that insists on SECP256R1 (so the client's
/// X25519-only share triggers an HRR) and a resuming client that
/// advertises both groups but ships a share only for X25519.
// Only the `std`-gated resumption cases use this.
fn hrr_psk_pair(
    seed: &[u8],
    session: super::StoredSession,
    cert_der: Vec<u8>,
    max_early_data: u32,
) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
    let (server_config, _) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x7cu8; 32])))
        .with_max_early_data(max_early_data)
        .with_preferred_key_exchange_group(crate::tls::NamedGroup::Secp256r1);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(seed, b"c2", &[]);
    let srng = HmacDrbg::<Sha256>::new(seed, b"s2", &[]);
    let client = ClientConnection::new_with_offer_partial_shares(
        client_config(roots).with_session(session),
        "loopback.example",
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519, NamedGroup::SECP256R1],
        &[NamedGroup::X25519],
    );
    let server = ServerConnection::new(server_config, srng);
    (client, server)
}

/// A plaintext handshake record carrying one ServerHello-shaped message:
/// true iff its `random` is the HelloRetryRequest sentinel.
// Only the `std`-gated resumption cases use this.
fn is_hrr_record(rec: &[u8]) -> bool {
    // record header (5) + handshake header (4) + legacy_version (2).
    rec.len() >= 5 + 4 + 2 + 32
        && rec[0] == 0x16
        && rec[5] == crate::tls::codec::hs_type::SERVER_HELLO
        && rec[11..43] == crate::tls::codec::HRR_RANDOM
}

/// Decodes the ClientHello inside a plaintext handshake record.
// Only the `std`-gated resumption cases use this.
fn decode_ch_record(rec: &[u8]) -> crate::tls::codec::ClientHello {
    use crate::tls::codec::{ClientHello, ReadCursor, read_handshake};
    assert_eq!(rec[0], 0x16, "CH2 must be a plaintext handshake record");
    let mut c = ReadCursor::new(&rec[5..]);
    let (ty, body) = read_handshake(&mut c).unwrap();
    assert_eq!(ty, crate::tls::codec::hs_type::CLIENT_HELLO);
    ClientHello::decode(body).unwrap()
}

/// Drives CH1 → HRR → CH2 by hand and returns the CH2 record, leaving
/// the server just before it consumes CH2.
// Only the `std`-gated resumption cases use this.
fn hrr_psk_ch2(
    client: &mut ClientConnection,
    server: &mut ServerConnection<HmacDrbg<Sha256>>,
) -> Vec<u8> {
    let ch1 = client.write_tls();
    server.read_tls(&ch1);
    server.process_new_packets().unwrap();
    let hrr = server.write_tls();
    assert!(is_hrr_record(&hrr), "server must answer CH1 with an HRR");
    client.read_tls(&hrr);
    client.process_new_packets().unwrap();
    let ch2 = client.write_tls();
    assert!(!ch2.is_empty(), "client must emit CH2");
    ch2
}

mod alerts;
mod authentication;
mod client_auth;
mod conformance;
mod early_data;
mod exporters;
mod fixtures;
mod handshake;
mod key_update;
mod keylog;
mod negotiation;
mod options;
mod raw_keys;
mod records;
mod resumption;
mod retry;
mod signing;
mod suites;
mod versions;
