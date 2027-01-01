//! How long the Certificate message of a peer may be, over whole handshakes.

use super::options::*;
use crate::tls::connection::tests::pair::{drive_pair, run};
use crate::tls::refusal::expect::*;
use crate::tls::{
    CertificateMessageLimit, CertificateVerifier, ClientAuth, ClientConfig, ClientPolicy,
    ClientTargetBuilder, Connection, Error, Identity, PathLimit, PeerCertificates, ProtocolVersion,
    ServerConfig, ServerConfigBuilder, ServerPolicy, SigningKey, TlsLimit, Trust, VerifierError,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName};
use ProtocolVersion::{TLSv1_2, TLSv1_3};
use alloc::{format, string::String, sync::Arc, vec, vec::Vec};

const TOO_LONG: Error = Error::Limit(TlsLimit::CertificateMessage(128 * 1024));

fn limit(kib: usize) -> CertificateMessageLimit {
    CertificateMessageLimit::new(kib * 1024).unwrap()
}

fn hears(code: u8) -> Result<(), Error> {
    Err(Error::AlertReceived(crate::tls::AlertDescription::from_u8(
        code,
    )))
}

/// A leaf, and behind it two certificates that nobody needs and that have some 100 KiB each.
struct LongChain {
    chain: Vec<Vec<u8>>,
    key: SigningKey,
}

impl LongChain {
    fn new(seed: &[u8]) -> Self {
        let key = p256_key(seed);
        let signer = CertSigner::Ecdsa(&key);
        let label = "a".repeat(60);
        let names: Vec<String> = (0..500)
            .map(|n| format!("{label}.{label}.{label}.{n}.example"))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let name = DistinguishedName::common_name("long.example");
        let long = Certificate::fixture_self_hosts(
            &signer,
            &name,
            &validity(),
            1,
            crate::x509::DeclaredRole::EndEntity,
            &names,
        );
        let long = long.unwrap().to_der().to_vec();
        assert!((90 * 1024..128 * 1024).contains(&long.len()));
        Self {
            chain: vec![self_signed(&signer, &validity()), long.clone(), long],
            key: SigningKey::Ecdsa(key),
        }
    }

    fn server(&self, versions: &[ProtocolVersion]) -> ServerConfigBuilder {
        let identity = Identity::unchecked(self.chain.clone(), self.key.clone());
        ServerConfig::builder(ServerPolicy::public().versions(versions), identity)
    }
}

fn client(versions: &[ProtocolVersion]) -> ClientTargetBuilder {
    ClientConfig::builder(
        ClientPolicy::public().versions(versions),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name(HOST)
}

/// The default refuses a chain that the setting takes. The server asks for a certificate first,
/// and then takes one as long, by a setting of its own.
#[test]
fn a_chain_over_the_default_takes_the_setting() {
    let (own, theirs) = (
        LongChain::new(b"long-server"),
        LongChain::new(b"long-client"),
    );
    for versions in [&[TLSv1_2][..], &[TLSv1_3], &[TLSv1_2, TLSv1_3]] {
        for v in versions {
            for (at_client, at_server, expected) in [
                (Some(256), Some(256), (Ok(()), Ok(()))),
                (None, Some(256), (Err(TOO_LONG), hears(46))),
                (Some(256), None, (hears(46), Err(TOO_LONG))),
                // Less than the default is a limit too.
                (
                    Some(1),
                    Some(1),
                    (
                        Err(Error::Limit(TlsLimit::CertificateMessage(1024))),
                        hears(46),
                    ),
                ),
            ] {
                let mut auth = ClientAuth::new(
                    roots_of(&theirs.chain[0]),
                    crate::tls::ClientAuthMode::Required,
                )
                .unwrap();
                if let Some(kib) = at_server {
                    auth = auth.max_certificate_message(limit(kib));
                }
                let server = own.server(&[*v]).client_auth(auth).dated(now());
                let identity = Identity::unchecked(theirs.chain.clone(), theirs.key.clone());
                let mut client = client(versions).identity(identity);
                if let Some(kib) = at_client {
                    client = client.max_certificate_message(limit(kib));
                }
                // It stays in what is made of the configuration.
                let client = client.build().unwrap().to_builder().build().unwrap();
                let mut server = Connection::server(&server.build().unwrap());
                let out = run(&mut Connection::client(&client).unwrap(), &mut server);
                assert_eq!(
                    (out.client, out.server),
                    expected,
                    "{versions:?} {v:?} {at_client:?} {at_server:?}"
                );
            }
        }
    }
}

/// All of a TLS 1.2 server's first flight in as few records as it takes. What the hello has behind
/// it is judged by the engine that the hello chooses, and by the state that comes with it.
#[test]
fn a_chain_in_the_record_of_the_hello_has_the_limit_of_its_state() {
    let own = LongChain::new(b"long-server");
    let server = own.server(&[TLSv1_2]).build().unwrap();
    for versions in [&[TLSv1_2][..], &[TLSv1_2, TLSv1_3]] {
        for (kib, again, error, code) in [
            (Some(256), false, None, 0),
            (None, false, Some(TOO_LONG), 46),
            // None is due after the first one, so the setting does not count.
            (
                Some(512),
                true,
                Some(Error::Limit(TlsLimit::HandshakeMessage)),
                50,
            ),
        ] {
            let mut config = client(versions);
            if let Some(kib) = kib {
                config = config.max_certificate_message(limit(kib));
            }
            let mut client = Connection::client(&config.build().unwrap()).unwrap();
            let mut server = Connection::server(&server);
            server.feed(&client.pop()).unwrap();
            let mut messages = Vec::new();
            let mut wire = &*server.pop();
            while let Some(record) = crate::tls::codec::read_record(wire).unwrap() {
                messages.extend_from_slice(record.fragment);
                wire = &wire[record.len..];
            }
            if again {
                // Up to and with the Certificate, and then the header of one with 200 KiB.
                let len = |at: usize| {
                    let [_, a, b, c] = messages[at..at + 4] else {
                        panic!("a header has four bytes")
                    };
                    4 + u32::from_be_bytes([0, a, b, c]) as usize
                };
                let hello = len(0);
                assert_eq!(messages[hello], 11);
                let end = hello + len(hello);
                messages.truncate(end);
                messages.extend([11, 3, 0x20, 0]);
            }
            let mut wire = Vec::new();
            for part in messages.chunks(crate::tls::codec::MAX_PLAINTEXT_FRAGMENT) {
                crate::tls::codec::write_record(
                    &mut wire,
                    crate::tls::ContentType::Handshake,
                    TLSv1_2,
                    part,
                )
                .unwrap();
            }
            // The connection cuts what it is given, and an engine takes it at once as well.
            let fed = client.feed(&wire).map(drop);
            assert_eq!(client.negotiated_version(), Some(TLSv1_2));
            if let Some(error) = error {
                assert_eq!(fed, Err(error), "{versions:?} {kib:?}");
                assert_eq!(client.pop(), [21, 3, 3, 0, 2, 2, code]);
            } else {
                fed.unwrap();
                drive_pair(&mut client, &mut server);
                assert!(client.is_handshake_complete() && server.is_handshake_complete());
            }
        }
    }
}

struct Anybody;
impl CertificateVerifier for Anybody {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        panic!("asked about a certificate that is too large")
    }
}

/// However long the message may be, the limit on each certificate stays, whoever is trusted and
/// also for a leaf.
#[test]
fn a_raised_limit_lets_no_larger_certificate_through() {
    let own = LongChain::new(b"long-server");
    let most = straumr_pki::MAX_CERTIFICATE_BYTES;
    let trusted = [
        Trust::dangerously_accept_invalid_certificates(),
        Trust::roots(roots_of(&own.chain[0])).unwrap(),
        Trust::platform_verifier(Arc::new(Anybody)),
    ];
    for trust in trusted {
        for v in [TLSv1_2, TLSv1_3] {
            for place in [0, 1] {
                let mut chain = vec![own.chain[0].clone()];
                chain.insert(place, vec![0x30; most + 1]);
                let policy = ServerPolicy::public().versions(&[v]);
                let identity = Identity::unchecked(chain, own.key.clone());
                let server = ServerConfig::builder(policy, identity).build().unwrap();
                let client = client(&[v]).trust(trust.clone());
                let client = client.max_certificate_message(limit(512)).build().unwrap();
                let out = run(
                    &mut Connection::client(&client).unwrap(),
                    &mut Connection::server(&server),
                );
                let reason = Reason::Limit(PathLimit::CertificateBytes);
                let expected = Err(Fault::positioned(reason, crate::tls::ChainIndex(place)).into());
                assert_eq!(out.client, expected, "{trust:?} {v:?}");
            }
        }
    }
}
