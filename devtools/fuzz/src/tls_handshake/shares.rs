//! A single hybrid exchange. Keep the P384 identity and fixed entropy
//! of these recorded flights. The general hybrid scenarios use ML-DSA.
use crate::{
    fixtures::{now, validity},
    tls_peers::Endpoint,
    tls_wire as wire,
};
use std::sync::LazyLock;
use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_crypto::hash::Sha256;
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_pki::{RootCertStore, x509::Certificate};
use straumr_test_crypto::FixtureDrbg;
use straumr_tls::tls::{
    ClientConfig, ClientPolicy, Connection, Identity, PrivateAuthentication, PrivateExchange,
    RootTrust, ServerConfig, ServerPolicy, SigningKey,
};

pub(crate) const TARGETS: &[Target] = &[
    Target {
        name: "p384_mlkem1024_client_share",
        run: |data, marks| run(Endpoint::Client, data, marks),
        words: crate::client_hello::WORDS,
        seeds: || {
            vec![
                Seed::new("whole", [], &["accepted"]),
                Seed::new("another byte", [0, 0, 1], &[]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "p384_mlkem1024_server_share",
        run: |data, marks| run(Endpoint::Server, data, marks),
        words: crate::client_hello::WORDS,
        seeds: || {
            vec![
                Seed::new("whole", [], &["accepted"]),
                Seed::new("another byte", [0, 0, 1], &[]),
            ]
        },
        mutate: None,
    },
];

// Reproducible hellos only. No traffic leaves this process.
struct Fixed;
impl EntropySource for Fixed {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        dest.fill(1);
        Ok(())
    }
}

static PEERS: LazyLock<(straumr_tls::tls::ClientTarget, ServerConfig)> = LazyLock::new(|| {
    let mut rng = FixtureDrbg::<Sha256>::new(b"fuzz hybrid", b"fixture").unwrap();
    let (cert, key) = Certificate::loopback_server_with_rng(
        &validity(),
        &[straumr_pki::ReferenceName::parse("localhost").unwrap()],
        &mut rng,
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der()).unwrap();
    let id = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
    let exchange = PrivateExchange::Secp384r1MlKem1024;
    let auth = PrivateAuthentication::P384;
    let suites = [straumr_tls::tls::SupportedCipherSuite::Aes128GcmSha256];
    let client = ClientConfig::builder(
        ClientPolicy::private_with(exchange, auth).cipher_suites(&suites),
        RootTrust::new(roots).unwrap().verification_time(now()),
    )
    .server_name("localhost")
    .rng(straumr_base::entropy::SharedEntropy::new(Fixed))
    .build()
    .unwrap();
    let server = ServerConfig::builder(
        ServerPolicy::private_with(exchange, auth).cipher_suites(&suites),
        id,
    )
    .rng(straumr_base::entropy::SharedEntropy::new(Fixed))
    .build()
    .unwrap();
    (client, server)
});

fn vector(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).unwrap();
    [&len.to_be_bytes()[..], bytes].concat()
}

fn run(speaker: Endpoint, data: &[u8], marks: &mut Marks) {
    let mut client = Connection::client(&PEERS.0).unwrap();
    let mut server = Connection::server(&PEERS.1);
    let hello = client.pop();
    let (flight, receiver) = match speaker {
        Endpoint::Client => (hello, &mut server),
        Endpoint::Server => {
            server.feed(&hello).unwrap();
            (server.pop(), &mut client)
        }
    };
    let records = wire::records(&flight);
    let first = &records[0];
    assert_eq!(first.content, wire::HANDSHAKE);
    let mut raw = first.body.to_vec();
    let at = wire::extensions_at(&raw).unwrap();
    let mut rest = &raw[at..];
    let list = wire::extensions(wire::vector(&mut rest, 2).unwrap()).unwrap();
    let mut rebuilt = Vec::new();
    let mut verdict = None;
    for (id, body) in list {
        rebuilt.extend(u16::try_from(id).unwrap().to_be_bytes());
        if id != usize::from(wire::KEY_SHARE.0) {
            rebuilt.extend(vector(body));
            continue;
        }
        let client = speaker == Endpoint::Client;
        let mut entries = body;
        if client {
            entries = wire::vector(&mut entries, 2).unwrap();
        }
        let (group, mut tail) = entries.split_at(2);
        assert_eq!(group, [0x11, 0xed]);
        let share = wire::vector(&mut tail, 2).unwrap();
        assert!(tail.is_empty());
        let edited = crate::pq::edited(share, data);
        verdict = Some(if edited == share {
            Some(true)
        } else if edited.len() != share.len() || !client {
            Some(false)
        } else {
            None
        });
        let entry = [group, &vector(&edited)].concat();
        let value = if client { vector(&entry) } else { entry };
        rebuilt.extend(vector(&value));
    }
    super::script::end_with(&mut raw, at, &rebuilt);
    let mut changed = wire::plain(first.content, first.version, &raw);
    for record in &records[1..] {
        changed.extend(wire::plain(record.content, record.version, record.body));
    }
    let expected = verdict.expect("the hybrid key share");
    if expected == Some(true) {
        assert_eq!(flight, changed);
    }
    let accepted = receiver.feed(&changed).is_ok();
    // A changed server hello cannot authenticate the remaining flight.
    // A different full-length client key may itself be valid.
    if let Some(expected) = expected {
        assert_eq!(accepted, expected);
    }
    if accepted {
        marks.reached("accepted");
    }
}

#[test]
fn edits_that_change_length_or_cancel() {
    for speaker in [Endpoint::Client, Endpoint::Server] {
        for edits in [&[1][..], &[0, 1], &[0, 0, 1, 0, 0, 1]] {
            run(speaker, edits, &mut Marks::default());
        }
    }
}
