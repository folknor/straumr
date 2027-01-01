//! Mutation inputs describe edits to reproducible, full-sized objects.
//! The engine caps inputs at [`MAX_INPUT`](straumr_fuzz_engine::MAX_INPUT) bytes. An offset
//! reaches even the last
//! hint of a 4627-byte signature and the end of an expanded private key.
use std::sync::{Arc, LazyLock};
#[path = "../../../crates/straumr-crypto/src/fixture_drbg.rs"]
pub(crate) mod fixture_drbg;
use fixture_drbg::FixtureDrbg;
use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_crypto::{
    der::{Reader, encode_integer, encode_octet_string, encode_sequence, encode_tlv},
    hash::Sha256,
    keys::AnyPublicKey,
    mldsa::{MlDsaPrivateKey, MlDsaPublicKey, MlDsaSignature, ParameterSet},
};
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_pki::{RootCertStore, x509::Certificate};
use straumr_tls::tls::{
    ClientConfig, ClientPolicy, Connection, Identity, PrivateAuthentication, PrivateExchange,
    RootTrust, ServerConfig, ServerPolicy, SigningKey,
};

pub(super) const TARGETS: &[Target] = &[
    Target {
        name: "mldsa_keys",
        run: keys,
        words: crate::der::WORDS,
        seeds: || {
            vec![
                Seed::new("whole", [1], &["expanded", "public"]),
                // It leaves a public key that is as good as any.
                Seed::new("another byte", [1, 0, 0, 1], &["public"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "mldsa_signature",
        run: signature,
        words: &[],
        seeds: || {
            vec![
                Seed::new("whole", [2], &["read", "verified"]),
                Seed::new("another byte", [2, 0, 0, 1], &["read"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "mldsa_der",
        run: der,
        words: crate::der::WORDS,
        seeds: || {
            // The first is ML-DSA-44, and the next form of it is three further on.
            vec![
                Seed::new("public", [0], &["public"]),
                Seed::new("seed", [3], &["private"]),
                Seed::new("expanded", [6], &["private"]),
                Seed::new("both", [9], &["private"]),
                Seed::new("certificate", [12], &["identity"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "p384_mlkem1024_client_share",
        run: client_share,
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
        run: server_share,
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

fn edited(original: &[u8], edits: &[u8]) -> Vec<u8> {
    let mut out = original.to_vec();
    let (chunks, tail) = edits.as_chunks::<3>();
    for change in chunks {
        let offset = usize::from(u16::from_le_bytes([change[0], change[1]]));
        out[offset % original.len()] ^= change[2];
    }
    match tail {
        [n] => out.truncate(out.len().saturating_sub(1 + usize::from(*n))),
        [_, b] => out.push(*b),
        _ => {}
    }
    out
}

struct Fixture {
    key: MlDsaPrivateKey,
    signature: Vec<u8>,
    containers: [Vec<u8>; 5],
}

use crate::fixtures::{now, validity};

static SETS: LazyLock<[Fixture; 3]> = LazyLock::new(|| {
    use ParameterSet::{MlDsa44, MlDsa65, MlDsa87};
    [MlDsa44, MlDsa65, MlDsa87].map(|set| {
        let mut rng = FixtureDrbg::<Sha256>::new(b"fuzz ML-DSA", b"fixture").unwrap();
        let (cert, key) =
            Certificate::loopback_mldsa_with_rng(set, &validity(), &[], &mut rng).unwrap();
        let signature = key.try_sign(&mut rng, b"m").unwrap().into_bytes();
        let expanded = MlDsaPrivateKey::from_expanded_bytes(set, key.expanded_bytes()).unwrap();
        let spki = key.public_key().to_spki_der();
        let algorithm = Reader::new(&spki)
            .read_sequence()
            .unwrap()
            .read_element()
            .unwrap()
            .encoded();
        let pair = encode_sequence(
            &[
                encode_octet_string(key.seed().unwrap()),
                encode_octet_string(key.expanded_bytes()),
            ]
            .concat(),
        );
        let public = encode_tlv(
            straumr_crypto::der::tag::Tag::primitive::<1>(),
            &[&[0][..], key.public_key().as_bytes()].concat(),
        );
        let both = encode_sequence(
            &[
                encode_integer(&[1]),
                algorithm.to_vec(),
                encode_octet_string(&pair),
                public,
            ]
            .concat(),
        );
        assert!(
            straumr_crypto::keys::PrivateKeyReadOptions::new()
                .read_der_as::<MlDsaPrivateKey>(&both)
                .is_ok()
        );
        let containers = [
            spki,
            key.to_pkcs8_der().to_vec(),
            expanded.to_pkcs8_der().to_vec(),
            both,
            cert.to_der().to_vec(),
        ];
        Fixture {
            key,
            signature,
            containers,
        }
    })
});

fn select(data: &[u8]) -> (&Fixture, usize, &[u8]) {
    let (choice, edits) = data.split_first().unwrap_or((&0, &[]));
    let i = usize::from(*choice);
    (&SETS[i % 3], i / 3, edits)
}

fn keys(data: &[u8], marks: &mut Marks) {
    let (fixture, _, edits) = select(data);
    let key = &fixture.key;
    let set = key.parameter_set();
    for input in [data, &edited(key.expanded_bytes(), edits)] {
        if let Ok(read) = MlDsaPrivateKey::from_expanded_bytes(set, input) {
            assert_eq!(read.expanded_bytes(), input);
            marks.reached("expanded");
        }
    }
    for input in [data, &edited(key.public_key().as_bytes(), edits)] {
        if let Ok(read) = MlDsaPublicKey::from_bytes(set, input) {
            assert_eq!(read.as_bytes(), input);
            marks.reached("public");
        }
    }
}

fn signature(data: &[u8], marks: &mut Marks) {
    let (fixture, _, edits) = select(data);
    let key = fixture.key.public_key();
    let set = key.parameter_set();
    for input in [data, &edited(&fixture.signature, edits)] {
        let Ok(read) = MlDsaSignature::from_bytes(set, input) else {
            continue;
        };
        // Whether it is right or wrong, it has one encoding.
        assert_eq!((read.parameter_set(), read.as_bytes()), (set, input));
        marks.reached("read");
        if key.verify(b"m", &read).is_ok() {
            marks.reached("verified");
        }
    }
}

fn der(data: &[u8], marks: &mut Marks) {
    let (fixture, form, edits) = select(data);
    let original = &fixture.containers[form % fixture.containers.len()];
    for input in [data, &edited(original, edits)] {
        // For what they check. How far this gets in them is for their own targets.
        super::keys::public_keys(input, &mut Marks::default());
        super::x509::certificate(input, &mut Marks::default());
        if let Ok(key) =
            straumr_crypto::keys::PrivateKeyReadOptions::new().read_der_as::<MlDsaPrivateKey>(input)
        {
            let read = straumr_crypto::keys::PrivateKeyReadOptions::new()
                .read_der_as::<MlDsaPrivateKey>(&key.to_pkcs8_der())
                .unwrap();
            assert_eq!(read.expanded_bytes(), key.expanded_bytes());
            marks.reached("private");
        }
        if let Ok(key) = MlDsaPublicKey::from_spki_der(input) {
            assert_eq!(input, key.to_spki_der());
            marks.reached("public");
        }
        if let Ok(cert) = Certificate::from_der((input).to_vec()) {
            let key = SigningKey::MlDsa(fixture.key.clone());
            if Identity::new(vec![cert.to_der().to_vec()], key).is_ok() {
                let own = AnyPublicKey::MlDsa(fixture.key.public_key().clone());
                assert!(cert.subject_public_key_matches(&own));
                marks.reached("identity");
            }
        }
    }
}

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
    .rng(Arc::new(Fixed))
    .build()
    .unwrap();
    let server = ServerConfig::builder(
        ServerPolicy::private_with(exchange, auth).cipher_suites(&suites),
        id,
    )
    .rng(Arc::new(Fixed))
    .build()
    .unwrap();
    (client, server)
});

// Keep framing intact for substitutions. A deletion or insertion updates
// all enclosing lengths so malformed shares reach the group decoder.
fn mutate_share(mut wire: Vec<u8>, edits: &[u8], speaker: crate::tls_peers::Endpoint) -> Vec<u8> {
    let at = wire
        .windows(4)
        .position(|w| w == [0x11, 0xed, 0x06, 0x81])
        .unwrap();
    let start = at + 4;
    let end = start + 1665;
    let share = edited(&wire[start..end], edits);
    let delta = isize::try_from(share.len()).unwrap() - 1665;
    let mut lengths = vec![3, 7, at + 2];
    if speaker == crate::tls_peers::Endpoint::Client {
        let suites = 44 + usize::from(wire[43]);
        let compression =
            suites + 2 + usize::from(u16::from_be_bytes([wire[suites], wire[suites + 1]]));
        lengths.extend([
            compression + 1 + usize::from(wire[compression]),
            at - 4,
            at - 2,
        ]);
    } else {
        lengths.extend([47 + usize::from(wire[43]), at - 2]);
    }
    for i in lengths {
        let n = u16::from_be_bytes([wire[i], wire[i + 1]]);
        let n = usize::from(n).checked_add_signed(delta).unwrap();
        wire[i..i + 2].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
    }
    drop(wire.splice(start..end, share));
    wire
}

fn client_share(data: &[u8], marks: &mut Marks) {
    let hello = Connection::client(&PEERS.0).unwrap().pop();
    let mut server = Connection::server(&PEERS.1);
    let result = server.feed(&mutate_share(
        hello,
        data,
        crate::tls_peers::Endpoint::Client,
    ));
    if result.is_ok() {
        marks.reached("accepted");
    }
}

fn server_share(data: &[u8], marks: &mut Marks) {
    let mut client = Connection::client(&PEERS.0).unwrap();
    let mut server = Connection::server(&PEERS.1);
    server.feed(&client.pop()).unwrap();
    let result = client.feed(&mutate_share(
        server.pop(),
        data,
        crate::tls_peers::Endpoint::Server,
    ));
    if result.is_ok() {
        marks.reached("accepted");
    }
}
