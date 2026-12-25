//! Mutation inputs describe edits to reproducible, full-sized objects.
//! The engine caps inputs at [`MAX_INPUT`](straumr_fuzz_engine::MAX_INPUT) bytes. An offset
//! reaches even the last
//! hint of a 4627-byte signature and the end of an expanded private key.
use std::sync::{Arc, LazyLock};
use straumr_fuzz_engine::Target;
use straumr_tls::{
    der::{Reader, encode_integer, encode_octet_string, encode_sequence, encode_tlv},
    hash::Sha256,
    mldsa::{ParameterSet, PrivateKey, PublicKey},
    rng::{HmacDrbg, RngError},
    tls::{
        ClientConfig, ClientPolicy, Connection, EntropySource, Identity, PrivateAuthentication,
        PrivateExchange, RootCertStore, ServerConfig, ServerPolicy, SigningKey,
    },
    x509::{Certificate, Time, Validity},
};

pub(super) const TARGETS: &[Target] = &[
    ("mldsa_keys", keys, super::DER_WORDS, &[1, 0, 0, 1]),
    ("mldsa_signature", signature, &[], &[2, 0, 0, 1]),
    ("mldsa_der", der, super::DER_WORDS, &[0, 0, 0, 1]),
    (
        "p384_mlkem1024_client_share",
        client_share,
        super::TLS_WORDS,
        &[0, 0, 1],
    ),
    (
        "p384_mlkem1024_server_share",
        server_share,
        super::TLS_WORDS,
        &[0, 0, 1],
    ),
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
    key: PrivateKey,
    signature: Vec<u8>,
    containers: [Vec<u8>; 5],
}

fn validity() -> Validity {
    Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    )
}

static SETS: LazyLock<[Fixture; 3]> = LazyLock::new(|| {
    use ParameterSet::{MlDsa44, MlDsa65, MlDsa87};
    [MlDsa44, MlDsa65, MlDsa87].map(|set| {
        let mut rng = HmacDrbg::<Sha256>::new(b"fuzz ML-DSA", b"fixture", &[]).unwrap();
        let (cert, key) =
            Certificate::loopback_mldsa_with_rng(set, &validity(), &[], &mut rng).unwrap();
        let signature = key.try_sign(&mut rng, b"m").unwrap();
        let expanded = PrivateKey::from_expanded_bytes(set, key.expanded_bytes()).unwrap();
        let spki = key.public_key().to_spki_der();
        let algorithm = Reader::new(&spki)
            .read_sequence()
            .unwrap()
            .read_element()
            .unwrap();
        let pair = encode_sequence(
            &[
                encode_octet_string(key.seed().unwrap()),
                encode_octet_string(key.expanded_bytes()),
            ]
            .concat(),
        );
        let public = encode_tlv(0x81, &[&[0][..], key.public_key().as_bytes()].concat());
        let both = encode_sequence(
            &[
                encode_integer(&[1]),
                algorithm.to_vec(),
                encode_octet_string(&pair),
                public,
            ]
            .concat(),
        );
        assert!(PrivateKey::from_pkcs8_der(&both).is_ok());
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

fn keys(data: &[u8]) {
    let (fixture, _, edits) = select(data);
    let key = &fixture.key;
    let set = key.parameter_set();
    for input in [data, &edited(key.expanded_bytes(), edits)] {
        if let Ok(read) = PrivateKey::from_expanded_bytes(set, input) {
            assert_eq!(read.expanded_bytes(), input);
        }
    }
    for input in [data, &edited(key.public_key().as_bytes(), edits)] {
        if let Ok(read) = PublicKey::from_bytes(set, input) {
            assert_eq!(read.as_bytes(), input);
        }
    }
}

fn signature(data: &[u8]) {
    let (fixture, _, edits) = select(data);
    let key = fixture.key.public_key();
    for input in [data, &edited(&fixture.signature, edits)] {
        if key.verify(b"m", input).is_ok() {
            assert_eq!(input.len(), key.parameter_set().signature_len());
        }
    }
}

fn der(data: &[u8]) {
    let (fixture, form, edits) = select(data);
    let original = &fixture.containers[form % fixture.containers.len()];
    for input in [data, &edited(original, edits)] {
        super::keys(input);
        super::x509(input);
        if let Ok(key) = PrivateKey::from_pkcs8_der(input) {
            let read = PrivateKey::from_pkcs8_der(&key.to_pkcs8_der()).unwrap();
            assert_eq!(read.expanded_bytes(), key.expanded_bytes());
        }
        if let Ok(key) = PublicKey::from_spki_der(input) {
            assert_eq!(input, key.to_spki_der());
        }
        if let Ok(cert) = Certificate::parse_der(input) {
            drop(Identity::new(
                vec![cert.to_der().to_vec()],
                SigningKey::MlDsa(fixture.key.clone()),
            ));
        }
    }
}

// Reproducible hellos only. No traffic leaves this process.
struct Fixed;
impl EntropySource for Fixed {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
        dest.fill(1);
        Ok(())
    }
}

static PEERS: LazyLock<(ClientConfig, ServerConfig)> = LazyLock::new(|| {
    let mut rng = HmacDrbg::<Sha256>::new(b"fuzz hybrid", b"fixture", &[]).unwrap();
    let (cert, key) =
        Certificate::loopback_server_with_rng(&validity(), &["localhost"], &mut rng).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der().to_vec()).unwrap();
    let id = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
    let exchange = PrivateExchange::Secp384r1MlKem1024;
    let auth = PrivateAuthentication::P384;
    let suites = [straumr_tls::tls::SupportedCipherSuite::Aes128GcmSha256];
    let client =
        ClientConfig::builder(ClientPolicy::private_with(exchange, auth).cipher_suites(&suites))
            .server_name("localhost")
            .roots(roots)
            .verification_time(Time::utc(2030, 1, 1, 0, 0, 0))
            .rng(Arc::new(Fixed))
            .build()
            .unwrap();
    let server = ServerConfig::builder(
        ServerPolicy::private_with(exchange, auth).cipher_suites(&suites),
        id,
    )
    .verification_time(Time::utc(2030, 1, 1, 0, 0, 0))
    .rng(Arc::new(Fixed))
    .build()
    .unwrap();
    (client, server)
});

// Keep framing intact for substitutions. A deletion or insertion updates
// all enclosing lengths so malformed shares reach the group decoder.
fn mutate_share(mut wire: Vec<u8>, edits: &[u8], client: bool) -> Vec<u8> {
    let at = wire
        .windows(4)
        .position(|w| w == [0x11, 0xed, 0x06, 0x81])
        .unwrap();
    let start = at + 4;
    let end = start + 1665;
    let share = edited(&wire[start..end], edits);
    let delta = isize::try_from(share.len()).unwrap() - 1665;
    let mut lengths = vec![3, 7, at + 2];
    if client {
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

fn client_share(data: &[u8]) {
    let hello = Connection::client(&PEERS.0).unwrap().pop().unwrap();
    let mut server = Connection::server(&PEERS.1);
    let result = server.feed(&mutate_share(hello, data, true));
    if data.is_empty() {
        result.unwrap();
    }
}

fn server_share(data: &[u8]) {
    let mut client = Connection::client(&PEERS.0).unwrap();
    let mut server = Connection::server(&PEERS.1);
    server.feed(&client.pop().unwrap()).unwrap();
    let result = client.feed(&mutate_share(server.pop().unwrap(), data, false));
    if data.is_empty() {
        result.unwrap();
    }
}
