use super::*;
use crate::der::{encode_integer, encode_octet_string, encode_sequence, encode_tlv};
use crate::hash::sha256;
use crate::rng::OsRng;
use crate::test_util::from_hex;
use std::fs;
use straumr_test_support::{Scratch, fixtures, require_path};
const SETS: [ParameterSet; 3] = [
    ParameterSet::MlDsa44,
    ParameterSet::MlDsa65,
    ParameterSet::MlDsa87,
];

#[test]
fn sizes_and_round_trips() {
    for (set, sizes) in
        SETS.into_iter()
            .zip([(1312, 2560, 2420), (1952, 4032, 3309), (2592, 4896, 4627)])
    {
        assert_eq!(
            (
                set.public_key_len(),
                set.expanded_key_len(),
                set.signature_len()
            ),
            sizes
        );
        let sk = PrivateKey::try_generate(set, &mut OsRng).unwrap();
        let pk = sk.public_key();
        let sig = sk.try_sign(&mut OsRng, b"Message").unwrap();
        assert_eq!(pk.verify(b"Message", &sig), Ok(()));
        assert_eq!(pk.verify(b"message", &sig), Err(Error::Verification));
        assert_eq!(
            pk.verify(b"Message", &sig[1..]),
            Err(Error::MalformedSignature)
        );
        assert_eq!(PublicKey::from_spki_der(&pk.to_spki_der()).unwrap(), *pk);
        assert_eq!(
            PrivateKey::from_pkcs8_der(&sk.to_pkcs8_der())
                .unwrap()
                .public_key(),
            pk
        );
        let mut expanded = sk.expanded_bytes().to_vec();
        for pos in [64, expanded.len() - 1] {
            expanded[pos] ^= 1;
            assert!(PrivateKey::from_expanded_bytes(set, &expanded).is_err());
            expanded[pos] ^= 1;
        }
        expanded[32] ^= 1; // K alone cannot be authenticated in expanded form.
        let changed = PrivateKey::from_expanded_bytes(set, &expanded).unwrap();
        assert_eq!(changed.public_key(), pk);
        assert!(changed.seed().is_none());
        assert_eq!(
            PrivateKey::from_pkcs8_der(&changed.to_pkcs8_der())
                .unwrap()
                .expanded_bytes(),
            expanded
        );
        assert!(PrivateKey::from_pkcs8_der(&both(&sk, &expanded)).is_err());
        expanded[128] = 255;
        assert!(PrivateKey::from_expanded_bytes(set, &expanded).is_err());
    }
}

fn container(set: ParameterSet, version: u8, inner: &[u8], extra: &[u8]) -> Vec<u8> {
    encode_sequence(
        &[
            encode_integer(&[version]),
            set.algorithm(),
            encode_octet_string(inner),
            extra.to_vec(),
        ]
        .concat(),
    )
}
fn both(key: &PrivateKey, expanded: &[u8]) -> Vec<u8> {
    let pair = encode_sequence(
        &[
            encode_octet_string(key.seed().unwrap()),
            encode_octet_string(expanded),
        ]
        .concat(),
    );
    container(key.parameter_set(), 0, &pair, &[])
}

#[test]
fn strict_der() {
    let set = SETS[0];
    let key = PrivateKey::from_seed(set, &[42; 32]);
    let inner = encode_tlv(0x80, &[42; 32]);
    let mut bits = vec![0];
    bits.extend_from_slice(key.public_key().as_bytes());
    let field = encode_tlv(0x81, &bits);
    assert_eq!(
        PrivateKey::from_pkcs8_der(&container(set, 1, &inner, &field))
            .unwrap()
            .public_key(),
        key.public_key()
    );
    for bad in [
        container(set, 0, &inner, &field),
        container(set, 1, &inner, &[]),
        container(set, 0, &inner, &[0xa0, 0]),
        container(set, 1, &inner, &encode_tlv(0xa1, &encode_tlv(3, &bits))),
        container(set, 0, key.expanded_bytes(), &[]),
        container(set, 0, &encode_octet_string(&[42; 32]), &[]),
        container(SETS[1], 1, &inner, &field),
    ] {
        assert!(PrivateKey::from_pkcs8_der(&bad).is_err());
    }
    for pos in [0, 1] {
        bits[pos] ^= 1;
        assert!(
            PrivateKey::from_pkcs8_der(&container(set, 1, &inner, &encode_tlv(0x81, &bits)))
                .is_err()
        );
        bits[pos] ^= 1;
    }
    let mut alg = set.algorithm();
    alg[1] += 2;
    alg.extend_from_slice(&[5, 0]);
    assert!(
        PublicKey::from_spki_der(&encode_sequence(
            &[alg.clone(), encode_tlv(3, &bits)].concat()
        ))
        .is_err()
    );
    assert!(
        PrivateKey::from_pkcs8_der(&encode_sequence(
            &[encode_integer(&[0]), alg, encode_octet_string(&inner)].concat()
        ))
        .is_err()
    );
}

#[test]
fn entropy_failure() {
    struct Fail;
    impl CryptoRng for Fail {}
    impl RngCore for Fail {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            out[0] = 1;
            Err(RngError::Unavailable)
        }
    }
    assert!(matches!(
        PrivateKey::try_generate(SETS[0], &mut Fail),
        Err(RngError::Unavailable)
    ));
    assert_eq!(
        PrivateKey::from_seed(SETS[0], &[0; 32]).try_sign(&mut Fail, b""),
        Err(RngError::Unavailable)
    );
}

#[test]
fn rfc9881_encodings() {
    // SHA-256 of Appendix C.1 and C.2 after removing the PEM envelope.
    let digests = [
        [
            "837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be",
            "c823cb6a31172daa8af670a22c0f049af972bf1cb39a4a95971aa8c0c659dff4",
            "35cb529103b3a9ed502fecb438a671ff11bb05fb4afa99301d06240883a74106",
            "e355e29f28e537fcf3aff28354016415146d7f801a57136c241bb6e9addfaa30",
        ],
        [
            "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d",
            "af965903772933b6acc59764f335fcad9b5c61cdab2b368eabf224e7c29e31ac",
            "fae10810e47ed4b41851065b40bb60547e816ebf31b0738b4ed4af57337706ec",
            "5259463f8ec68e21b8c179a7e49dba184fd24280080bd5bb78af94d7a2a0ac81",
        ],
        [
            "07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642",
            "72cc4260a8d3d7622801ea98636123866d00e236d5f77221039c862325e02754",
            "8e2e40f141d1d6788d074de4124a744ee3106697ae6c01faccf855510079ecb3",
            "c71913419ea426e99da06330e3b06b2ab47448f1aff520479358e3cb71f5c1d6",
        ],
    ];
    for (set, expected) in SETS.into_iter().zip(digests) {
        let key = PrivateKey::from_seed(set, &core::array::from_fn(|i| i as u8));
        let expanded = PrivateKey::from_expanded_bytes(set, key.expanded_bytes()).unwrap();
        let pair = both(&key, key.expanded_bytes());
        assert_eq!(
            PrivateKey::from_pkcs8_der(&pair).unwrap().seed(),
            key.seed()
        );
        assert_eq!(
            [
                sha256(&key.public_key().to_spki_der()),
                sha256(&key.to_pkcs8_der()),
                sha256(&expanded.to_pkcs8_der()),
                sha256(&pair)
            ],
            expected.map(from_hex)
        );
    }
}

#[test]
#[ignore = "requires the local RFC 9881 files in research/rscrypto"]
fn rfc9881_local() {
    let root =
        fixtures(env!("CARGO_MANIFEST_DIR")).join("../../research/rscrypto/testdata/mldsa/rfc9881");
    for level in [44, 65, 87] {
        let read = |name: &str| fs::read(root.join(format!("mldsa{level}_{name}.der"))).unwrap();
        let pk = PublicKey::from_spki_der(&read("spki")).unwrap();
        for form in ["seed", "expanded", "both"] {
            let sk = PrivateKey::from_pkcs8_der(&read(&format!("pkcs8_{form}"))).unwrap();
            assert_eq!(sk.public_key(), &pk);
        }
        if level == 44 {
            for field in ["seed", "tr", "t0"] {
                assert!(
                    PrivateKey::from_pkcs8_der(&read(&format!("pkcs8_inconsistent_{field}")))
                        .is_err()
                );
            }
        }
    }
}

#[test]
fn openssl() {
    struct OneDraw(Option<[u8; 32]>);
    impl CryptoRng for OneDraw {}
    impl RngCore for OneDraw {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            out.copy_from_slice(&self.0.take().expect("exactly one draw"));
            Ok(())
        }
    }
    let dir = Scratch::new("mldsa");
    let exe = require_path("openssl");
    let run = |args: &[&str]| {
        let output = std::process::Command::new(&exe)
            .args(args)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            std::string::String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    let version = run(&["version"]);
    let version = core::str::from_utf8(&version).unwrap();
    eprintln!("{exe:?} {version}");
    let mut fields = version.split_whitespace();
    assert_eq!(fields.next(), Some("OpenSSL"));
    let mut numbers = fields
        .next()
        .unwrap()
        .split('.')
        .map(|n| n.parse::<u32>().unwrap());
    assert!((numbers.next().unwrap(), numbers.next().unwrap()) >= (3, 5));
    let msg = b"Straumr ML-DSA interop";
    let write = |file: &str, data: &[u8]| fs::write(dir.path().join(file), data).unwrap();
    write("msg", msg);
    for (set, name) in SETS
        .into_iter()
        .zip(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
    {
        let generated = run(&["genpkey", "-algorithm", name, "-outform", "DER"]);
        let imported = PrivateKey::from_pkcs8_der(&generated).unwrap();
        assert_eq!(imported.parameter_set(), set);
        for key in [PrivateKey::try_generate(set, &mut OsRng).unwrap(), imported] {
            let pk = key.public_key();
            write("sk", &key.to_pkcs8_der());
            write("pk", &pk.to_spki_der());
            assert_eq!(
                run(&[
                    "pkey", "-in", "sk", "-inform", "DER", "-pubout", "-outform", "DER"
                ]),
                pk.to_spki_der()
            );
            let args = [
                "pkeyutl", "-sign", "-rawin", "-inkey", "sk", "-keyform", "DER", "-in", "msg",
            ];
            let theirs = run(&args);
            pk.verify(msg, &theirs).unwrap();
            let ours = key.try_sign(&mut OsRng, msg).unwrap();
            write("sig", &ours);
            run(&[
                "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "pk", "-keyform", "DER", "-in",
                "msg", "-sigfile", "sig",
            ]);
            for (opt, rnd) in [
                ("deterministic:1", [0; 32]),
                (
                    "hextest-entropy:0101010101010101010101010101010101010101010101010101010101010101",
                    [1; 32],
                ),
            ] {
                let sig = run(&[&args[..], &["-pkeyopt", opt]].concat());
                let mut rng = OneDraw(Some(rnd));
                assert_eq!(key.try_sign(&mut rng, msg).unwrap(), sig);
                assert!(rng.0.is_none());
            }
        }
    }
}

#[test]
fn small_stack() {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let key = PrivateKey::from_seed(SETS[2], &[0; 32]);
            let sig = key.try_sign(&mut OsRng, b"").unwrap();
            key.public_key().verify(b"", &sig).unwrap();
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
#[ignore = "decoder mutation sweep"]
fn decoder_mutations() {
    for set in SETS {
        let sk = PrivateKey::from_seed(set, &[0; 32]);
        let pk = sk.public_key();
        let sig = sk.try_sign(&mut OsRng, b"").unwrap();
        let der = both(&sk, sk.expanded_bytes());
        let spki = pk.to_spki_der();
        for end in 0..der.len() {
            assert!(PrivateKey::from_pkcs8_der(&der[..end]).is_err());
        }
        for end in 0..spki.len() {
            assert!(PublicKey::from_spki_der(&spki[..end]).is_err());
        }
        for (mut bytes, private) in [(sig, false), (der, true)] {
            for i in 0..bytes.len() {
                bytes[i] ^= 1 << (i % 8);
                if private {
                    assert!(PrivateKey::from_pkcs8_der(&bytes).is_err());
                } else {
                    assert!(pk.verify(b"", &bytes).is_err());
                }
                bytes[i] ^= 1 << (i % 8);
            }
        }
    }
}

#[test]
fn compact_debug() {
    use ParameterSet::*;
    for set in [MlDsa44, MlDsa65, MlDsa87] {
        let key = PublicKey::from_bytes(set, &alloc::vec![0; set.public_key_len()]).unwrap();
        assert!(alloc::format!("{key:?}").len() < 128);
    }
}
