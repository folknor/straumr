use super::*;
use crate::der::{encode_integer, encode_octet_string, encode_sequence, encode_tlv};
use crate::hash::sha256;
use crate::test_util::drbg;
use std::fs;
use straumr_test_support::Scratch;
use straumr_test_support::from_hex;
const SETS: &[ParameterSet] = ParameterSet::ALL;

#[test]
fn sizes_and_round_trips() {
    for (set, sizes) in
        SETS.iter()
            .copied()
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
        let sk = PrivateKey::try_generate(set, &mut drbg(b"mldsa", b"generate")).unwrap();
        let pk = sk.public_key();
        let sig = sk
            .try_sign(&mut drbg(b"mldsa", b"sign"), b"Message")
            .unwrap();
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
        let mixed = PrivateKey::from_pkcs8_der(&both(&sk, &expanded));
        assert_eq!(
            mixed.err(),
            Some(Error::InvalidKey {
                set,
                form: KeyForm::Expanded,
                fault: ImportFault::Inconsistent
            })
        );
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

/// What RFC 9881 has within the envelope, which is that of every private key.
#[test]
fn strict_der() {
    use crate::der::Error as DerError;
    let set = SETS[0];
    let key = PrivateKey::from_seed(set, &[42; 32]);
    let seed = encode_octet_string(&[42; 32]);
    let expanded = encode_octet_string(key.expanded_bytes());
    let pair = |parts: &[&[u8]]| encode_sequence(&parts.concat());
    let inner = encode_tlv(0x80, &[42; 32]);
    let wrong_tag = |expected, found| Error::Der(DerError::UnexpectedTag { expected, found });
    for (inner, expected) in [
        (&inner[..], None),
        (&expanded, None),
        (&pair(&[&seed, &expanded]), None),
        // A seed under the tag of the expanded key, and one of another length.
        (
            &seed,
            Some(Error::InvalidKey {
                set,
                form: KeyForm::Expanded,
                fault: ImportFault::Length,
            }),
        ),
        (
            &encode_tlv(0x80, &[42; 31]),
            Some(Error::InvalidKey {
                set,
                form: KeyForm::Seed,
                fault: ImportFault::Length,
            }),
        ),
        (
            &encode_tlv(0x80, &[42; 33]),
            Some(Error::InvalidKey {
                set,
                form: KeyForm::Seed,
                fault: ImportFault::Length,
            }),
        ),
        (
            &pair(&[&encode_octet_string(&[42; 31]), &expanded]),
            Some(Error::InvalidKey {
                set,
                form: KeyForm::Seed,
                fault: ImportFault::Length,
            }),
        ),
        (
            &pair(&[&seed, &seed]),
            Some(Error::InvalidKey {
                set,
                form: KeyForm::Expanded,
                fault: ImportFault::Length,
            }),
        ),
        (&pair(&[&seed]), Some(Error::Der(DerError::Truncated))),
        (&pair(&[&inner, &expanded]), Some(wrong_tag(4, 0x80))),
        (
            &pair(&[&seed, &expanded, &seed]),
            Some(Error::Der(DerError::TrailingData)),
        ),
        (
            &encode_tlv(0xa0, &seed),
            Some(Error::Der(DerError::Malformed)),
        ),
        (&inner[..33], Some(Error::Der(DerError::Truncated))),
        (
            &[&inner[..], &[0]].concat(),
            Some(Error::Der(DerError::TrailingData)),
        ),
    ] {
        let read = PrivateKey::from_pkcs8_der(&container(set, 0, inner, &[]));
        let head = &inner[..inner.len().min(40)];
        assert_eq!(read.as_ref().err(), expected.as_ref(), "{head:02x?}");
        if let Ok(read) = read {
            assert_eq!(read.expanded_bytes(), key.expanded_bytes());
        }
    }

    // A raw key has no tag at all.
    let raw = container(set, 0, key.expanded_bytes(), &[]);
    assert!(PrivateKey::from_pkcs8_der(&raw).is_err());

    // A seed does not say which set it is for. The public key beside it tells them apart.
    let public = encode_tlv(0x81, &[&[0][..], key.public_key().as_bytes()].concat());
    let read = PrivateKey::from_pkcs8_der(&container(SETS[1], 1, &inner, &public));
    assert_eq!(
        read.err(),
        Some(Error::InvalidKey {
            set: SETS[1],
            form: KeyForm::PrivateEnvelope,
            fault: ImportFault::Inconsistent
        })
    );
}

/// Who has another kind of key learns that, whatever parameters it has.
#[test]
fn a_public_key_says_what_is_wrong_with_it() {
    use crate::algorithm_oid::{ID_X25519, RSA_ENCRYPTION};
    use crate::der::{
        Error as DerError, algorithm_identifier, algorithm_identifier_with, encode_bit_string,
    };
    use crate::keys::{AnyPublicKey, PublicKeyError};
    use core::error::Error as _;
    let key = PrivateKey::from_seed(SETS[0], &[42; 32]);
    let key = key.public_key().as_bytes();
    let oid = SETS[0].oid();
    for (algorithm, key, expected, any) in [
        (
            algorithm_identifier(RSA_ENCRYPTION, true),
            key,
            Error::UnexpectedAlgorithm,
            None,
        ),
        (
            algorithm_identifier(ID_X25519, false),
            key,
            Error::UnexpectedAlgorithm,
            None,
        ),
        (
            algorithm_identifier(oid, true),
            key,
            Error::Der(DerError::TrailingData),
            Some(PublicKeyError::Der(DerError::TrailingData)),
        ),
        (
            algorithm_identifier_with(oid, &encode_octet_string(&[])),
            key,
            Error::Der(DerError::TrailingData),
            Some(PublicKeyError::Der(DerError::TrailingData)),
        ),
        (
            algorithm_identifier(oid, false),
            &key[1..],
            Error::InvalidKey {
                set: SETS[0],
                form: KeyForm::Public,
                fault: ImportFault::Length,
            },
            Some(PublicKeyError::MlDsa(Error::InvalidKey {
                set: SETS[0],
                form: KeyForm::Public,
                fault: ImportFault::Length,
            })),
        ),
        (
            algorithm_identifier(SETS[1].oid(), false),
            key,
            Error::InvalidKey {
                set: SETS[1],
                form: KeyForm::Public,
                fault: ImportFault::Length,
            },
            Some(PublicKeyError::MlDsa(Error::InvalidKey {
                set: SETS[1],
                form: KeyForm::Public,
                fault: ImportFault::Length,
            })),
        ),
    ] {
        let spki = encode_sequence(&[algorithm, encode_bit_string(key)].concat());
        assert_eq!(PublicKey::from_spki_der(&spki).err(), Some(expected));
        if let Some(any) = any {
            let error = AnyPublicKey::from_spki_der(&spki).unwrap_err();
            assert_eq!(error, any);
            let cause = error.source().unwrap();
            if let Error::Der(der) = expected {
                assert_eq!(cause.downcast_ref::<DerError>(), Some(&der));
            } else {
                assert_eq!(cause.downcast_ref::<Error>(), Some(&expected));
            }
        }
    }

    let mut truncated =
        encode_sequence(&[algorithm_identifier(oid, false), encode_bit_string(key)].concat());
    truncated.pop();
    let error = AnyPublicKey::from_spki_der(&truncated).unwrap_err();
    assert_eq!(error, PublicKeyError::Der(DerError::Truncated));
    assert_eq!(
        error.source().unwrap().downcast_ref::<DerError>(),
        Some(&DerError::Truncated)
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
        Err(Error::Entropy(RngError::Unavailable))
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
    for (set, expected) in SETS.iter().copied().zip(digests) {
        let key = PrivateKey::from_seed(set, &core::array::from_fn(|i| u8::try_from(i).unwrap()));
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

struct OneDraw(Option<[u8; 32]>);
impl CryptoRng for OneDraw {}
impl RngCore for OneDraw {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        out.copy_from_slice(&self.0.take().expect("exactly one draw"));
        Ok(())
    }
}

#[test]
fn a_signature_takes_one_draw() {
    for &set in SETS {
        let key = PrivateKey::from_seed(set, &[42; 32]);
        for rnd in [[0; 32], [1; 32]] {
            let mut rng = OneDraw(Some(rnd));
            let sig = key.try_sign(&mut rng, b"Message").unwrap();
            assert!(rng.0.is_none());
            assert_eq!(key.public_key().verify(b"Message", &sig), Ok(()));
        }
    }
}

#[test]
fn openssl() {
    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    let dir = Scratch::new("mldsa");
    let run = |max, args: &[&str]| openssl.checked(dir.path(), args, max);
    let msg = b"Straumr ML-DSA interop";
    let write = |file: &str, data: &[u8]| fs::write(dir.path().join(file), data).unwrap();
    write("msg", msg);
    for (set, name) in SETS
        .iter()
        .copied()
        .zip(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
    {
        let generated = run(8192, &["genpkey", "-algorithm", name, "-outform", "DER"]);
        let imported = PrivateKey::from_pkcs8_der(&generated).unwrap();
        assert_eq!(imported.parameter_set(), set);
        for key in [
            PrivateKey::try_generate(set, &mut drbg(b"mldsa", b"generate")).unwrap(),
            imported,
        ] {
            let pk = key.public_key();
            write("sk", &key.to_pkcs8_der());
            write("pk", &pk.to_spki_der());
            assert_eq!(
                run(
                    pk.to_spki_der().len(),
                    &[
                        "pkey", "-in", "sk", "-inform", "DER", "-pubout", "-outform", "DER"
                    ]
                ),
                pk.to_spki_der()
            );
            let args = [
                "pkeyutl", "-sign", "-rawin", "-inkey", "sk", "-keyform", "DER", "-in", "msg",
            ];
            let theirs = run(set.signature_len(), &args);
            pk.verify(msg, &theirs).unwrap();
            let ours = key.try_sign(&mut drbg(b"mldsa", b"sign"), msg).unwrap();
            write("sig", &ours);
            run(
                128,
                &[
                    "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "pk", "-keyform", "DER",
                    "-in", "msg", "-sigfile", "sig",
                ],
            );
            for (opt, rnd) in [
                ("deterministic:1", [0; 32]),
                (
                    "hextest-entropy:0101010101010101010101010101010101010101010101010101010101010101",
                    [1; 32],
                ),
            ] {
                let sig = run(
                    set.signature_len(),
                    &[&args[..], &["-pkeyopt", opt]].concat(),
                );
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
            let sig = key.try_sign(&mut drbg(b"mldsa", b"sign"), b"").unwrap();
            key.public_key().verify(b"", &sig).unwrap();
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
#[ignore = "decoder mutation sweep"]
fn decoder_mutations() {
    for &set in SETS {
        let sk = PrivateKey::from_seed(set, &[0; 32]);
        let pk = sk.public_key();
        let sig = sk.try_sign(&mut drbg(b"mldsa", b"sign"), b"").unwrap();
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
    for &set in SETS {
        let key = PublicKey::from_bytes(set, &alloc::vec![0; set.public_key_len()]).unwrap();
        assert!(alloc::format!("{key:?}").len() < 128);
    }
}
