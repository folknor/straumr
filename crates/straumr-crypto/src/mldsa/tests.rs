use super::*;
use crate::der::{encode_integer, encode_octet_string, encode_sequence, encode_tlv};
use crate::hash::sha256;
use crate::rng::RngCore;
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
        let sk = MlDsaPrivateKey::try_generate(set, &mut drbg(b"mldsa", b"generate")).unwrap();
        let pk = sk.public_key();
        let sig = sk
            .try_sign(&mut drbg(b"mldsa", b"sign"), b"Message")
            .unwrap();
        assert_eq!(sig.parameter_set(), set);
        let encoded = sig.as_bytes();
        assert_eq!(MlDsaSignature::from_bytes(set, encoded).unwrap(), sig);
        for wrong in [&encoded[1..], &[encoded, &[0]].concat()] {
            assert_eq!(
                MlDsaSignature::from_bytes(set, wrong),
                Err(MalformedSignature)
            );
        }
        assert_eq!(pk.verify(b"Message", &sig), Ok(()));
        assert_eq!(pk.verify(b"message", &sig), Err(VerificationFailed));
        assert_eq!(
            MlDsaPublicKey::from_spki_der(&pk.to_spki_der()).unwrap(),
            *pk
        );
        assert_eq!(
            crate::keys::PrivateKeyReadOptions::new()
                .read_der_as::<MlDsaPrivateKey>(&sk.to_pkcs8_der())
                .unwrap()
                .public_key(),
            pk
        );
        let mut expanded = sk.expanded_bytes().to_vec();
        for pos in [64, expanded.len() - 1] {
            expanded[pos] ^= 1;
            assert!(MlDsaPrivateKey::from_expanded_bytes(set, &expanded).is_err());
            expanded[pos] ^= 1;
        }
        expanded[32] ^= 1; // K alone cannot be authenticated in expanded form.
        let changed = MlDsaPrivateKey::from_expanded_bytes(set, &expanded).unwrap();
        assert_eq!(changed.public_key(), pk);
        assert!(changed.seed().is_none());
        assert_eq!(
            crate::keys::PrivateKeyReadOptions::new()
                .read_der_as::<MlDsaPrivateKey>(&changed.to_pkcs8_der())
                .unwrap()
                .expanded_bytes(),
            expanded
        );
        let mixed = crate::keys::PrivateKeyReadOptions::new()
            .read_der_as::<MlDsaPrivateKey>(&both(&sk, &expanded));
        assert_eq!(
            mixed.err(),
            Some(
                Error::InvalidKey {
                    set,
                    form: KeyForm::Expanded,
                    fault: ImportFault::Inconsistent
                }
                .into()
            )
        );
        expanded[128] = 255;
        assert!(MlDsaPrivateKey::from_expanded_bytes(set, &expanded).is_err());
    }
}

/// A signature that was read for one set is refused by a key of another, and nothing of it is
/// read by the layout of that one.
#[test]
fn a_signature_of_another_set_is_wrong() {
    let keys = [0, 1, 2].map(|i| MlDsaPrivateKey::from_seed(SETS[i], &[42; 32]));
    for (i, signer) in keys.iter().enumerate() {
        let sig = signer.try_sign(&mut drbg(b"mldsa", b"sign"), b"").unwrap();
        for (j, key) in keys.iter().enumerate() {
            let expected = if i == j {
                Ok(())
            } else {
                Err(VerificationFailed)
            };
            assert_eq!(key.public_key().verify(b"", &sig), expected, "{i} {j}");
        }
    }
}

/// Hints as FIPS 204 writes HintBitUnpack, into whole polynomials.
fn unpack_hints(p: Params, sig: &[u8]) -> Option<Vec<[i32; N]>> {
    let fields = p.signature();
    let (y, ends) = (&sig[fields.positions], &sig[fields.ends]);
    let mut out = vec![[0; N]; p.k];
    let mut index = 0;
    for (poly, &end) in out.iter_mut().zip(ends) {
        let end = usize::from(end);
        if end < index || end > p.omega {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            poly[usize::from(y[index])] = 1;
            index += 1;
        }
    }
    while index < p.omega {
        if y[index] != 0 {
            return None;
        }
        index += 1;
    }
    Some(out)
}

/// The rows that a verification reads hold the same hints as the algorithm of the standard,
/// and the same encodings are refused.
#[test]
fn rows_of_hints_match_the_standard() {
    let mut random = straumr_test_support::random::Stream::seeded(0x4849_4e54);
    for &set in SETS {
        let p = set.params();
        let fields = p.signature();
        let check = |sig: &[u8]| {
            let expected = unpack_hints(p, sig);
            let read = MlDsaSignature::from_bytes(set, sig);
            assert_eq!(read.is_ok(), expected.is_some(), "{set:?}");
            let (Ok(read), Some(expected)) = (read, expected) else {
                return false;
            };
            assert_eq!(read.as_bytes(), sig);
            let mut poly = Poly::zero();
            let rows: Vec<_> = packed::hint_rows(p, &read.bytes)
                .map(|row| {
                    poly.set_hints(row);
                    poly.0
                })
                .collect();
            assert!(rows == expected, "{set:?}");
            true
        };
        let written = |rows: &[&[u8]]| {
            let mut sig = vec![0; set.signature_len()];
            let mut count = 0;
            for (i, row) in rows.iter().enumerate() {
                sig[fields.positions.clone()][count..][..row.len()].copy_from_slice(row);
                count += row.len();
                sig[fields.ends.clone()][i] = u8::try_from(count).unwrap();
            }
            sig
        };

        // None at all, both ends of a polynomial, the same position in two rows, an empty
        // row between others, and all of the hints in the last row.
        let mut rows = vec![&[][..]; p.k];
        assert!(check(&written(&rows)));
        rows[0] = &[0];
        assert!(check(&written(&rows)));
        rows[0] = &[0, 255];
        rows[2] = &[0, 255];
        rows[p.k - 1] = &[255];
        let good = written(&rows);
        assert!(check(&good));
        let all: Vec<u8> = (0..p.omega).map(|i| u8::try_from(i).unwrap()).collect();
        let mut full = vec![&[][..]; p.k];
        full[p.k - 1] = &all;
        assert!(check(&written(&full)));

        // Positions that repeat or fall, ends that fall or go too far, and a slot that is
        // not used but not zero.
        rows[0] = &[7, 7];
        assert!(!check(&written(&rows)));
        rows[0] = &[8, 7];
        assert!(!check(&written(&rows)));
        for (at, value) in [
            (fields.ends.start + 1, 1),
            (fields.ends.end - 1, p.omega + 1),
            (fields.positions.end - 1, 1),
        ] {
            let mut bad = good.clone();
            bad[at] = u8::try_from(value).unwrap();
            assert!(!check(&bad), "{at}");
        }

        let mut accepted = 0;
        for _ in 0..4000 {
            let mut sig = good.clone();
            for _ in 0..=random.byte() % 2 {
                let at = fields.positions.start + usize::from(random.byte()) % (p.omega + p.k);
                sig[at] = random.byte() % 8;
            }
            accepted += usize::from(check(&sig));
        }
        assert!((1..4000).contains(&accepted), "{accepted}");
    }
}

fn container(set: ParameterSet, version: u8, inner: &[u8], extra: &[u8]) -> Vec<u8> {
    encode_sequence(
        &[
            encode_integer(&[version]),
            crate::keys::Fixed::MlDsa(set).fixed().into_bytes(),
            encode_octet_string(inner),
            extra.to_vec(),
        ]
        .concat(),
    )
}
fn both(key: &MlDsaPrivateKey, expanded: &[u8]) -> Vec<u8> {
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
    let key = MlDsaPrivateKey::from_seed(set, &[42; 32]);
    let seed = encode_octet_string(&[42; 32]);
    let expanded = encode_octet_string(key.expanded_bytes());
    let pair = |parts: &[&[u8]]| encode_sequence(&parts.concat());
    let inner = encode_tlv(crate::der::tag::Tag::fixed::<0x80>(), &[42; 32]);
    let wrong_tag = |expected, found| {
        crate::keys::PrivateKeyError::Der(DerError::invalid(
            28,
            expected,
            crate::der::Fault::UnexpectedTag(found),
        ))
    };
    for (inner, expected) in [
        (&inner[..], None),
        (&expanded, None),
        (&pair(&[&seed, &expanded]), None),
        // A seed under the tag of the expanded key, and one of another length.
        (
            &seed,
            Some(
                Error::InvalidKey {
                    set,
                    form: KeyForm::Expanded,
                    fault: ImportFault::Length,
                }
                .into(),
            ),
        ),
        (
            &encode_tlv(crate::der::tag::Tag::fixed::<0x80>(), &[42; 31]),
            Some(
                Error::InvalidKey {
                    set,
                    form: KeyForm::Seed,
                    fault: ImportFault::Length,
                }
                .into(),
            ),
        ),
        (
            &encode_tlv(crate::der::tag::Tag::fixed::<0x80>(), &[42; 33]),
            Some(
                Error::InvalidKey {
                    set,
                    form: KeyForm::Seed,
                    fault: ImportFault::Length,
                }
                .into(),
            ),
        ),
        (
            &pair(&[&encode_octet_string(&[42; 31]), &expanded]),
            Some(
                Error::InvalidKey {
                    set,
                    form: KeyForm::Seed,
                    fault: ImportFault::Length,
                }
                .into(),
            ),
        ),
        (
            &pair(&[&seed, &seed]),
            Some(
                Error::InvalidKey {
                    set,
                    form: KeyForm::Expanded,
                    fault: ImportFault::Length,
                }
                .into(),
            ),
        ),
        (
            &pair(&[&seed]),
            Some(crate::keys::PrivateKeyError::Der(DerError::invalid(
                56,
                4,
                crate::der::Fault::Truncated,
            ))),
        ),
        (&pair(&[&inner, &expanded]), Some(wrong_tag(4, 0x80))),
        (
            &pair(&[&seed, &expanded, &seed]),
            Some(crate::keys::PrivateKeyError::Der(DerError::trailing(
                28 + seed.len() + expanded.len(),
            ))),
        ),
        (
            &encode_tlv(crate::der::tag::Tag::fixed::<0xa0>(), &seed),
            Some(crate::keys::PrivateKeyError::Der(DerError::At {
                position: 20,
                expected: None,
                fault: crate::der::Fault::MlDsaForm,
            })),
        ),
        (
            &inner[..33],
            Some(crate::keys::PrivateKeyError::Der(DerError::At {
                position: 20,
                expected: None,
                fault: crate::der::Fault::Truncated,
            })),
        ),
        (
            &[&inner[..], &[0]].concat(),
            Some(crate::keys::PrivateKeyError::Der(DerError::trailing(
                20 + inner.len(),
            ))),
        ),
    ] {
        let read = crate::keys::PrivateKeyReadOptions::new()
            .read_der_as::<MlDsaPrivateKey>(&container(set, 0, inner, &[]));
        let head = &inner[..inner.len().min(40)];
        assert_eq!(read.as_ref().err(), expected.as_ref(), "{head:02x?}");
        if let Ok(read) = read {
            assert_eq!(read.expanded_bytes(), key.expanded_bytes());
        }
    }

    // A raw key has no tag at all.
    let raw = container(set, 0, key.expanded_bytes(), &[]);
    assert!(
        crate::keys::PrivateKeyReadOptions::new()
            .read_der_as::<MlDsaPrivateKey>(&raw)
            .is_err()
    );

    // A seed does not say which set it is for. The public key beside it tells them apart.
    let public = encode_tlv(
        crate::der::tag::Tag::fixed::<0x81>(),
        &[&[0][..], key.public_key().as_bytes()].concat(),
    );
    let read = crate::keys::PrivateKeyReadOptions::new()
        .read_der_as::<MlDsaPrivateKey>(&container(SETS[1], 1, &inner, &public));
    assert_eq!(
        read.err(),
        Some(crate::keys::PrivateKeyError::PublicKeyMismatch)
    );
}

/// Who has another kind of key learns that, whatever parameters it has.
#[test]
fn a_public_key_says_what_is_wrong_with_it() {
    use crate::algorithm_oid::{ID_X25519, RSA_ENCRYPTION};
    use crate::der::{Error as DerError, algorithm_identifier, encode_bit_string};
    use crate::keys::{AnyPublicKey, PublicKeyError};
    use core::error::Error as _;
    let key = MlDsaPrivateKey::from_seed(SETS[0], &[42; 32]);
    let key = key.public_key().as_bytes();
    let oid = SETS[0].oid();
    for (algorithm, key, expected, any) in [
        (
            algorithm_identifier(RSA_ENCRYPTION, crate::der::Parameters::Null),
            key,
            PublicKeyError::UnsupportedAlgorithm,
            None,
        ),
        (
            algorithm_identifier(ID_X25519, crate::der::Parameters::Absent),
            key,
            PublicKeyError::UnsupportedAlgorithm,
            None,
        ),
        (
            algorithm_identifier(oid, crate::der::Parameters::Null),
            key,
            PublicKeyError::Der(DerError::trailing(17)),
            Some(PublicKeyError::Der(DerError::trailing(17))),
        ),
        (
            algorithm_identifier(
                oid,
                crate::der::Parameters::element(&encode_octet_string(&[]))
                    .expect("one encoded parameter"),
            ),
            key,
            PublicKeyError::Der(DerError::trailing(17)),
            Some(PublicKeyError::Der(DerError::trailing(17))),
        ),
        (
            algorithm_identifier(oid, crate::der::Parameters::Absent),
            &key[1..],
            PublicKeyError::MlDsa(Error::InvalidKey {
                set: SETS[0],
                form: KeyForm::Public,
                fault: ImportFault::Length,
            }),
            Some(PublicKeyError::MlDsa(Error::InvalidKey {
                set: SETS[0],
                form: KeyForm::Public,
                fault: ImportFault::Length,
            })),
        ),
        (
            algorithm_identifier(SETS[1].oid(), crate::der::Parameters::Absent),
            key,
            PublicKeyError::MlDsa(Error::InvalidKey {
                set: SETS[1],
                form: KeyForm::Public,
                fault: ImportFault::Length,
            }),
            Some(PublicKeyError::MlDsa(Error::InvalidKey {
                set: SETS[1],
                form: KeyForm::Public,
                fault: ImportFault::Length,
            })),
        ),
    ] {
        let spki = encode_sequence(&[algorithm, encode_bit_string(key)].concat());
        assert_eq!(
            MlDsaPublicKey::from_spki_der(&spki).err(),
            Some(expected.clone())
        );
        if let Some(any) = any {
            let error = AnyPublicKey::from_spki_der(&spki).unwrap_err();
            assert_eq!(error, any);
            let cause = error.source().unwrap();
            if let PublicKeyError::Der(der) = expected {
                assert_eq!(cause.downcast_ref::<DerError>(), Some(&der));
            } else if let PublicKeyError::MlDsa(e) = expected {
                assert_eq!(cause.downcast_ref::<Error>(), Some(&e));
            } else {
                panic!()
            }
        }
    }

    let mut truncated = encode_sequence(
        &[
            algorithm_identifier(oid, crate::der::Parameters::Absent),
            encode_bit_string(key),
        ]
        .concat(),
    );
    truncated.pop();
    let error = AnyPublicKey::from_spki_der(&truncated).unwrap_err();
    assert_eq!(
        error,
        PublicKeyError::Der(DerError::invalid(0, 0x30, crate::der::Fault::Truncated))
    );
    assert_eq!(
        error.source().unwrap().downcast_ref::<DerError>(),
        Some(&DerError::invalid(0, 0x30, crate::der::Fault::Truncated))
    );
}

#[test]
fn entropy_failure() {
    struct Fail;
    impl CryptoRng for Fail {}
    impl RngCore for Fail {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            out[0] = 1;
            Err(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable,
            ))
        }
    }
    assert!(matches!(
        MlDsaPrivateKey::try_generate(SETS[0], &mut Fail),
        Err(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable
        ))
    ));
    assert_eq!(
        MlDsaPrivateKey::from_seed(SETS[0], &[0; 32]).try_sign(&mut Fail, b""),
        Err(SignError::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable
        )))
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
        let key =
            MlDsaPrivateKey::from_seed(set, &core::array::from_fn(|i| u8::try_from(i).unwrap()));
        let expanded = MlDsaPrivateKey::from_expanded_bytes(set, key.expanded_bytes()).unwrap();
        let pair = both(&key, key.expanded_bytes());
        assert_eq!(
            crate::keys::PrivateKeyReadOptions::new()
                .read_der_as::<MlDsaPrivateKey>(&pair)
                .unwrap()
                .seed(),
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
        let key = MlDsaPrivateKey::from_seed(set, &[42; 32]);
        for rnd in [[0; 32], [1; 32]] {
            let mut rng = OneDraw(Some(rnd));
            let sig = key.try_sign(&mut rng, b"Message").unwrap();
            assert!(rng.0.is_none());
            assert_eq!(key.public_key().verify(b"Message", &sig), Ok(()));
        }
    }
}

impl MlDsaPublicKey {
    pub(super) fn kept(&self) -> Option<&Vec<Ntt>> {
        self.matrix.as_ref()?.get()
    }
    /// Fills an empty place, whatever becomes of a signature.
    pub(super) fn keep_matrix(&self) {
        let p = self.set.params();
        let matrix = || sample::matrix(&self.bytes[p.public().rho], p);
        self.matrix.as_ref().unwrap().get_or_init(matrix);
    }
}

#[test]
fn a_key_for_reuse_keeps_the_matrix_of_the_first_right_signature() {
    for &set in SETS {
        let key = MlDsaPrivateKey::from_seed(set, &[42; 32]);
        let good = key.try_sign(&mut drbg(b"mldsa", b"sign"), b"").unwrap();
        let plain = key.public_key().clone();
        let reused = plain.clone().for_reuse();
        assert_eq!(reused, plain);
        assert_eq!(reused.as_bytes(), plain.as_bytes());
        // Asking again keeps the place.
        let again = reused.clone().for_reuse();
        let place = |key: &MlDsaPublicKey| Arc::as_ptr(key.matrix.as_ref().unwrap());
        assert_eq!(place(&again), place(&reused));

        // A response out of range, which is a sound encoding, and one that fails at the
        // very end.
        let fields = set.params().signature();
        let mut range = good.as_bytes().to_vec();
        range[fields.response].fill(0);
        let mut wrong = good.as_bytes().to_vec();
        wrong[fields.commitment.start] ^= 1;
        let refused = [range, wrong].map(|encoded| {
            let read = MlDsaSignature::from_bytes(set, &encoded).unwrap();
            assert_eq!(read.as_bytes(), encoded);
            read
        });
        for sig in &refused {
            assert_eq!(reused.verify(b"", sig), Err(VerificationFailed));
            assert!(reused.kept().is_none());
        }
        assert_eq!(reused.verify(b"", &good), Ok(()));
        let matrix = reused.kept().unwrap();
        assert_eq!(matrix.len(), key.0.matrix.len());
        assert!(matrix.iter().zip(&key.0.matrix).all(|(a, b)| a.0 == b.0));
        assert!(core::ptr::eq(matrix, again.kept().unwrap()));
        for sig in &refused {
            assert_eq!(again.verify(b"", sig), Err(VerificationFailed));
        }
        assert_eq!(again.verify(b"", &good), Ok(()));
        assert!(core::ptr::eq(matrix, reused.kept().unwrap()));

        // It is the one that verification goes by.
        let spoilt = plain.clone().for_reuse();
        let zeros = matrix.iter().map(|_| Ntt::zero()).collect();
        assert!(spoilt.matrix.as_ref().unwrap().set(zeros).is_ok());
        assert_eq!(spoilt.verify(b"", &good), Err(VerificationFailed));

        assert_eq!(plain.verify(b"", &good), Ok(()));
        assert!(plain.matrix.is_none());
        let any = crate::keys::AnyPublicKey::MlDsa(plain).for_reuse();
        assert!(matches!(any, crate::keys::AnyPublicKey::MlDsa(key) if key.matrix.is_some()));
    }
}

/// Each may expand the matrix for itself. All of them succeed, and one matrix stays.
#[test]
fn first_verifications_at_once_keep_one_matrix() {
    let key = MlDsaPrivateKey::from_seed(SETS[0], &[42; 32]);
    let sig = key.try_sign(&mut drbg(b"mldsa", b"sign"), b"").unwrap();
    for _ in 0..16 {
        let public = key.public_key().clone().for_reuse();
        let start = std::sync::Barrier::new(4);
        let verify = || {
            let public = public.clone();
            start.wait();
            assert_eq!(public.verify(b"", &sig), Ok(()));
            core::ptr::from_ref(public.kept().unwrap()).addr()
        };
        let places = std::thread::scope(|scope| {
            let threads = [(); 4].map(|()| scope.spawn(verify));
            threads.map(|thread| thread.join().unwrap())
        });
        let kept = core::ptr::from_ref(public.kept().unwrap()).addr();
        assert_eq!(places, [kept; 4]);
    }
}

mod interop;

#[test]
fn small_stack() {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let key = MlDsaPrivateKey::from_seed(SETS[2], &[0; 32]);
            let sig = key.try_sign(&mut drbg(b"mldsa", b"sign"), b"").unwrap();
            let public = key.public_key().clone();
            let kept = public.clone().for_reuse();
            for public in [&public, &kept, &kept] {
                public.verify(b"", &sig).unwrap();
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
#[ignore = "decoder mutation sweep"]
fn decoder_mutations() {
    for &set in SETS {
        let sk = MlDsaPrivateKey::from_seed(set, &[0; 32]);
        let pk = sk.public_key();
        let sig = sk.try_sign(&mut drbg(b"mldsa", b"sign"), b"").unwrap();
        let der = both(&sk, sk.expanded_bytes());
        let spki = pk.to_spki_der();
        for end in 0..der.len() {
            assert!(
                crate::keys::PrivateKeyReadOptions::new()
                    .read_der_as::<MlDsaPrivateKey>(&der[..end])
                    .is_err()
            );
        }
        for end in 0..spki.len() {
            assert!(MlDsaPublicKey::from_spki_der(&spki[..end]).is_err());
        }
        for (mut bytes, private) in [(sig.into_bytes(), false), (der, true)] {
            for i in 0..bytes.len() {
                bytes[i] ^= 1 << (i % 8);
                if private {
                    assert!(
                        crate::keys::PrivateKeyReadOptions::new()
                            .read_der_as::<MlDsaPrivateKey>(&bytes)
                            .is_err()
                    );
                } else {
                    let read = MlDsaSignature::from_bytes(set, &bytes);
                    assert!(read.is_err() || pk.verify(b"", &read.unwrap()).is_err());
                }
                bytes[i] ^= 1 << (i % 8);
            }
        }
    }
}

#[test]
fn compact_debug() {
    for &set in SETS {
        let key = MlDsaPublicKey::from_bytes(set, &alloc::vec![0; set.public_key_len()]).unwrap();
        assert!(alloc::format!("{key:?}").len() < 128);
    }
}
