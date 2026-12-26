use super::*;
use crate::hash::sha256;
use std::collections::BTreeSet;
use straumr_test_support::from_hex;

fn fixture(file: &str, digest: &str) -> Vec<u8> {
    let root = straumr_test_support::fixtures(env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(root.join("testdata/mldsa").join(file))
        .expect("ML-DSA vectors require a checkout or STRAUMR_TEST_ROOT");
    assert_eq!(sha256(&bytes), from_hex(digest));
    bytes
}

#[test]
fn level_answers() {
    let bytes = fixture(
        "sample.bin",
        "d1c581c0cc214408e489b3dcbbd0479ca620d6c2d9c8ad99c857bfd964f34d44",
    );
    crate::cpu::levels::at_every_level("ML-DSA", || {
        assert_eq!(run(&bytes, 0, 1).iter().flatten().sum::<usize>(), 45);
    });
}

/// How many tests share the full set, since it takes a slow host too long for one.
const PARTS: usize = 4;

macro_rules! acvp_and_wycheproof {
    ($($name:ident: $part:literal),*) => {
        $(#[test]
        fn $name() {
            full($part);
        })*
        // Each part once.
        const _: [usize; PARTS] = {
            let parts = [$($part),*];
            let mut i = 0;
            while i < PARTS {
                assert!(parts[i] == i);
                i += 1;
            }
            parts
        };
    };
}
acvp_and_wycheproof! {
    acvp_and_wycheproof_1: 0,
    acvp_and_wycheproof_2: 1,
    acvp_and_wycheproof_3: 2,
    acvp_and_wycheproof_4: 3
}

fn full(part: usize) {
    let bytes = fixture(
        "full.bin",
        "ec23d6feadabdae2f0d2a5d4d907a752f96253ff53d6df35d2cda263328887c2",
    );
    // ACVP keyGen, sigGen, sigVer, then Wycheproof seed, expanded and
    // verification in that order for each set. Counts are [pass, reject].
    assert_eq!(
        run(&bytes, part, PARTS),
        [
            [75, 0],
            [360, 0],
            [36, 144],
            [82, 4],
            [68, 5],
            [77, 103],
            [101, 4],
            [73, 5],
            [79, 131],
            [92, 4],
            [64, 5],
            [71, 170],
        ]
    );
}

fn word(data: &[u8]) -> usize {
    u32::from_le_bytes(data[..4].try_into().unwrap()) as usize
}

/// Counts every row, and checks those of `part`: one in `parts`.
fn run(mut data: &[u8], part: usize, parts: usize) -> [[usize; 2]; 12] {
    let count = word(data);
    data = &data[4..];
    let mut blobs = Vec::new();
    for _ in 0..count {
        let (blob, rest) = data[4..].split_at(word(data));
        blobs.push(blob);
        data = rest;
    }
    let mut counts = [[0; 2]; 12];
    let mut seen = BTreeSet::new();
    for (at, row) in data.chunks(44).enumerate() {
        let [level, op, mode, want, g0, g1, t0, t1] = row[..8].try_into().unwrap();
        let (set, index) = match level {
            44 => (ParameterSet::MlDsa44, 0),
            65 => (ParameterSet::MlDsa65, 1),
            87 => (ParameterSet::MlDsa87, 2),
            _ => panic!(),
        };
        let id = (
            level,
            op,
            u16::from_le_bytes([g0, g1]),
            u16::from_le_bytes([t0, t1]),
        );
        assert!(seen.insert(id));
        counts[usize::from(op) + if op >= 3 { index * 3 } else { 0 }][usize::from(want != 0)] += 1;
        if at % parts != part {
            continue;
        }
        let [sk, pk, der, rnd, mu, sig, ctx, msg, seed] =
            core::array::from_fn(|i| blobs[word(&row[8 + i * 4..])]);
        if op == 0 {
            let key = PrivateKey::from_seed(set, seed.try_into().unwrap());
            assert!(
                key.expanded_bytes() == sk && key.public_key().as_bytes() == pk,
                "{id:?}"
            );
            continue;
        }
        let signer = match op {
            1 | 4 => PrivateKey::from_expanded_bytes(set, sk).ok(),
            3 => sk.try_into().ok().map(|s| PrivateKey::from_seed(set, s)),
            2 | 5 => None,
            _ => panic!(),
        };
        let public = if matches!(op, 2 | 5) {
            let Ok(key) = PublicKey::from_bytes(set, pk) else {
                assert!(
                    !der.is_empty() && PublicKey::from_spki_der(der).is_err(),
                    "{id:?}"
                );
                assert_eq!(want, 3, "{id:?}");
                continue;
            };
            if !der.is_empty() {
                assert_eq!(PublicKey::from_spki_der(der).unwrap(), key, "{id:?}");
            }
            key
        } else {
            let Some(key) = &signer else {
                assert_eq!(want, 3, "{id:?}");
                continue;
            };
            if !der.is_empty() {
                assert_eq!(
                    PrivateKey::from_pkcs8_der(der).unwrap().public_key(),
                    key.public_key(),
                    "{id:?}"
                );
            }
            if op != 1 {
                assert_eq!(key.public_key().as_bytes(), pk, "{id:?}");
            }
            key.public_key().clone()
        };
        let representative = match mode {
            0 => {
                let Some(m) = public.representative(ctx, msg) else {
                    assert_eq!(want, 2, "{id:?}");
                    continue;
                };
                if !mu.is_empty() {
                    assert_eq!(m, mu, "{id:?}");
                }
                m
            }
            1 | 3 => hash(&[&public.tr, msg]),
            2 => mu.try_into().unwrap(),
            _ => panic!(),
        };
        if let Some(key) = signer {
            assert_eq!(want, 0, "{id:?}");
            assert!(
                key.sign_mu(&representative, rnd.try_into().unwrap())
                    .unwrap()
                    == sig,
                "{id:?}"
            );
        }
        let result = public.verify_mu(&representative, sig);
        match want {
            0 => assert_eq!(result, Ok(()), "{id:?}"),
            1 => assert!(result.is_err(), "{id:?}"),
            4 => assert_eq!(result, Err(Error::MalformedSignature), "{id:?}"),
            _ => panic!("{id:?} was not refused at import or framing"),
        }
    }
    counts
}
