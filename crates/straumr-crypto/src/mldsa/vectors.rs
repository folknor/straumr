use super::*;
use crate::hash::sha256;
use core::{fmt::Write, ops::Range};
use std::{collections::BTreeSet, format, path::Path, string::String, sync::OnceLock};
use straumr_test_support::{Scratch, fixtures, from_hex};

// The package excludes testdata, including SHA256SUMS. The fixtures gate
// compares these pins with the checkout. An override supplies only bytes.
struct Fixture {
    file: &'static str,
    digest: &'static str,
}

const SAMPLE: Fixture = Fixture {
    file: "sample.bin",
    digest: "d1c581c0cc214408e489b3dcbbd0479ca620d6c2d9c8ad99c857bfd964f34d44",
};
const FULL: Fixture = Fixture {
    file: "full.bin",
    digest: "ec23d6feadabdae2f0d2a5d4d907a752f96253ff53d6df35d2cda263328887c2",
};

fn digest_text(digest: [u8; 32]) -> String {
    let mut text = String::with_capacity(64);
    for byte in digest {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

impl Fixture {
    fn read(&self, root: &Path) -> Result<Vec<u8>, String> {
        let path = root.join("testdata/mldsa").join(self.file);
        let bytes = std::fs::read(&path).map_err(|error| {
            format!("read {}: {error} (check STRAUMR_TEST_ROOT)", path.display())
        })?;
        let actual = sha256(&bytes);
        if actual != from_hex(self.digest) {
            return Err(format!(
                "verify SHA-256 of {}: expected {}, got {}",
                path.display(),
                self.digest,
                digest_text(actual)
            ));
        }
        Ok(bytes)
    }

    fn load(&self) -> Corpus {
        let root = fixtures(env!("CARGO_MANIFEST_DIR"));
        Corpus::new(self.read(&root).unwrap_or_else(|error| panic!("{error}")))
    }
}

#[test]
fn fixture_failures_name_operation_and_path() {
    let root = Scratch::new("mldsa");
    let data = root.path().join("testdata");
    let path = root.path().join("testdata/mldsa").join("sample.bin");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let missing = SAMPLE.read(root.path()).unwrap_err();
    assert!(
        missing.contains(&format!("read {}", path.display())),
        "{missing}"
    );

    std::fs::write(&path, b"wrong").unwrap();
    // Even a matching manifest in the supplied root cannot change the pin.
    let manifest = format!("{}  mldsa/sample.bin\n", digest_text(sha256(b"wrong")));
    std::fs::write(data.join("SHA256SUMS"), manifest).unwrap();
    let mismatch = SAMPLE.read(root.path()).unwrap_err();
    assert!(
        mismatch.contains(&format!("verify SHA-256 of {}", path.display()))
            && mismatch.contains(SAMPLE.digest),
        "{mismatch}"
    );
}

#[test]
fn level_answers() {
    let sample = SAMPLE.load();
    assert_eq!(sample.counts.iter().flatten().sum::<usize>(), 45);
    let ran = crate::cpu::observed::at_every_level("ML-DSA", || {
        run(&sample, 0, 1);
    });
    crate::hash::batches::tests::expect_both_widths(&ran);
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
    // Separate test processes each validate their own copy.
    static CORPUS: OnceLock<Corpus> = OnceLock::new();
    let corpus = CORPUS.get_or_init(|| FULL.load());
    // ACVP keyGen, sigGen, sigVer, then Wycheproof seed, expanded and
    // verification in that order for each set. Counts are [pass, reject].
    assert_eq!(
        corpus.counts,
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
    // Keep the coverage check in an existing test so process-per-test
    // runners don't have to load the entire file a fifth time.
    if part == 0 {
        partitions_cover_each_id_once(corpus);
    }
    run(corpus, part, PARTS);
}

fn partitions_cover_each_id_once(corpus: &Corpus) {
    let mut ids = BTreeSet::new();
    for part in 0..PARTS {
        for row in corpus.partition(part, PARTS) {
            assert!(ids.insert(row.id), "duplicate {:?}", row.id);
        }
    }
    assert_eq!(ids.len(), corpus.counts.iter().flatten().sum::<usize>());
}

fn word(data: &[u8]) -> usize {
    u32::from_le_bytes(data[..4].try_into().unwrap()) as usize
}

struct Row {
    set: ParameterSet,
    id: (u8, u8, u16, u16),
    mode: u8,
    want: u8,
    fields: [usize; 9],
}

struct Corpus {
    bytes: Vec<u8>,
    blobs: Vec<Range<usize>>,
    rows: Vec<Row>,
    counts: [[usize; 2]; 12],
}

impl Corpus {
    fn new(bytes: Vec<u8>) -> Self {
        let mut data = bytes.as_slice();
        let count = word(data);
        data = &data[4..];
        let mut blobs = Vec::new();
        for _ in 0..count {
            let (blob, rest) = data[4..].split_at(word(data));
            let start = bytes.len() - rest.len() - blob.len();
            blobs.push(start..start + blob.len());
            data = rest;
        }
        let mut counts = [[0; 2]; 12];
        let mut seen = BTreeSet::new();
        let mut rows = Vec::new();
        for row in data.chunks(44) {
            assert_eq!(row.len(), 44);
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
            counts[usize::from(op) + if op >= 3 { index * 3 } else { 0 }]
                [usize::from(want != 0)] += 1;
            let fields = core::array::from_fn(|i| word(&row[8 + i * 4..]));
            assert!(fields.iter().all(|&i| i < blobs.len()), "{id:?}");
            rows.push(Row {
                set,
                id,
                mode,
                want,
                fields,
            });
        }
        Self {
            bytes,
            blobs,
            rows,
            counts,
        }
    }

    fn partition(&self, part: usize, parts: usize) -> impl Iterator<Item = &Row> {
        assert!(part < parts);
        self.rows.iter().skip(part).step_by(parts)
    }
}

fn run(corpus: &Corpus, part: usize, parts: usize) {
    for &Row {
        set,
        id,
        mode,
        want,
        fields,
    } in corpus.partition(part, parts)
    {
        let op = id.1;
        let [sk, pk, der, rnd, mu, sig, ctx, msg, seed] =
            fields.map(|i| &corpus.bytes[corpus.blobs[i].clone()]);
        if op == 0 {
            let key = MlDsaPrivateKey::from_seed(set, seed.try_into().unwrap());
            assert!(
                key.expanded_bytes() == sk && key.public_key().as_bytes() == pk,
                "{id:?}"
            );
            continue;
        }
        let signer = match op {
            1 | 4 => MlDsaPrivateKey::from_expanded_bytes(set, sk).ok(),
            3 => sk
                .try_into()
                .ok()
                .map(|s| MlDsaPrivateKey::from_seed(set, s)),
            2 | 5 => None,
            _ => panic!(),
        };
        let public = if matches!(op, 2 | 5) {
            let Ok(key) = MlDsaPublicKey::from_bytes(set, pk) else {
                assert!(
                    !der.is_empty() && MlDsaPublicKey::from_spki_der(der).is_err(),
                    "{id:?}"
                );
                assert_eq!(want, 3, "{id:?}");
                continue;
            };
            if !der.is_empty() {
                assert_eq!(MlDsaPublicKey::from_spki_der(der).unwrap(), key, "{id:?}");
            }
            key
        } else {
            let Some(key) = &signer else {
                assert_eq!(want, 3, "{id:?}");
                continue;
            };
            if !der.is_empty() {
                assert_eq!(
                    crate::keys::PrivateKeyReadOptions::new()
                        .read_der_as::<MlDsaPrivateKey>(der)
                        .unwrap()
                        .public_key(),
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
                    assert_eq!(m.0, mu, "{id:?}");
                }
                m
            }
            1 | 3 => Representative(hash(&[&public.tr, msg])),
            2 => Representative(mu.try_into().unwrap()),
            _ => panic!(),
        };
        if let Some(key) = signer {
            assert_eq!(want, 0, "{id:?}");
            assert!(
                key.sign_mu(&representative, rnd.try_into().unwrap())
                    .unwrap()
                    .as_bytes()
                    == sig,
                "{id:?}"
            );
        }
        let encoded = sig;
        let Ok(sig) = MlDsaSignature::from_bytes(set, sig) else {
            assert!(matches!(want, 1 | 4), "{id:?}");
            continue;
        };
        // Also those that are wrong are given back as they were.
        assert!(sig.as_bytes() == encoded, "{id:?}");
        let result = public.verify_mu(&representative, &sig);
        // With a matrix to expand and keep, and with one that is there.
        let public = public.for_reuse();
        assert_eq!(public.verify_mu(&representative, &sig), result, "{id:?}");
        assert_eq!(public.kept().is_some(), result.is_ok(), "{id:?}");
        public.keep_matrix();
        assert_eq!(public.verify_mu(&representative, &sig), result, "{id:?}");
        match want {
            0 => assert_eq!(result, Ok(()), "{id:?}"),
            1 => assert!(result.is_err(), "{id:?}"),
            _ => panic!("{id:?} was not refused at import or framing"),
        }
    }
}
