use super::*;
use crate::rng::RngCore;
mod interop;
use straumr_test_base::{from_hex, from_hex_vec};

#[track_caller]
fn equal(case: impl core::fmt::Display, field: &str, actual: &[u8], expected: &[u8]) {
    if actual != expected {
        let offset = actual
            .iter()
            .zip(expected)
            .position(|(a, b)| a != b)
            .unwrap_or(actual.len().min(expected.len()));
        panic!(
            "{case} {field}: lengths {} and {}, first difference at {offset}",
            actual.len(),
            expected.len()
        );
    }
}

#[test]
fn a_failed_comparison_names_only_the_position() {
    let panic =
        std::panic::catch_unwind(|| equal("case", "secret", &[88; 3168], &[89; 3168])).unwrap_err();
    let text = panic.downcast_ref::<alloc::string::String>().unwrap();
    assert_eq!(
        text,
        "case secret: lengths 3168 and 3168, first difference at 0"
    );
}

#[derive(Clone, Copy)]
struct Fixture(&'static str, &'static str);

macro_rules! fixture {
    ($path:literal) => {
        // embedded: retain the vector filename with its contents for row diagnostics.
        Fixture($path, include_str!($path))
    };
}

const KEYGEN_1024: Fixture = fixture!("../../testdata/mlkem1024_keygen.kat");

struct Row {
    file: &'static str,
    number: usize,
    fields: core::str::SplitWhitespace<'static>,
}

impl core::fmt::Display for Row {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} record {}", self.file, self.number)
    }
}

impl Fixture {
    fn rows(self, count: usize) -> impl Iterator<Item = Row> {
        assert_eq!(self.1.lines().count(), count, "{}", self.0);
        self.1.lines().enumerate().map(move |(i, line)| Row {
            file: self.0,
            number: i + 1,
            fields: line.split_whitespace(),
        })
    }
}

impl Row {
    fn hex<const N: usize>(&mut self, name: &str) -> [u8; N] {
        let text = self.fields.next().unwrap_or_default();
        assert!(
            text.len() == 2 * N && text.bytes().all(|b| b.is_ascii_hexdigit()),
            "{self}: invalid {name}"
        );
        from_hex(text)
    }

    fn end(&mut self) {
        assert!(self.fields.next().is_none(), "{self}: trailing field");
    }

    fn keygen<const E: usize, const D: usize>(&mut self) -> ([u8; 32], [u8; 32], [u8; E], [u8; D]) {
        let data = (self.hex("d"), self.hex("z"), self.hex("ek"), self.hex("dk"));
        self.end();
        data
    }

    fn check<const N: usize>(&mut self, field: &str) -> ([u8; N], bool) {
        let key = self.hex(field);
        let want = match self.fields.next() {
            Some("1") => true,
            Some("0") => false,
            _ => panic!("{self}: invalid verdict"),
        };
        self.end();
        (key, want)
    }
}

#[test]
fn malformed_vectors_do_not_cross_rows() {
    for text in ["aa 0 extra", "aa 2", "aa", "ag 1", "a 1"] {
        assert!(
            std::panic::catch_unwind(|| Fixture("sample", text)
                .rows(1)
                .next()
                .unwrap()
                .check::<1>("ek"))
            .is_err()
        );
    }
}

// NIST ACVP FIPS 203 known-answer tests for ML-KEM (keyGen, deterministic
// encapsulation, decapsulation). Vectors are a bounded subset (at most the
// first 20 records per file) extracted from the NIST ACVP-Server corpus at
// gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203/internalProjection.json.
macro_rules! acvp_mlkem_tests {
    ($kg:ident, $en:ident, $de:ident,
     $dk_ty:ty, $ek_ty:ty, $ct_ty:ty,
     $kgf:expr, $enf:expr, $def:expr) => {
        // keyGen: d z ek dk
        #[test]
        fn $kg() {
            for mut row in $kgf.rows(20) {
                let (d, z, ek_exp, dk_exp) =
                    row.keygen::<{ <$ek_ty>::BYTES }, { <$dk_ty>::BYTES }>();
                let (dk, ek) =
                    <$dk_ty>::from_seeds(&KeySeeds::import(SeedMaterial { d: &d, z: &z }));
                equal(&row, "ek", &ek.to_bytes(), &ek_exp);
                equal(&row, "dk", dk.as_bytes(), &dk_exp);
            }
        }

        #[test]
        fn $en() {
            for mut row in $enf.rows(20) {
                let ek = <$ek_ty>::from_bytes_validated(row.hex("ek"))
                    .unwrap_or_else(|_| panic!("{row}: invalid ek"));
                let m = row.hex("m");
                let c = row.hex::<{ <$ct_ty>::BYTES }>("c");
                let expected = row.hex::<32>("k");
                row.end();
                let (ct, k) = ek.encapsulate_deterministic(EncapsulationRandomness(&m));
                equal(&row, "ciphertext", &ct.to_bytes(), &c);
                equal(&row, "shared secret", &k[..], &expected);
            }
        }

        #[test]
        fn $de() {
            for mut row in $def.rows(10) {
                let dk = <$dk_ty>::from_bytes_validated(&row.hex("dk"))
                    .unwrap_or_else(|_| panic!("{row}: invalid dk"));
                let ct = <$ct_ty>::from_bytes(row.hex("c"));
                let expected = row.hex::<32>("k");
                row.end();
                let k = dk.decapsulate(&ct);
                equal(&row, "shared secret", &k[..], &expected);
            }
        }
    };
}

acvp_mlkem_tests!(
    acvp_mlkem768_keygen,
    acvp_mlkem768_encap,
    acvp_mlkem768_decap,
    MlKem768DecapsKey,
    MlKem768EncapsKey,
    MlKem768Ciphertext,
    fixture!("../../testdata/mlkem768_keygen.kat"),
    fixture!("../../testdata/mlkem768_encap.kat"),
    fixture!("../../testdata/mlkem768_decap.kat")
);

acvp_mlkem_tests!(
    acvp_mlkem1024_keygen,
    acvp_mlkem1024_encap,
    acvp_mlkem1024_decap,
    MlKem1024DecapsKey,
    MlKem1024EncapsKey,
    MlKem1024Ciphertext,
    KEYGEN_1024,
    fixture!("../../testdata/mlkem1024_encap.kat"),
    fixture!("../../testdata/mlkem1024_decap.kat")
);

// ACVP FIPS 203 `encapsulationKeyCheck` / `decapsulationKeyCheck` vectors
// (gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json):
// the §7.2 modulus check on `ek` ("noisy linear system values too large",
// i.e. a 12-bit coefficient ≥ q) and the §7.3 hash check on `dk`
// ("modified H"). Lines are `<key-hex> <1|0>` for pass / fail. Every ek
// vector of the group is kept; the dk vectors are a 2 + 2 subset.
macro_rules! acvp_mlkem_keycheck_tests {
    ($name:ident, $dk_ty:ty, $ek_ty:ty, $ekf:expr, $dkf:expr) => {
        #[test]
        fn $name() {
            for mut row in $ekf.rows(10) {
                let (ek, want) = row.check("ek");
                assert_eq!(
                    <$ek_ty>::from_bytes_validated(ek).is_ok(),
                    want,
                    "{row}: ek"
                );
            }
            for mut row in $dkf.rows(4) {
                let (dk, want) = row.check("dk");
                assert_eq!(
                    <$dk_ty>::from_bytes_validated(&dk).is_ok(),
                    want,
                    "{row}: dk"
                );
            }
        }
    };
}

acvp_mlkem_keycheck_tests!(
    acvp_mlkem768_keycheck,
    MlKem768DecapsKey,
    MlKem768EncapsKey,
    fixture!("../../testdata/mlkem768_ekcheck.kat"),
    fixture!("../../testdata/mlkem768_dkcheck.kat")
);

acvp_mlkem_keycheck_tests!(
    acvp_mlkem1024_keycheck,
    MlKem1024DecapsKey,
    MlKem1024EncapsKey,
    fixture!("../../testdata/mlkem1024_ekcheck.kat"),
    fixture!("../../testdata/mlkem1024_dkcheck.kat")
);

#[test]
fn fips203_sizes() {
    assert_eq!(MlKem768::EK, 1152..2336);
    assert_eq!(MlKem768::HASH, 2336..2368);
    assert_eq!(MlKem768::REJECTION, 2368..2400);
    assert_eq!(MlKem768::V, 960..1088);
    assert_eq!(MlKem1024::EK, 1536..3104);
    assert_eq!(MlKem1024::HASH, 3104..3136);
    assert_eq!(MlKem1024::REJECTION, 3136..3168);
    assert_eq!(MlKem1024::V, 1408..1568);
    // FIPS 203 §8.
    assert_eq!(
        (
            MlKem768EncapsKey::BYTES,
            MlKem768DecapsKey::BYTES,
            MlKem768Ciphertext::BYTES,
        ),
        (1184, 2400, 1088)
    );
}

#[test]
fn moving_seeds_and_keys_preserves_their_allocations() {
    use alloc::boxed::Box;
    let mut rng = crate::test_util::drbg(b"moves", b"nonce");
    let seeds = KeySeeds::try_generate(&mut rng).unwrap();
    let address = seeds.0.as_ptr();
    let seeds = Box::new(seeds);
    assert_eq!(address, seeds.0.as_ptr());
    let (small, _) = MlKem768DecapsKey::from_seeds(&seeds);
    let (large, _) = MlKem1024DecapsKey::from_seeds(&seeds);
    let addresses = (small.as_bytes().as_ptr(), large.as_bytes().as_ptr());
    let keys = Box::new((small, large));
    assert_eq!(
        addresses,
        (keys.0.as_bytes().as_ptr(), keys.1.as_bytes().as_ptr())
    );
}

#[test]
fn roundtrip_768() {
    let mut rng = crate::test_util::drbg(b"mlkem-768", b"nonce");
    let (dk, ek) = MlKem768DecapsKey::try_generate(&mut rng).unwrap();
    let (ct, ss_a) = ek.try_encapsulate(&mut rng).unwrap();
    let ss_b = dk.decapsulate(&ct);
    equal("ML-KEM", "round trip", &ss_a[..], &ss_b[..]);
}

/// The validated loader rejects corruption in the embedded key hash.
#[test]
fn decaps_key_from_bytes_validated_catches_corruption() {
    let mut rng = crate::test_util::drbg(b"validated", b"nonce");
    let (dk, _) = MlKem768DecapsKey::try_generate(&mut rng).unwrap();
    let good = *dk.as_bytes();
    assert!(MlKem768DecapsKey::from_bytes_validated(&good).is_ok());
    let mut bad = good;
    // Flip a byte inside the H(ek) digest field. Offset:
    // pke_dk = 384 * 3 = 1152, ek_size = 1184, H starts at 2336,
    // 32 bytes long.
    bad[2338] ^= 1;
    let failure = MlKem768DecapsKey::from_bytes_validated(&bad).err().unwrap();
    assert_eq!(
        failure,
        KeyValidationError {
            set: ParameterSet::MlKem768,
            form: KeyForm::Decapsulation,
            fault: ImportFault::DigestMismatch
        }
    );
    assert_eq!(
        alloc::format!("{failure}"),
        "MlKem768 decapsulation key failed validation (embedded digest mismatch)"
    );
}

/// FIPS 203 §7.2 applied to the embedded encapsulation key: a
/// decapsulation key whose ek carries an off-modulus coefficient must be
/// rejected by `from_bytes_validated` even when its H(ek) field is
/// consistent with the (malformed) ek.
#[test]
fn decaps_key_from_bytes_validated_checks_embedded_ek_modulus() {
    use crate::hash::Digest;
    let mut rng = crate::test_util::drbg(b"dk-modulus", b"nonce");

    let (dk, _) = MlKem768DecapsKey::try_generate(&mut rng).unwrap();
    let mut bad = *dk.as_bytes();
    let pke_dk = MlKem768::VECTOR_BYTES;
    // Force the first 12-bit coefficient of the embedded ek to
    // 0xFFF = 4095 ≥ q = 3329, then fix up the stored H(ek) so
    // the §7.3 hash check alone would pass.
    bad[pke_dk] = 0xff;
    bad[pke_dk + 1] |= 0x0f;
    let mut h = crate::hash::Sha3_256::new();
    let hash_start = pke_dk + MlKem768EncapsKey::BYTES;
    h.update(&bad[pke_dk..hash_start]);
    let h = h.finalize();
    bad[hash_start..hash_start + 32].copy_from_slice(h.as_ref());
    assert!(
        MlKem768DecapsKey::from_bytes_validated(&bad)
            .err()
            .unwrap()
            .fault
            == ImportFault::NoncanonicalCoefficient,
        "off-modulus embedded ek must be rejected"
    );
    // Sanity: the untouched key still validates.
    assert!(MlKem768DecapsKey::from_bytes_validated(dk.as_bytes()).is_ok());
}

#[test]
fn mlkem1024_checked_imports() {
    type Ek = MlKem1024EncapsKey;
    type Dk = MlKem1024DecapsKey;
    assert_eq!(
        (Ek::BYTES, Dk::BYTES, MlKem1024Ciphertext::BYTES),
        (1568, 3168, 1568)
    );
    let mut rng = crate::test_util::drbg(b"mlkem-1024", b"nonce");
    let (dk, ek) = Dk::try_generate(&mut rng).unwrap();
    let (ct, shared) = ek.try_encapsulate(&mut rng).unwrap();
    let mut bytes = *dk.as_bytes();
    bytes[3167] ^= 1; // z affects rejection only.
    let changed = Dk::from_bytes_validated(&bytes).unwrap();
    equal(
        "changed key",
        "ek",
        &changed.encapsulation_key().to_bytes(),
        &ek.to_bytes(),
    );
    equal(
        "ML-KEM",
        "changed key",
        &changed.decapsulate(&ct)[..],
        &shared[..],
    );
    let mut bad = ct.to_bytes();
    bad[0] ^= 1;
    let bad = MlKem1024Ciphertext::from_bytes(bad);
    assert!(dk.decapsulate(&bad)[..] != changed.decapsulate(&bad)[..]);
    bytes[3104] ^= 1;
    assert!(Dk::from_bytes_validated(&bytes).is_err());

    // Exercise every position with a reproducible mixture of canonical and
    // noncanonical coefficients. Recompute H so only the modulus check can fail.
    let mut public = ek.to_bytes();
    public[1536..].fill(0xff); // opaque rho
    for i in 0..1024 {
        let mut trial = public;
        let value = if i == 1023 {
            3328
        } else {
            let mut drawn = [0; 4];
            rng.try_fill_bytes(&mut drawn).unwrap();
            u16::from_le_bytes([drawn[0], drawn[1]]) & 4095
        };
        let offset = i * 12 / 8;
        let shift = i % 2 * 4;
        let mut word = u16::from_le_bytes([trial[offset], trial[offset + 1]]);
        word = (word & !(4095 << shift)) | (value << shift);
        trial[offset..offset + 2].copy_from_slice(&word.to_le_bytes());
        check_import(trial, bytes, value < 3329);
    }
    for last in [3328u16, 3329, 4095] {
        public[1534] = (public[1534] & 15) | ((last << 4) as u8);
        public[1535] = (last >> 4) as u8;
        check_import(public, bytes, last < 3329);
    }

    fn check_import(ek: [u8; 1568], mut dk: [u8; 3168], valid: bool) {
        dk[1536..3104].copy_from_slice(&ek);
        dk[3104..3136].copy_from_slice(&crate::hash::sha3_256(&ek));
        let public = Ek::from_bytes_validated(ek);
        let private = Dk::from_bytes_validated(&dk);
        assert_eq!(public.is_ok(), valid);
        assert_eq!(private.is_ok(), valid);
        if valid {
            let loaded = private.unwrap().encapsulation_key();
            equal("ML-KEM", "import", &loaded.to_bytes(), &ek);
            equal(
                "import",
                "ciphertext",
                &loaded
                    .encapsulate_deterministic(EncapsulationRandomness(&[7; 32]))
                    .0
                    .to_bytes(),
                &public
                    .unwrap()
                    .encapsulate_deterministic(EncapsulationRandomness(&[7; 32]))
                    .0
                    .to_bytes(),
            );
        }
    }
}

#[test]
fn mlkem1024_rng_errors() {
    use crate::rng::{CryptoRng, RngError};
    struct FailAfter<const N: usize>(usize);
    impl<const N: usize> CryptoRng for FailAfter<N> {}
    impl<const N: usize> RngCore for FailAfter<N> {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            assert_eq!(out.len(), N);
            out.fill(0x55);
            out[32..].fill(0xaa);
            self.0 = self.0.checked_sub(1).ok_or(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable,
            ))?;
            Ok(())
        }
    }
    let mut once = FailAfter::<64>(1);
    let (generated, _) = MlKem1024DecapsKey::try_generate(&mut once).unwrap();
    assert_eq!(once.0, 0);
    let (expected, _) = MlKem1024DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial {
        d: &[0x55; 32],
        z: &[0xaa; 32],
    }));
    assert!(generated.as_bytes() == expected.as_bytes());
    assert!(matches!(
        MlKem1024DecapsKey::try_generate(&mut FailAfter::<64>(0)),
        Err(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable
        ))
    ));
    let (_, ek) = MlKem1024DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial {
        d: &[0; 32],
        z: &[1; 32],
    }));
    assert!(matches!(
        ek.try_encapsulate(&mut FailAfter::<32>(0)),
        Err(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable
        ))
    ));
}

#[test]
fn compact_debug() {
    fn check(value: impl core::fmt::Debug) {
        assert!(alloc::format!("{value:?}").len() < 128);
    }
    check(MlKem768EncapsKey::from_bytes_validated([0; MlKem768EncapsKey::BYTES]).unwrap());
    check(MlKem1024EncapsKey::from_bytes_validated([0; MlKem1024EncapsKey::BYTES]).unwrap());
    check(MlKem768Ciphertext::from_bytes(
        [0; MlKem768Ciphertext::BYTES],
    ));
    check(MlKem1024Ciphertext::from_bytes(
        [0; MlKem1024Ciphertext::BYTES],
    ));
}

#[test]
fn fips_203_byte_lengths() {
    assert_eq!(
        ParameterSet::ALL,
        &[ParameterSet::MlKem768, ParameterSet::MlKem1024]
    );
    for (&set, sizes) in ParameterSet::ALL
        .iter()
        .zip([(1184, 2400, 1088), (1568, 3168, 1568)])
    {
        assert_eq!(
            (
                set.encaps_key_len(),
                set.decaps_key_len(),
                set.ciphertext_len()
            ),
            sizes
        );
    }
}
