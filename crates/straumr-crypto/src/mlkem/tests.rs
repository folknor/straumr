use super::*;
use straumr_test_support::{from_hex, from_hex_vec};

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

fn openssl_ciphertext() -> [u8; MlKem768Ciphertext::BYTES] {
    from_hex_vec(include_str!("../../testdata/mlkem768_openssl_ct.hex"))
        .try_into()
        .unwrap_or_else(|_| panic!("wrong OpenSSL ciphertext width"))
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
                    <$dk_ty>::from_seeds(KeySeeds::import(SeedMaterial { d: &d, z: &z }));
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

/// The implicit-rejection secret `K̄ = J(z ‖ c)` against an independent
/// implementation: OpenSSL 3.6 decapsulating three tampered copies of the
/// fixture ciphertext under the `d = z = 0³²` key. The ACVP decap vectors
/// above are a trimmed slice, so this pins the reject path (the `z`
/// offset in `dk`, the SHAKE-256 framing of `z ‖ c`, and the constant-time
/// select) to a value nothing in this crate produced.
#[test]
fn implicit_rejection_matches_openssl_768() {
    let (dk, _ek) = MlKem768DecapsKey::from_seeds(KeySeeds::import(SeedMaterial {
        d: &[0u8; 32],
        z: &[0u8; 32],
    }));
    let ct = openssl_ciphertext();
    for (idx, mask, want) in [
        (
            0usize,
            0x01u8,
            "6cc6dea2d438a0bfcaeae72be6dab56b7ea30be846851e26b1ee0fb97010e931",
        ),
        (
            MlKem768Ciphertext::BYTES - 1,
            0x80,
            "fd02d401994e30e2b1ddabc4c411c4172ed8aec33bf9c1f379bcfec2b36659eb",
        ),
        (
            500,
            0x10,
            "69e1e5f2a24594b1bb55e13cbb6d787a062f8c5532cf0f69f5c0a6d060e947d3",
        ),
    ] {
        let mut bad = ct;
        bad[idx] ^= mask;
        equal(
            idx,
            "implicit rejection",
            &dk.decapsulate(&MlKem768Ciphertext::from_bytes(bad))[..],
            &from_hex::<32>(want),
        );
    }
}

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
fn roundtrip_768() {
    let mut rng = crate::test_util::drbg(b"mlkem-768", b"nonce");
    let (dk, ek) = MlKem768DecapsKey::try_generate(&mut rng).unwrap();
    let (ct, ss_a) = ek.try_encapsulate(&mut rng).unwrap();
    let ss_b = dk.decapsulate(&ct);
    equal("ML-KEM", "round trip", &ss_a[..], &ss_b[..]);
}

/// ML-KEM-768 byte-compat with OpenSSL 3.5 (deterministic keygen with
/// `d = z = 0³²`). The refactor must produce identical bytes.
#[test]
fn openssl_interop_768_unchanged_after_refactor() {
    let (dk, ek) = MlKem768DecapsKey::from_seeds(KeySeeds::import(SeedMaterial {
        d: &[0u8; 32],
        z: &[0u8; 32],
    }));

    let e = ek.to_bytes();
    equal(
        "OpenSSL",
        "answer",
        &e[..16],
        &from_hex::<16>("254a797885c63b1440aa389c65340ef3"),
    );
    equal(
        "OpenSSL",
        "answer",
        &e[e.len() - 32..],
        &from_hex::<32>("6d3ae406763c50457d1481402aafc7e23f43f9d1d7c0af7060ac1daa9ecb0e67"),
    );

    let ct = openssl_ciphertext();
    let ss = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
    equal(
        "OpenSSL",
        "answer",
        &ss[..],
        &from_hex::<32>("2b59302b878ffc5eae9e4f5d4ddc8a73cea97ef10af90d7945b331d288683066"),
    );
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
    struct FailAfter(usize);
    impl CryptoRng for FailAfter {}
    impl RngCore for FailAfter {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            out.fill(0x55);
            self.0 = self.0.checked_sub(1).ok_or(RngError::Unavailable)?;
            Ok(())
        }
    }
    let mut once = FailAfter(1);
    let seeds = KeySeeds::reserve(&mut once).unwrap();
    assert_eq!(once.0, 0);
    let (_, reserved) = MlKem1024DecapsKey::from_seeds(*seeds);
    let (_, generated) = MlKem1024DecapsKey::try_generate(&mut FailAfter(2)).unwrap();
    assert_eq!(reserved, generated);
    for n in [0, 1] {
        assert!(matches!(
            MlKem1024DecapsKey::try_generate(&mut FailAfter(n)),
            Err(RngError::Unavailable)
        ));
    }
    let (_, ek) = MlKem1024DecapsKey::from_seeds(KeySeeds::import(SeedMaterial {
        d: &[0; 32],
        z: &[1; 32],
    }));
    assert!(matches!(
        ek.try_encapsulate(&mut FailAfter(0)),
        Err(RngError::Unavailable)
    ));
}

fn acvp_seed() -> ([u8; 32], [u8; 32]) {
    let (d, z, _, _) = KEYGEN_1024
        .rows(20)
        .next()
        .unwrap()
        .keygen::<{ MlKem1024EncapsKey::BYTES }, { MlKem1024DecapsKey::BYTES }>();
    (d, z)
}

// OpenSSL 3.6.5 genpkey -algorithm ML-KEM-1024 -pkeyopt hexseed:<d||z>,
// pkeyutl -encap -pkeyopt hexikme:000102...1f, then pkeyutl -decap
// with bit zero toggled in one byte at a time, including both sides of u|v.
#[test]
fn mlkem1024_openssl_answers() {
    let (d, z) = acvp_seed();
    let (dk, ek) = MlKem1024DecapsKey::from_seeds(KeySeeds::import(SeedMaterial { d: &d, z: &z }));
    let (ct, k) =
        ek.encapsulate_deterministic(EncapsulationRandomness(&core::array::from_fn(|i| i as u8)));
    equal(
        "OpenSSL",
        "answer",
        &crate::hash::sha256(&ct.to_bytes()),
        &from_hex::<32>("be3db31a45790c2846c04533ba09c6615dcc5fd30f29392af567b67020bda8e0"),
    );
    equal(
        "OpenSSL",
        "answer",
        &k[..],
        &from_hex::<32>("64ee20b237ac23b0da94d7eb5942e00de8fc6993aece93cf6160507d19e04ae8"),
    );
    equal("ML-KEM", "decapsulation", &dk.decapsulate(&ct)[..], &k[..]);
    for (i, expected) in [
        (
            0,
            "a793fd612bbd69799b1d405f368aa21132df07f794d16cf65b0bda549eddea21",
        ),
        (
            500,
            "4a10dc7fcb833d13a10f47c8347ba7cedd9da996e6650a20537a2ade3bd659aa",
        ),
        (
            1407,
            "ad27714b307fb20753bb46b86510ed8ac63624f975470e0c5218138b566acdb6",
        ),
        (
            1408,
            "192d9c567a6bd9154e9f403705cef1e270b4eaa897a125092e3c1a4886df5518",
        ),
        (
            1567,
            "5386f1a7ff1e1b2034aaab4293aeeb68d810ea65a652ac9ed2f03608e8c7e1cb",
        ),
    ] {
        let mut bad = ct.to_bytes();
        bad[i] ^= 1;
        equal(
            i,
            "implicit rejection",
            &dk.decapsulate(&MlKem1024Ciphertext::from_bytes(bad))[..],
            &from_hex::<32>(expected),
        );
    }
}

#[test]
fn mlkem1024_openssl_both_directions() {
    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    use std::fs;
    let scratch = straumr_test_support::Scratch::new("mlkem");
    let dir = scratch.path();
    let run = |args: &[&str]| openssl.checked(dir, args, 0);
    let (d, z) = acvp_seed();
    let (dk, ek) = MlKem1024DecapsKey::from_seeds(KeySeeds::import(SeedMaterial { d: &d, z: &z }));
    // Seed-only PKCS#8 and SubjectPublicKeyInfo for id-alg-ml-kem-1024.
    let mut key = from_hex_vec("3054020100300b060960864801650304040304428040");
    key.extend_from_slice(&d);
    key.extend_from_slice(&z);
    fs::write(dir.join("key.der"), key).unwrap();
    let mut public = from_hex_vec("30820632300b06096086480165030404030382062100");
    public.extend_from_slice(&ek.to_bytes());
    fs::write(dir.join("public.der"), &public).unwrap();
    run(&[
        "pkey", "-in", "key.der", "-pubout", "-outform", "DER", "-out", "peer.der",
    ]);
    equal(
        "ML-KEM",
        "public DER",
        &fs::read(dir.join("peer.der")).unwrap(),
        &public,
    );
    run(&[
        "pkeyutl",
        "-encap",
        "-pubin",
        "-inkey",
        "public.der",
        "-out",
        "ct",
        "-secret",
        "ss",
    ]);
    let ct = MlKem1024Ciphertext::from_bytes(
        fs::read(dir.join("ct"))
            .unwrap()
            .try_into()
            .unwrap_or_else(|_| panic!("peer ciphertext width")),
    );
    equal(
        "ML-KEM",
        "peer encapsulation",
        &dk.decapsulate(&ct)[..],
        &fs::read(dir.join("ss")).unwrap(),
    );
    let (ct, k) = ek.encapsulate_deterministic(EncapsulationRandomness(&[0x42; 32]));
    fs::write(dir.join("ours"), ct.to_bytes()).unwrap();
    run(&[
        "pkeyutl", "-decap", "-inkey", "key.der", "-in", "ours", "-out", "peer-ss",
    ]);
    equal(
        "ML-KEM",
        "peer decapsulation",
        &k[..],
        &fs::read(dir.join("peer-ss")).unwrap(),
    );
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
