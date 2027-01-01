// ML-DSA runs its Wycheproof cases alongside ACVP in mldsa/vectors_tests.rs.
// Both suites use the same pinned binary records and per-set runner.
use super::common::{Fields, Outcome, check_at_every_level, check_eq};
use super::files::pq as files;
use std::prelude::rust_2021::*;
// ---------------------------------------------------------------- ML-KEM

/// One ML-KEM parameter set, abstracted over the three concrete key types.
trait Kem {
    const PS: &'static str;
    type Dk;
    type Ek;
    type Ct;
    fn from_seeds(d: &[u8; 32], z: &[u8; 32]) -> (Self::Dk, Self::Ek);
    /// Decodes with the FIPS 203 §7.2 modulus check; `None` on any rejection.
    fn ek(b: &[u8]) -> Option<Self::Ek>;
    /// Decodes with the FIPS 203 §7.3 hash check; `None` on any rejection.
    fn dk(b: &[u8]) -> Option<Self::Dk>;
    fn ct(b: &[u8]) -> Option<Self::Ct>;
    fn ek_of(dk: &Self::Dk) -> Self::Ek;
    fn ek_bytes(ek: &Self::Ek) -> Vec<u8>;
    fn dk_bytes(dk: &Self::Dk) -> Vec<u8>;
    fn ct_bytes(ct: &Self::Ct) -> Vec<u8>;
    fn encaps(ek: &Self::Ek, m: &[u8; 32]) -> (Self::Ct, crate::SharedSecret<Self::Ek>);
    fn decaps(dk: &Self::Dk, ct: &Self::Ct) -> crate::SharedSecret<Self::Ek>;
}

macro_rules! kem_set {
    ($set:ident, $ps:literal, $dk:ident, $ek:ident, $ct:ident) => {
        struct $set;
        impl Kem for $set {
            const PS: &'static str = $ps;
            type Dk = crate::mlkem::$dk;
            type Ek = crate::mlkem::$ek;
            type Ct = crate::mlkem::$ct;
            fn from_seeds(d: &[u8; 32], z: &[u8; 32]) -> (Self::Dk, Self::Ek) {
                Self::Dk::from_seeds(&crate::mlkem::KeySeeds::import(
                    crate::mlkem::SeedMaterial { d, z },
                ))
            }
            fn ek(b: &[u8]) -> Option<Self::Ek> {
                Self::Ek::from_bytes_validated(b.try_into().ok()?).ok()
            }
            fn dk(b: &[u8]) -> Option<Self::Dk> {
                Self::Dk::from_bytes_validated(b.try_into().ok()?).ok()
            }
            fn ct(b: &[u8]) -> Option<Self::Ct> {
                Some(Self::Ct::from_bytes(b.try_into().ok()?))
            }
            fn ek_of(dk: &Self::Dk) -> Self::Ek {
                dk.encapsulation_key()
            }
            fn ek_bytes(ek: &Self::Ek) -> Vec<u8> {
                ek.to_bytes().to_vec()
            }
            fn dk_bytes(dk: &Self::Dk) -> Vec<u8> {
                dk.as_bytes().to_vec()
            }
            fn ct_bytes(ct: &Self::Ct) -> Vec<u8> {
                ct.to_bytes().to_vec()
            }
            fn encaps(ek: &Self::Ek, m: &[u8; 32]) -> (Self::Ct, crate::SharedSecret<Self::Ek>) {
                ek.encapsulate_deterministic(crate::mlkem::EncapsulationRandomness(m))
            }
            fn decaps(dk: &Self::Dk, ct: &Self::Ct) -> crate::SharedSecret<Self::Ek> {
                dk.decapsulate(ct)
            }
        }
    };
}

kem_set!(
    Kem768,
    "ML-KEM-768",
    MlKem768DecapsKey,
    MlKem768EncapsKey,
    MlKem768Ciphertext
);

/// Splits the 64-byte `d‖z` keygen seed; `None` on a wrong length.
fn kem_keypair<S: Kem>(case: &Fields) -> Option<(S::Dk, S::Ek)> {
    let seed: [u8; 64] = case.hex_array("seed")?;
    let (d, z) = seed.split_at(32);
    Some(S::from_seeds(d.try_into().unwrap(), z.try_into().unwrap()))
}

/// `mlkem_<ps>`: keygen from `seed`, compare `ek` when given, then
/// decapsulate `c` and compare the shared secret `K`. The
/// `MalleableCiphertext` cases give the implicit-rejection secret as `K`, so
/// this also pins the FIPS 203 rejection path (`J(z‖c)`).
fn kem_base<S: Kem>(name: super::files::File) {
    check_at_every_level(name, |group, case| {
        assert_eq!(group.str("parameterSet"), S::PS);
        let Some((dk, ek)) = kem_keypair::<S>(case) else {
            return Outcome::Rejected;
        };
        if case.has("ek") && S::ek_bytes(&ek) != case.hex("ek") {
            return Outcome::Wrong("encapsulation key");
        }
        let Some(ct) = S::ct(&case.hex("c")) else {
            return Outcome::Rejected;
        };
        check_eq(&S::decaps(&dk, &ct), &case.hex("K"), "shared secret")
    });
}

/// `mlkem_<ps>_encaps`: encapsulate with explicit `m` to `ek`. The key goes
/// through the §7.2 check, so `ModulusOverflow` ("Public key not reduced")
/// and wrong-length keys are rejected before any arithmetic.
fn kem_encaps<S: Kem>(name: super::files::File) {
    check_at_every_level(name, |group, case| {
        assert_eq!(group.str("parameterSet"), S::PS);
        let Some(ek) = S::ek(&case.hex("ek")) else {
            return Outcome::Rejected;
        };
        let Some(m) = case.hex_array::<32>("m") else {
            return Outcome::Rejected;
        };
        let (ct, ss) = S::encaps(&ek, &m);
        if S::ct_bytes(&ct) != case.hex("c") {
            return Outcome::Wrong("ciphertext");
        }
        check_eq(&ss, &case.hex("K"), "shared secret")
    });
}

/// `mlkem_<ps>_keygen_seed`: keygen from `seed`, compare both `ek` and `dk`.
fn kem_keygen<S: Kem>(name: super::files::File) {
    let ran = check_at_every_level(name, |group, case| {
        assert_eq!(group.str("parameterSet"), S::PS);
        let Some((dk, ek)) = kem_keypair::<S>(case) else {
            return Outcome::Rejected;
        };
        if S::ek_bytes(&ek) != case.hex("ek") {
            return Outcome::Wrong("encapsulation key");
        }
        check_eq(&S::dk_bytes(&dk), &case.hex("dk"), "decapsulation key")
    });
    #[cfg(target_arch = "x86_64")]
    ran.expect(
        crate::cpu::levels::Level::HASWELL,
        crate::cpu::observed::Kernel::KECCAK_BATCH_AVX2_KECCAK_P_X4,
    )
    .expect(
        crate::cpu::levels::Level::AVX512F_ONLY,
        crate::cpu::observed::Kernel::KECCAK_BATCH_AVX512_KECCAK_P_X8,
    );
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ran;
}

/// `mlkem_<ps>_semi_expanded_decaps`: decapsulate with an imported `dk`.
/// Wrong lengths and a hash mismatch (§7.3, which also catches a corrupted
/// embedded `ek`) must be rejected; the embedded `ek` must match the file's.
fn kem_decaps<S: Kem>(name: super::files::File) {
    check_at_every_level(name, |group, case| {
        assert_eq!(group.str("parameterSet"), S::PS);
        let Some(dk) = S::dk(&case.hex("dk")) else {
            return Outcome::Rejected;
        };
        let Some(ct) = S::ct(&case.hex("c")) else {
            return Outcome::Rejected;
        };
        if S::ek_bytes(&S::ek_of(&dk)) != case.hex("ek") {
            return Outcome::Wrong("embedded encapsulation key");
        }
        check_eq(&S::decaps(&dk, &ct), &case.hex("K"), "shared secret")
    });
}

macro_rules! kem_tests {
    ($set:ident: $base:ident, $encaps:ident, $keygen:ident, $decaps:ident) => {
        #[test]
        fn $base() {
            kem_base::<$set>(files::$base());
        }
        #[test]
        fn $encaps() {
            kem_encaps::<$set>(files::$encaps());
        }
        #[test]
        fn $keygen() {
            kem_keygen::<$set>(files::$keygen());
        }
        #[test]
        fn $decaps() {
            kem_decaps::<$set>(files::$decaps());
        }
    };
}

kem_tests!(Kem768: mlkem_768, mlkem_768_encaps, mlkem_768_keygen_seed, mlkem_768_semi_expanded_decaps);

kem_set!(
    Kem1024,
    "ML-KEM-1024",
    MlKem1024DecapsKey,
    MlKem1024EncapsKey,
    MlKem1024Ciphertext
);

kem_tests!(Kem1024: mlkem_1024, mlkem_1024_encaps, mlkem_1024_keygen_seed, mlkem_1024_semi_expanded_decaps);
