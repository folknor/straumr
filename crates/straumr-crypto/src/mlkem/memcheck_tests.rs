//! Key generation, encapsulation and decapsulation with the seeds and the message
//! hidden. That a ciphertext was refused must not show, so nothing is released for it.
use super::*;
use crate::cpu::observed::at_every_level;
use crate::memcheck::{all_hidden, check, hidden, hide, reveal};

fn secret(byte: u8) -> [u8; 32] {
    let mut bytes = [byte; 32];
    hide(&mut bytes);
    bytes
}

macro_rules! round_trip {
    ($set:ident, $dk:ident, $ct:ident) => {{
        let (dk, ek) = $dk::from_seeds(&KeySeeds::import(SeedMaterial {
            d: &secret(1),
            z: &secret(2),
        }));
        assert_eq!(hidden(&ek.to_bytes()), 0);
        let mut encoded = *dk.as_bytes();
        // ŝ and z. What is between them is the encapsulation key and its hash.
        assert!(all_hidden(&encoded[..$set::VECTOR_BYTES]));
        assert_eq!(hidden(&encoded), $set::VECTOR_BYTES + 32);
        // Reading such a key again gives nothing away either.
        let read = $dk::from_bytes_validated(&encoded).unwrap();
        reveal(&mut encoded);

        let (ct, shared) = ek.encapsulate_deterministic(EncapsulationRandomness(&secret(3)));
        assert_eq!(hidden(&ct.to_bytes()), 0);
        assert!(all_hidden(&shared[..]));

        let mut refused = ct.to_bytes();
        refused[0] ^= 1;
        for dk in [&dk, &read] {
            for (ct, same) in [(ct, true), ($ct::from_bytes(refused), false)] {
                let mut got = dk.decapsulate(&ct).to_vec();
                assert!(all_hidden(&got));
                let mut expected = shared.to_vec();
                reveal(&mut got[..]);
                reveal(&mut expected[..]);
                assert_eq!(got == expected, same);
            }
        }
    }};
}

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn key_encapsulation() {
    check("mlkem::memcheck::key_encapsulation", || {
        at_every_level("ML-KEM", || {
            round_trip!(MlKem768, MlKem768DecapsKey, MlKem768Ciphertext);
            round_trip!(MlKem1024, MlKem1024DecapsKey, MlKem1024Ciphertext);
        })
        .expect(
            crate::cpu::levels::Level::HASWELL,
            crate::cpu::observed::Kernel::KECCAK_BATCH_AVX2_KECCAK_P_X4,
        );
    });
}

/// Both seeds by themselves: `d` gives the secret of a sound ciphertext and `z` that of
/// a refused one.
#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn each_seed_of_a_key() {
    check("mlkem::memcheck::each_seed_of_a_key", || {
        let mut refused = [7; MlKem768Ciphertext::BYTES];
        refused[0] = 0;
        let refused = MlKem768Ciphertext::from_bytes(refused);
        // The selection between the two secrets depends on ŝ, and so do both results.
        let (dk, ek) = MlKem768DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial {
            d: &secret(1),
            z: &[2; 32],
        }));
        let (ct, _) = ek.encapsulate_deterministic(EncapsulationRandomness(&[3; 32]));
        assert!(all_hidden(&dk.decapsulate(&ct)[..]));
        assert!(all_hidden(&dk.decapsulate(&refused)[..]));
        let (dk, _) = MlKem768DecapsKey::from_seeds(&KeySeeds::import(SeedMaterial {
            d: &[1; 32],
            z: &secret(2),
        }));
        assert!(all_hidden(&dk.decapsulate(&refused)[..]));
    });
}
