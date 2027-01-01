//! ECDSA and key agreement with the scalars hidden. That a drawn scalar was out of range
//! is released, as is a public key and a signature.
use super::*;
use crate::cpu::observed::at_every_level;
use crate::memcheck::{
    HiddenRng, all_hidden, check, check_reports, hidden, hide, released, reveal,
};
use alloc::vec;

const NOT_THE_KEY: &[u8] = b"message";

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn prime_curves() {
    check("ec::memcheck::prime_curves", || {
        at_every_level("ECDSA and ECDH", || {
            for &curve in CurveId::ALL {
                let mut rng = HiddenRng(crate::test_util::drbg(b"memcheck", b"ec"));
                let mut scalar = vec![0x5a; curve.order_len()];
                scalar[0] = 0;
                hide(&mut scalar[..]);
                let read = EcdsaPrivateKey::from_bytes(curve, &scalar).unwrap();
                // In more octets than fit, which do not show either.
                let mut wide = [vec![0; 80], scalar.clone()].concat();
                hide(&mut wide[..]);
                let wide = EcdsaPrivateKey::from_bytes(curve, &wide).unwrap();
                let drawn = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
                for key in [&read, &wide, &drawn] {
                    assert!(hidden(&key.to_bytes()) >= curve.order_len() - 1);
                    let public = key.public_key();
                    assert_eq!(hidden(&public.to_sec1()), 0);
                    let (signature, count, [r, s]) =
                        released(|| key.sign_natural(NOT_THE_KEY).unwrap());
                    // Whole limbs of r and s, but for the empty top of P-521.
                    assert!(count >= 2);
                    assert!(r.min(s) >= curve.order_len(), "{r} {s}");
                    assert_eq!(hidden(&signature.to_bytes()), 0);
                    crate::with_digest!(curve.natural_hash(), D => {
                        public.verify::<D>(NOT_THE_KEY, &signature).unwrap();
                    });
                }

                agreement::on_named_curve!(curve, C => {
                    let ours = EcdhPrivateKey::<C>::from_bytes(&scalar).unwrap();
                    let theirs = EcdhPrivateKey::<C>::try_generate(&mut rng).unwrap();
                    let one = ours.diffie_hellman(&theirs.public_key());
                    let other = theirs.diffie_hellman(&ours.public_key());
                    let (mut one, mut other) = (one.to_vec(), other.to_vec());
                    assert!(all_hidden(&one) && all_hidden(&other));
                    reveal(&mut one[..]);
                    reveal(&mut other[..]);
                    assert_eq!(one, other);
                });
            }
        });
    });
}

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn x25519() {
    check("ec::memcheck::x25519", || {
        at_every_level("X25519", || {
            let mut rng = HiddenRng(crate::test_util::drbg(b"memcheck", b"x25519"));
            let ours = X25519PrivateKey::try_generate(&mut rng).unwrap();
            let theirs = X25519PrivateKey::try_generate(&mut rng).unwrap();
            assert_eq!(hidden(&theirs.public_key().to_bytes()), 0);
            let one = ours.diffie_hellman(&theirs.public_key()).unwrap();
            let other = theirs.diffie_hellman(&ours.public_key()).unwrap();
            let (mut one, mut other) = (one.to_vec(), other.to_vec());
            assert!(all_hidden(&one) && all_hidden(&other));
            reveal(&mut one[..]);
            reveal(&mut other[..]);
            assert_eq!(one, other);
            // A peer that is refused.
            let zero = X25519PublicKey::from_bytes([0; 32]);
            assert!(ours.diffie_hellman(&zero).is_err());
        });
    });
}

/// Verification takes its time from its input, on purpose, and releases single bits of it
/// on the way. A secret that got there would still be noticed.
#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn a_secret_in_the_verification_is_reported() {
    check_reports(
        "ec::memcheck::a_secret_in_the_verification_is_reported",
        "Conditional jump",
        || {
            let key = EcdsaPrivateKey::from_bytes(CurveId::P256, &[0x5a; 32]).unwrap();
            let signature = key.sign::<crate::hash::Sha256>(NOT_THE_KEY).unwrap();
            let mut digest = crate::hash::sha256(NOT_THE_KEY);
            hide(&mut digest);
            key.public_key()
                .verify_prehash(
                    &crate::ec::Prehash::<crate::hash::Sha256>::from_external(digest),
                    &signature,
                )
                .unwrap();
        },
    );
}
