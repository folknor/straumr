//! Signing with the values of the private key and the randomness hidden. The expansion
//! of a seed samples by rejection and is not part of this.
use super::*;
use crate::cpu::observed::at_every_level;
use crate::memcheck::{check, hidden, hide};
use core::cell::Cell;

std::thread_local! {
    static REJECTED: Cell<usize> = const { Cell::new(0) };
    /// How much of the accepted commitment, `z` and hints was secret.
    static ACCEPTED: Cell<[usize; 3]> = const { Cell::new([0; 3]) };
}

fn hidden_in(polys: &[Poly]) -> usize {
    let bytes = polys.iter().flat_map(|poly| poly.0);
    bytes.map(|x| hidden(&x.to_ne_bytes()).min(1)).sum()
}

/// Notes a candidate of `sign_mu` before anything of it but the verdict is released.
pub(super) fn candidate(rejected: bool, digest: &[u8], z: &[Poly], hints: &[Poly]) {
    if rejected {
        REJECTED.set(REJECTED.get() + 1);
    } else {
        ACCEPTED.set([hidden(digest), hidden_in(z), hidden_in(hints)]);
    }
}

/// What of a signature's input is hidden.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Secret {
    All,
    K,
    Randomness,
    S1,
    S2,
    T0,
}

/// Signs, and returns the attempts that were rejected and what of the accepted one
/// was secret.
fn sign(set: ParameterSet, secret: Secret, seed: u8) -> (usize, [bool; 3]) {
    let is = |which| secret == Secret::All || secret == which;
    let mut sk = PrivateKey::from_seed(set, &[42; 32]);
    let key = Arc::get_mut(&mut sk.0).expect("a new key is not shared");
    if is(Secret::K) {
        hide(&mut key.expanded[32..64]);
    }
    for (which, values) in [
        (Secret::S1, &mut key.s1),
        (Secret::S2, &mut key.s2),
        (Secret::T0, &mut key.t0),
    ] {
        if is(which) {
            hide(&mut values[..]);
        }
    }
    let mut rnd = [seed; 32];
    if is(Secret::Randomness) {
        hide(&mut rnd);
    }
    REJECTED.set(0);
    ACCEPTED.set([0; 3]);
    let mu = sk.public_key().representative(&[], b"test").unwrap();
    let sig = sk.sign_mu(&mu, &rnd).unwrap();
    assert_eq!(hidden(&sig), 0, "a signature is public");
    sk.public_key()
        .verify(b"test", crate::signature::Signature(&sig))
        .unwrap();
    (REJECTED.get(), ACCEPTED.get().map(|hidden| hidden > 0))
}

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn signing() {
    check("mldsa::memcheck::signing", || {
        at_every_level("ML-DSA signing", || {
            for &set in ParameterSet::ALL {
                let mut first = false;
                let mut retried = false;
                for seed in 0..32 {
                    let (rejected, accepted) = sign(set, Secret::All, seed);
                    assert_eq!(accepted, [true; 3], "{set:?}");
                    first |= rejected == 0;
                    retried |= rejected >= 2;
                    if first && retried {
                        break;
                    }
                }
                assert!(first && retried, "{set:?}");
            }
        });
    });
}

/// The masks by themselves, since making a key and verifying use the same kernels.
#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn masks_of_a_hidden_seed() {
    check("mldsa::memcheck::masks_of_a_hidden_seed", || {
        at_every_level("ML-DSA masks", || {
            for &set in ParameterSet::ALL {
                let p = set.params();
                let mut seed = MaskSeed(Zeroizing::new([7; 64]));
                hide(&mut seed.0[..]);
                let mut out = vector(p.l, Poly::zero);
                sample::masks(p, &seed, 0, &mut out);
                assert_eq!(hidden_in(&out), p.l * N, "{set:?}");
            }
        })
        .expect(
            crate::cpu::levels::Level::HASWELL,
            crate::cpu::observed::Kernel::KECCAK_BATCH_AVX2_KECCAK_P_X4,
        );
    });
}

/// One secret at a time, so that none of them hides behind the marks of another.
#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn each_secret_of_a_signature() {
    check("mldsa::memcheck::each_secret_of_a_signature", || {
        for (secret, expected) in [
            (Secret::K, [true; 3]),
            (Secret::Randomness, [true; 3]),
            (Secret::S1, [false, true, false]),
            (Secret::S2, [false, false, true]),
            (Secret::T0, [false, false, true]),
        ] {
            let (_, accepted) = sign(ParameterSet::MlDsa44, secret, 0);
            assert_eq!(accepted, expected, "{secret:?}");
        }
    });
}
