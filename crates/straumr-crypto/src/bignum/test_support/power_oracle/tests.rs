use super::*;

#[test]
fn powers_match_u128() {
    for n in [3, 97, 1_000_003, u64::MAX] {
        // The second limb of the modulus is empty.
        let m = MontModulus::<_>::new(Uint::<2>::from_u64(n));
        for base in [0, 1, 2, 0x1234_5678_9abc_def1, n - 1] {
            let base = base % n;
            let mut want = 1u128;
            for exp in 0..20 {
                assert_eq!(
                    m.pow_vartime(&Uint::from_u64(base), &Uint::from_u64(exp)),
                    Uint::from_limbs([u64::try_from(want).unwrap(), 0]),
                    "{base}^{exp} mod {n}"
                );
                want = want * u128::from(base) % u128::from(n);
            }
        }
    }
}

#[test]
fn inverse_modulo_a_mersenne_prime() {
    // 2^127 - 1 is prime.
    let m = MontModulus::<_>::new(Uint::<2>::from_limbs([u64::MAX, u64::MAX >> 1]));
    for a in [
        [2, 0],
        [3, 0],
        [0x0123_4567_89ab_cdef, 0x1111_2222_3333_4444],
    ] {
        let a = Uint::from_limbs(a);
        assert_eq!(m.mul_mod(&a, &m.inv_prime(&a)), Uint::ONE);
    }
    assert_eq!(m.inv_prime(&Uint::ZERO), Uint::ZERO);
}
