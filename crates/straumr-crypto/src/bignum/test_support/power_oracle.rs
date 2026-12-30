//! Powers and Fermat inverses as expected values, one exponent bit at a time.

use crate::bignum::{MontModulus, Uint};

impl<const LIMBS: usize, Domain> MontModulus<LIMBS, Domain> {
    /// `base^exp mod N` for `base < N`. **Not constant time**: it branches on the bits
    /// of `exp`.
    pub(crate) fn pow_vartime(&self, base: &Uint<LIMBS>, exp: &Uint<LIMBS>) -> Uint<LIMBS> {
        let base = self.to_mont(base);
        let mut acc = self.to_mont(&Uint::ONE);
        for i in (0..64 * LIMBS).rev() {
            acc = self.mont_mul(&acc, &acc);
            if (exp.as_limbs()[i / 64] >> (i % 64)) & 1 == 1 {
                acc = self.mont_mul(&acc, &base);
            }
        }
        self.demont(&acc)
    }

    /// `a^(N − 2) mod N` for `a < N`, which is `a⁻¹` if `N` is prime, and zero for zero.
    pub(crate) fn inv_prime(&self, a: &Uint<LIMBS>) -> Uint<LIMBS> {
        self.pow_vartime(a, &self.modulus().wrapping_sub(&Uint::from_u64(2)))
    }
}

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
