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

#[cfg(test)]
mod tests;
