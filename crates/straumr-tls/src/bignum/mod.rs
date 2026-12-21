//! Constant-time big-integer arithmetic.
//!
//! [`Uint<LIMBS>`] is a fixed-size unsigned integer stored as `LIMBS` 64-bit
//! limbs in little-endian order. The size is part of the type, and every
//! operation processes all limbs unconditionally, so running time depends only
//! on the (public) size - never on the values. Data-dependent choices route
//! through the [`crate::ct`] primitives.
//!
//! This is the foundation for the integer-based asymmetric algorithms (RSA,
//! Diffie-Hellman, ECDSA). Modular arithmetic (Montgomery form, modexp,
//! inversion) is layered on top.

mod boxed;
mod boxed_montgomery;
#[cfg(target_arch = "x86_64")]
mod ifma;
mod modpow;
mod montgomery;
mod mul;
pub(crate) mod safegcd;
#[cfg(test)]
pub(crate) mod test_support;
mod uint;

pub use boxed::BoxedUint;
pub use boxed_montgomery::BoxedMontModulus;
pub use montgomery::MontModulus;
pub use uint::{LIMB_BITS, Limb, Uint};
#[cfg(test)]
pub(crate) use uint::{mod_small_limbs, mod_u32_with_recip, recip_u32, trailing_zeros_step};
// The incremental-sieve window is RSA key generation's alone.
#[cfg(test)]
pub(crate) use uint::{SIEVE_MIN_BITS, SIEVE_WINDOW};

/// A borrowed exponent for fixed-window, constant-time exponentiation.
/// Its storage width and any supplied bit bound must be public.
///
/// ```compile_fail,E0308
/// use straumr_tls::bignum::{MontModulus, SecretExponent, Uint};
/// let modulus = MontModulus::new(Uint::<1>::from_u64(17));
/// let exponent = SecretExponent(&Uint::<1>::ONE);
/// modulus.pow_public(&Uint::ONE, exponent);
/// ```
pub struct SecretExponent<'a, T>(pub &'a T);

/// A borrowed exponent whose value may control branches and table indices.
/// Only use for public inputs, e.g. the RSA public exponent.
pub struct PublicExponent<'a, T>(pub &'a T);
