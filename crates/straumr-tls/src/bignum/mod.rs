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
#[cfg(test)]
pub(crate) use boxed::multiplications;
mod boxed_montgomery;
#[cfg(target_arch = "x86_64")]
mod ifma;
pub(crate) mod inverse;
mod modpow;
mod montgomery;
mod mul;
pub(crate) mod prime;
pub(crate) mod safegcd;
#[cfg(test)]
pub(crate) mod test_support;
mod uint;

pub use boxed::BoxedUint;
pub use boxed_montgomery::BoxedMontModulus;
#[cfg(straumr_bench)]
pub(crate) use boxed_montgomery::bench_kernel as montgomery_bench_kernel;
pub use montgomery::MontModulus;
pub(crate) use montgomery::inv_mod_2_64;
pub(crate) use mul::mac;
pub use uint::{LIMB_BITS, Limb, Uint};
pub(crate) use uint::{adc, sbb};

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
