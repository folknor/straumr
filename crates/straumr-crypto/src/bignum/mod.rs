//! Big integers, as RSA keys take them and hand them out.
//!
//! [`BoxedUint`] is the one type here for users of the crate: a number read from
//! bytes and written to them. Its arithmetic is for the algorithms of this crate
//! alone, and so is the rest of the module.
// The arithmetic of RSA runs over `BoxedUint` in `BoxedMontModulus`, at a width known
// only at run time. That of the curves runs over `Uint<LIMBS>`, on the stack at a width
// that the type names, and `MontModulus` makes their constants and multiplies P-256
// scalars. Every operation takes all limbs, so its time depends on the public size and
// not on the value, and choices that depend on data go through `crate::ct`. The few
// that take variable time say so.
//
// The other types are not exported for a second reason: only then does the compiler
// report what nothing but a test still calls.

mod boxed;
#[cfg(test)]
pub(crate) use boxed::multiplications;
mod boxed_montgomery;
#[cfg(target_arch = "x86_64")]
mod ifma;
pub(crate) mod inverse;
mod limbs;
mod montgomery;
mod mul;
pub(crate) mod prime;
pub(crate) mod safegcd;
#[cfg(test)]
pub(crate) mod test_support;
mod uint;

pub use boxed::{BoxedUint, WidthError};
pub(crate) use boxed_montgomery::selected_kernel as montgomery_selected_kernel;
pub(crate) use boxed_montgomery::{
    BoxedMontModulus, Digit, FactorPower, Montgomery, MontgomeryPowers,
};
pub(crate) use montgomery::{MontModulus, inv_mod_2_64};
pub(crate) use mul::mac;
pub(crate) use uint::{LIMB_BITS, Limb, Uint, adc, sbb};

/// A borrowed exponent for fixed-window, constant-time exponentiation.
/// Its storage width and any supplied bit bound must be public. It is a type of its
/// own so that no secret exponent reaches a power that takes a [`PublicExponent`].
pub(crate) struct SecretExponent<'a>(pub(crate) &'a BoxedUint);

/// A borrowed exponent whose value may control branches and table indices.
/// Only use for public inputs, e.g. the RSA public exponent.
pub(crate) struct PublicExponent<'a>(pub(crate) &'a BoxedUint);
