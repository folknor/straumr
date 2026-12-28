//! Constant-time primitives.
//!
//! This module is the foundation of `straumr-crypto`: every operation here runs in
//! time independent of the secret values it touches, so higher layers (MAC
//! comparison, conditional field arithmetic, scalar selection, ...) can be
//! built without secret-dependent branches or memory accesses.
//!
//! The API follows the well-established [`Choice`] / [`ConstantTimeEq`] /
//! [`ConditionallySelectable`] pattern, reimplemented from scratch with no
//! external dependencies, and is close enough to the `subtle` crate to replace
//! it. One deliberate difference: [`ConditionallySelectable::conditional_select`]
//! returns `a` when the choice is true (`subtle` returns `b`).
//!
//! # What "constant time" means here
//!
//! These routines avoid secret-dependent branches and table indexing at the
//! source level, and pass every secret-derived mask through the one
//! optimisation barrier in `barrier`.
//!
//! Converting a [`Choice`] into a plain [`bool`] is deliberately *variable
//! time* - do it only once a value is no longer secret. An operation whose
//! result is a plain value instead of a [`Choice`] releases it in the same way,
//! and says so.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
use crate::memcheck::reveal;
/// Nothing: only the Memcheck tests have a use for the marks.
#[cfg(not(all(test, target_os = "linux", target_arch = "x86_64")))]
#[inline(always)]
fn reveal<T: ?Sized>(_: &mut T) {}

/// Marks a value computed from secrets as public by specification, such as a
/// verdict or whether to try again. Use what this returns: a copy made before is
/// as secret as it was.
///
/// This and [`declassify_mut`] change nothing in a build of the library. In the
/// unit tests on Linux x86-64 they tell Memcheck, where `memcheck` tests check that
/// no branch and no address depends on a value that did not come through here. No
/// test can tell whether a value was rightly declared public, so release the
/// narrowest thing, as late as possible.
#[inline(always)]
#[must_use]
pub(crate) fn declassify<T: Copy>(mut value: T) -> T {
    reveal(&mut value);
    value
}

/// [`declassify`] for a buffer, in place. It is about the bytes of `value` itself:
/// of a `Vec` pass the slice, or only its pointer and lengths are meant.
#[inline(always)]
pub(crate) fn declassify_mut<T: ?Sized>(value: &mut T) {
    reveal(value);
}

pub(crate) mod barrier;
mod eq;
mod last_nonzero;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
mod ord;
mod pkcs7;
mod select;
pub use eq::ConstantTimeEq;
pub use last_nonzero::last_nonzero;
pub use ord::{ConstantTimeGreater, ConstantTimeLess};
pub(crate) use pkcs7::pkcs7_unpad;
pub use select::ConditionallySelectable;
pub(crate) use select::limb_mask;
pub(crate) use select::{assign_limbs, select_limbs_into};

use crate::zeroize::DefaultIsZeroes;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Not};

/// A boolean that can be combined and consumed without secret-dependent
/// branching.
///
/// Internally a `u8` that is always `0` (false) or `1` (true). Combine choices
/// with the bitwise operators (`&`, `|`, `^`, `!`); turn one *into* a real
/// [`bool`] only at the end of a computation, once the result is public -
/// that conversion is **not** constant time.
/// Formatting with `Debug` keeps the bit secret.
#[derive(Clone, Copy, Default)]
pub struct Choice(u8);

impl core::fmt::Debug for Choice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Choice([REDACTED])")
    }
}

/// A [`Choice`] derived from secret data (a ladder's
/// previous scalar bit, a comparison result) is as sensitive as the data, so
/// it wipes like any primitive. Its `Default` is `false`, and the default
/// per-element volatile store needs no `unsafe`.
impl DefaultIsZeroes for Choice {}

impl Choice {
    #[inline]
    fn normalize_byte(value: u8) -> Self {
        // Branchless byte-nonzero: `(x | -x) >> 7` is 1 for any nonzero `x`
        // and 0 for `x == 0`, with no data-dependent branch on `value`. The
        // barrier keeps LLVM from folding the bit back into whatever
        // comparison produced it and lowering the consumer to a branch.
        Choice(barrier::opaque(u64::from(((value | value.wrapping_neg()) >> 7) & 1)) as u8)
    }

    /// Raw bit for branchless masks and bit packing only.
    #[inline]
    pub(crate) fn unwrap_u8(self) -> u8 {
        self.0
    }

    /// Returns a barrier-protected byte mask, all ones for true and zero for false.
    #[inline]
    pub(crate) fn to_mask_u8(self) -> u8 {
        barrier::mask_from_bit(u64::from(self.0)) as u8
    }

    /// Converts to a [`bool`] that is **public by specification** although it
    /// is computed from secrets - a verification verdict, a
    /// rejection-sampling accept bit. Only branch on released results.
    #[inline(always)]
    pub fn declassify(self) -> bool {
        declassify(self.0) != 0
    }
}

impl From<u8> for Choice {
    /// Wraps a byte as a [`Choice`] using `!= 0` semantics.
    ///
    /// Debug builds assert the input is already `0` or `1`. In every build the
    /// normalization is **branchless and constant time**: any nonzero byte maps
    /// to `Choice(1)` and only `0` maps to `Choice(0)`. This avoids the old
    /// `value & 1` foot-gun where a full `0xFF`/`0xFE` mask byte (the natural
    /// output of constant-time mask computations) would be silently truncated
    /// to its low bit - turning a `0xFE` "true" mask into `Choice(0)`.
    /// (Internal callers should still keep the bit clean; the normalization is
    /// a safety net, not a license to pass arbitrary bytes.)
    #[inline]
    fn from(value: u8) -> Self {
        // Both valid bits must take the same path even in debug builds.
        debug_assert!(value <= 1, "Choice must be 0 or 1");
        Self::normalize_byte(value)
    }
}

#[cfg(test)]
impl From<Choice> for bool {
    /// Converts to a plain [`bool`]. **Not constant time** - use only on values
    /// that are no longer secret.
    #[inline]
    fn from(choice: Choice) -> Self {
        choice.declassify()
    }
}

impl BitAnd for Choice {
    type Output = Choice;
    #[inline]
    fn bitand(self, rhs: Choice) -> Choice {
        Choice(self.0 & rhs.0)
    }
}

impl BitAndAssign for Choice {
    #[inline]
    fn bitand_assign(&mut self, rhs: Choice) {
        self.0 &= rhs.0;
    }
}

impl BitOr for Choice {
    type Output = Choice;
    #[inline]
    fn bitor(self, rhs: Choice) -> Choice {
        Choice(self.0 | rhs.0)
    }
}

impl BitOrAssign for Choice {
    #[inline]
    fn bitor_assign(&mut self, rhs: Choice) {
        self.0 |= rhs.0;
    }
}

impl BitXor for Choice {
    type Output = Choice;
    #[inline]
    fn bitxor(self, rhs: Choice) -> Choice {
        Choice(self.0 ^ rhs.0)
    }
}

impl BitXorAssign for Choice {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Choice) {
        self.0 ^= rhs.0;
    }
}

impl Not for Choice {
    type Output = Choice;
    #[inline]
    fn not(self) -> Choice {
        // self.0 is 0 or 1, so xor with 1 flips it.
        Choice(self.0 ^ 1)
    }
}

impl ConstantTimeEq for Choice {
    #[inline]
    fn ct_eq(&self, other: &Choice) -> Choice {
        // Equal -> 0 after xor -> 1 after xor with 1.
        Choice((self.0 ^ other.0) ^ 1)
    }
}

impl ConditionallySelectable for Choice {
    #[inline]
    fn conditional_select(a: &Choice, b: &Choice, choice: Choice) -> Choice {
        Choice(u8::conditional_select(&a.0, &b.0, choice))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_debug_is_redacted() {
        for bit in [0, 1] {
            let choice = Choice::from(bit);
            assert_eq!(alloc::format!("{choice:?}"), "Choice([REDACTED])");
            assert_eq!(alloc::format!("{choice:#?}"), "Choice([REDACTED])");
        }
    }

    #[test]
    fn choice_zeroize() {
        use crate::zeroize::Zeroize;

        let mut c = Choice::from(1);
        c.zeroize();
        assert_eq!(c.unwrap_u8(), 0);
        let mut cs = [Choice::from(1); 3];
        cs.zeroize();
        assert!(cs.iter().all(|c| c.unwrap_u8() == 0));
    }

    fn truthy(c: Choice) -> bool {
        c.into()
    }

    #[test]
    fn choice_logic() {
        let t = Choice::from(1);
        let f = Choice::from(0);
        assert!(truthy(t) && !truthy(f));
        assert!(truthy(t & t) && !truthy(t & f));
        assert!(truthy(t | f) && !truthy(f | f));
        assert!(truthy(t ^ f) && !truthy(t ^ t));
        assert!(truthy(!f) && !truthy(!t));
    }

    #[test]
    fn choice_from_nonzero_normalization() {
        for v in 0..=u8::MAX {
            assert_eq!(
                Choice::normalize_byte(v).unwrap_u8(),
                u8::from(v != 0),
                "byte {v:#04x}"
            );
        }
        // The clean-input path still agrees with `Choice::from`.
        assert!(truthy(Choice::from(1)));
        assert!(!truthy(Choice::from(0)));
    }

    #[test]
    fn choice_assign_ops() {
        let mut c = Choice::from(1);
        c &= Choice::from(0);
        assert!(!truthy(c));
        c |= Choice::from(1);
        assert!(truthy(c));
        c ^= Choice::from(1);
        assert!(!truthy(c));
    }

    #[test]
    fn choice_eq_and_select() {
        assert!(truthy(Choice::from(1).ct_eq(&Choice::from(1))));
        assert!(!truthy(Choice::from(1).ct_eq(&Choice::from(0))));
        let a = Choice::from(1);
        let b = Choice::from(0);
        assert!(truthy(Choice::conditional_select(&a, &b, Choice::from(1))));
        assert!(!truthy(Choice::conditional_select(&a, &b, Choice::from(0))));
    }
}
