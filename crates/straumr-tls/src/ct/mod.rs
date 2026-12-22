//! Constant-time primitives.
//!
//! This module is the foundation of `straumr-tls`: every operation here runs in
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
//! optimisation barrier in [`barrier`].
//!
//! Converting a [`Choice`] into a plain [`bool`] is the one deliberately
//! *variable-time* operation - do it only once a value is no longer secret.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

// These markers document where a value computed from secrets becomes public
// by specification (a verdict, a retry). They compile to nothing: no taint
// checker consumes them, so they are review aids, not a checked property.
#[inline(always)]
pub(crate) fn declassify(_: &[u8]) {}
#[inline(always)]
pub(crate) fn declassify_val<T: ?Sized>(_: &T) {}
#[inline(always)]
pub(crate) fn declassify_value<T: Copy>(value: T) -> T {
    value
}

pub(crate) mod barrier;
mod eq;
mod ord;
mod pkcs7;
mod select;
pub use eq::ConstantTimeEq;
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
#[derive(Clone, Copy, Debug, Default)]
pub struct Choice(u8);

/// A [`Choice`] derived from secret data (a ladder's
/// previous scalar bit, a comparison result) is as sensitive as the data, so
/// it wipes like any primitive. Its `Default` is `false`, and the default
/// per-element volatile store needs no `unsafe`.
impl DefaultIsZeroes for Choice {}

impl Choice {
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
        declassify_value(self.0) != 0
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
        // Branchless byte-nonzero: `(x | -x) >> 7` is 1 for any nonzero `x`
        // and 0 for `x == 0`, with no data-dependent branch on `value`. The
        // barrier keeps LLVM from folding the bit back into whatever
        // comparison produced it and lowering the consumer to a branch.
        Choice(barrier::opaque(u64::from(((value | value.wrapping_neg()) >> 7) & 1)) as u8)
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
pub(crate) mod fixtures;

#[cfg(test)]
mod tests {
    use super::fixtures::CtOption;
    use super::*;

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

    // `Choice::from` normalizes with `!= 0` semantics, so any nonzero byte -
    // including a full `0xFF`/`0xFE` mask - maps to a truthy `Choice` and only
    // `0` maps to a falsy one. We exercise the branchless normalization formula
    // directly here because `Choice::from` debug-asserts a clean 0/1 input, and
    // the unit tests build in debug mode.
    #[test]
    fn choice_from_nonzero_normalization() {
        let normalize = |value: u8| ((value | value.wrapping_neg()) >> 7) & 1;
        assert_eq!(normalize(0x00), 0);
        for v in 1u16..=255 {
            let v = v as u8;
            assert_eq!(normalize(v), 1, "byte {v:#04x} must normalize to 1");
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

    #[test]
    fn ct_option_basics() {
        let some = CtOption::new(7u32, Choice::from(1));
        let none = CtOption::new(7u32, Choice::from(0));
        assert!(truthy(some.is_some()) && !truthy(some.is_none()));
        assert!(!truthy(none.is_some()) && truthy(none.is_none()));
        assert_eq!(some.unwrap_or(99), 7);
        assert_eq!(none.unwrap_or(99), 99);
    }

    #[test]
    fn ct_option_unwrap_and_expect() {
        let some = CtOption::new(7u32, Choice::from(1));
        assert_eq!(some.unwrap(), 7);
        assert_eq!(some.expect("present"), 7);
    }

    #[test]
    #[should_panic(expected = "called `CtOption::unwrap` on a `None` value")]
    fn ct_option_unwrap_none_panics() {
        let none = CtOption::new(7u32, Choice::from(0));
        let _ = none.unwrap();
    }

    #[test]
    #[should_panic(expected = "custom message")]
    fn ct_option_expect_none_panics() {
        let none = CtOption::new(7u32, Choice::from(0));
        let _ = none.expect("custom message");
    }

    #[test]
    fn ct_option_unwrap_or_else() {
        let some = CtOption::new(7u32, Choice::from(1));
        let none = CtOption::new(7u32, Choice::from(0));
        let mut calls = 0;
        assert_eq!(
            some.unwrap_or_else(|| {
                calls += 1;
                99
            }),
            7
        );
        assert_eq!(
            none.unwrap_or_else(|| {
                calls += 1;
                99
            }),
            99
        );
        // The fallback closure runs in both cases (timing independence).
        assert_eq!(calls, 2);
    }

    #[test]
    fn ct_option_into_option() {
        assert_eq!(CtOption::new(7u32, Choice::from(1)).into_option(), Some(7));
        assert_eq!(CtOption::new(7u32, Choice::from(0)).into_option(), None);
    }
}
