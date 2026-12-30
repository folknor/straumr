//! The crate's one optimisation barrier for secret-derived masks.
//!
//! On x86-64 and AArch64 an empty `asm!` block names the value as a
//! read/write register operand: no instruction is emitted, but the optimizer
//! must treat the result as unknown, so it cannot prove a mask is a
//! comparison result and turn the masked arithmetic into a branch or a
//! conditional move on the secret. Elsewhere it falls back to
//! [`core::hint::black_box`], which std documents as best-effort and which
//! costs a memory round-trip (on the safegcd divstep chain that nearly
//! doubles the inversion time). Every scalar mask built from a secret bit goes
//! through [`mask_from_bit`] or [`opaque`]. A `brokkr.toml` text rule keeps
//! the `asm!` barrier and the `black_box` mask from being re-spelled outside this module.
//!
//! The `unsafe` opt-in is scoped to this module, per the crate's
//! `unsafe_code = "deny"` policy.
#![allow(unsafe_code)]

/// Returns `x` as a value the optimizer knows nothing about.
#[inline(always)]
pub(crate) fn opaque(x: u64) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut v = x;
        // SAFETY: the template is a comment only; it executes nothing,
        // names `v` as its sole (register) operand, and touches no memory.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) v,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        v
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        core::hint::black_box(x)
    }
}

/// A set mask picks the first operand.
#[derive(Clone, Copy, Default)]
pub(crate) struct Mask(u64);
impl crate::zeroize::DefaultIsZeroes for Mask {}
impl Mask {
    #[inline(always)]
    pub(crate) const fn word(self) -> u64 {
        self.0
    }
    #[inline(always)]
    pub(crate) const fn select(self, if_set: u64, if_clear: u64) -> u64 {
        if_clear ^ (self.0 & (if_set ^ if_clear))
    }
    #[inline(always)]
    pub(crate) fn wide(self) -> u128 {
        let half = u128::from(self.word());
        half | (half << 64)
    }
    #[inline(always)]
    pub(crate) const fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
    #[inline(always)]
    pub(crate) fn negative(x: i64) -> Self {
        mask_from_bit(x.cast_unsigned() >> 63)
    }
    #[inline(always)]
    pub(crate) const fn signed(self) -> i32 {
        (self.0 as u32).cast_signed()
    }
    pub(crate) const fn public_const(bit: u64) -> Self {
        Self(core::hint::black_box(0u64.wrapping_sub(bit & 1)))
    }
    /// Hide the difference before testing it, then hide the verdict before selection.
    #[inline(always)]
    pub(crate) fn nonzero(x: u64) -> Self {
        mask_from_bit(nonzero_bit(opaque(x)))
    }
}
#[inline(always)]
pub(super) fn nonzero_bit(x: u64) -> u64 {
    (x | x.wrapping_neg()) >> 63
}

/// The all-ones / all-zero `u64` mask for the low bit of `bit`, behind
/// [`opaque`].
#[inline(always)]
pub(crate) fn mask_from_bit(bit: u64) -> Mask {
    #[cfg(test)]
    MASKS.set(MASKS.get().wrapping_add(1));
    Mask(opaque(0u64.wrapping_sub(bit & 1)))
}

/// Expand the low bit of a double-width word.
#[inline(always)]
pub(crate) fn mask_from_bit_u128(bit: u128) -> Mask {
    mask_from_bit(bit as u64)
}

#[cfg(test)]
std::thread_local! {
    static MASKS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Count uses of the shared mask constructor on this thread. Known answers
/// alone cannot distinguish it from an unprotected subtraction.
#[cfg(test)]
pub(crate) fn count_masks(f: impl FnOnce()) -> usize {
    let before = MASKS.get();
    f();
    MASKS.get().wrapping_sub(before)
}

/// All-ones iff `a == b`, else zero, without a branch. One barrier sits on
/// the XOR difference, so the inputs are never a value the compiler can
/// compare-and-branch on; a second sits on the verdict, so the compiler
/// cannot prove the mask is `0` or `!0` and turn a downstream
/// field selection back into a branch (such as in the comb's table scan).
#[inline(always)]
pub(crate) fn eq_mask(a: u64, b: u64) -> Mask {
    let d = opaque(a ^ b);
    mask_from_bit(nonzero_bit(d) ^ 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equality_masks() {
        for a in [0, 1, 1 << 63, u64::MAX] {
            for b in [0, 1, 1 << 63, u64::MAX] {
                assert_eq!(eq_mask(a, b).word(), if a == b { u64::MAX } else { 0 });
            }
        }
    }

    #[test]
    fn masks() {
        assert_eq!(mask_from_bit(1).select(42, 13), 42);
        assert_eq!(mask_from_bit(0).select(42, 13), 13);
        assert_eq!(mask_from_bit(0).word(), 0);
        assert_eq!(mask_from_bit(1).word(), u64::MAX);
        assert_eq!(mask_from_bit(3).word(), u64::MAX);
        assert_eq!(mask_from_bit_u128(u128::MAX - 1).wide(), 0);
        assert_eq!(mask_from_bit_u128(u128::MAX).wide(), u128::MAX);
        assert_eq!(opaque(0x1234), 0x1234);
    }
}
