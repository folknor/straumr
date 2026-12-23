//! The crate's one optimisation barrier for secret-derived masks.
//!
//! On x86-64 and AArch64 an empty `asm!` block names the value as a
//! read/write register operand: no instruction is emitted, but the optimizer
//! must treat the result as unknown, so it cannot prove a mask is a
//! comparison result and turn the masked arithmetic into a branch or a
//! conditional move on the secret. Elsewhere it falls back to
//! [`core::hint::black_box`], which std documents as best-effort and which
//! costs a memory round-trip (on the safegcd divstep chain that nearly
//! doubles the inversion time). Every mask built from a secret bit goes
//! through [`mask_from_bit`] or [`opaque`], except in the `const fn`s of
//! `bignum::montgomery`, which cannot call them and use `black_box` on every
//! target. A `brokkr.toml` text rule keeps the `asm!` barrier from being
//! re-spelled outside this module.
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

/// The all-ones / all-zero `u64` mask for the low bit of `bit`, behind
/// [`opaque`].
#[inline(always)]
pub(crate) fn mask_from_bit(bit: u64) -> u64 {
    #[cfg(test)]
    MASKS.set(MASKS.get().wrapping_add(1));
    opaque(0u64.wrapping_sub(bit & 1))
}

/// Duplicate the opaque mask into both halves of a field element.
#[inline(always)]
pub(crate) fn mask_from_bit_u128(bit: u128) -> u128 {
    let half = u128::from(mask_from_bit((bit & 1) as u64));
    half | (half << 64)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks() {
        assert_eq!(mask_from_bit(0), 0);
        assert_eq!(mask_from_bit(1), u64::MAX);
        assert_eq!(mask_from_bit(3), u64::MAX);
        assert_eq!(mask_from_bit_u128(u128::MAX - 1), 0);
        assert_eq!(mask_from_bit_u128(u128::MAX), u128::MAX);
        assert_eq!(opaque(0x1234), 0x1234);
    }
}
