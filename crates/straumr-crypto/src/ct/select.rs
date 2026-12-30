//! Constant-time conditional selection.
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use super::Choice;

/// Types that can be chosen between in constant time, without branching on the
/// deciding [`Choice`].
///
/// # Selection convention
///
/// This trait's [`conditional_select`](Self::conditional_select) returns
/// **`a` when `choice` is true** - the opposite of the `subtle` crate, whose
/// `conditional_select(a, b, choice)` returns `b` when `choice` is true. The
/// two conventions side by side:
///
/// | call | `choice` true | `choice` false |
/// | --- | --- | --- |
/// | `straumr-crypto` [`conditional_select(a, b, c)`](Self::conditional_select) | `a` | `b` |
/// | `subtle` `conditional_select(a, b, c)` | `b` | `a` |
///
/// Code ported from `subtle` swaps the first two arguments.
/// [`conditional_assign`](Self::conditional_assign)
/// and [`conditional_swap`](Self::conditional_swap) mean the same thing in both
/// crates.
pub trait ConditionallySelectable: Copy {
    /// Returns `a` if `choice` is true, otherwise `b`, without a
    /// secret-dependent branch.
    ///
    /// **Note the argument order:** this returns `a` when `choice` is true,
    /// which is the *opposite* of the `subtle` crate.
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self;

    /// Sets `self` to `other` if `choice` is true, otherwise leaves it
    /// unchanged.
    #[inline]
    fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        // Pick `other` when choice is true, keep `self` otherwise.
        *self = Self::conditional_select(other, self, choice);
    }

    /// Swaps `a` and `b` if `choice` is true, otherwise leaves them unchanged.
    #[inline]
    fn conditional_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        let t = *a;
        a.conditional_assign(b, choice);
        b.conditional_assign(&t, choice);
    }
}

/// The all-ones (`choice` true) / all-zero `u64` mask behind a multi-limb
/// select, passed through [`super::barrier`] so LLVM cannot see its 0 / −1
/// range and lower the masked arithmetic back into a branch on the secret.
///
/// One barrier per *selection*: the slice helpers below derive this once
/// and apply it with plain `&` / `^` across every limb, where a per-limb
/// [`u64::conditional_select`] would pay the barrier on each limb (a memory
/// round-trip on targets without the `asm!` form).
#[inline]
pub(crate) fn limb_mask(choice: Choice) -> u64 {
    super::barrier::mask_from_bit(u64::from(choice.unwrap_u8()))
}

/// `out[i] ← a[i]` when `choice` is true, else `b[i]`, with one opaque mask for
/// the whole select.
///
/// # Panics
/// Panics if the three slices have different lengths.
#[inline]
pub(crate) fn select_limbs_into(a: &[u64], b: &[u64], choice: Choice, out: &mut [u64]) {
    assert_eq!(out.len(), a.len());
    assert_eq!(out.len(), b.len());
    let mask = limb_mask(choice);
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        *o = y ^ (mask & (x ^ y));
    }
}

/// `dst[i] ← src[i]` when `choice` is true, else unchanged, with one opaque mask.
///
/// # Panics
/// Panics if the slices have different lengths.
#[inline]
pub(crate) fn assign_limbs(dst: &mut [u64], src: &[u64], choice: Choice) {
    assert_eq!(dst.len(), src.len());
    let mask = limb_mask(choice);
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= mask & (*d ^ s);
    }
}

macro_rules! impl_cond_select_uint {
    ($($t:ty),+ $(,)?) => {$(
        impl ConditionallySelectable for $t {
            #[inline]
            fn conditional_select(a: &$t, b: &$t, choice: Choice) -> $t {
                // `mask` is all-ones when choice is true, all-zeros otherwise;
                // one barrier per scalar select (see `limb_mask` for the
                // slice forms, which share one mask across all limbs).
                #[allow(clippy::cast_possible_truncation, reason = "every bit of the mask is identical")]
                let mask = super::barrier::mask_from_bit_u128(u128::from(choice.unwrap_u8())) as $t;
                // choice => b ^ (a ^ b) = a; !choice => b ^ 0 = b.
                b ^ (mask & (a ^ b))
            }
        }
    )+};
}

impl_cond_select_uint!(u8, u16, u32, u64, u128, usize);

macro_rules! impl_cond_select_int {
    ($($t:ty => $u:ty),+ $(,)?) => {$(
        impl ConditionallySelectable for $t {
            #[inline]
            fn conditional_select(a: &$t, b: &$t, choice: Choice) -> $t {
                <$u>::conditional_select(&(*a as $u), &(*b as $u), choice) as $t
            }
        }
    )+};
}

impl_cond_select_int!(i8 => u8, i16 => u16, i32 => u32, i64 => u64, i128 => u128, isize => usize);

impl<T: ConditionallySelectable, const N: usize> ConditionallySelectable for [T; N] {
    #[inline]
    fn conditional_select(a: &[T; N], b: &[T; N], choice: Choice) -> [T; N] {
        let mut out = *a;
        for i in 0..N {
            out[i] = T::conditional_select(&a[i], &b[i], choice);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Choice {
        Choice::from(1)
    }
    fn f() -> Choice {
        Choice::from(0)
    }

    #[test]
    fn u8_exhaustive() {
        for a in 0u8..=u8::MAX {
            for b in 0u8..=u8::MAX {
                assert_eq!(u8::conditional_select(&a, &b, t()), a);
                assert_eq!(u8::conditional_select(&a, &b, f()), b);
            }
        }
    }

    #[test]
    fn wide_and_signed() {
        assert_eq!(u64::conditional_select(&7, &9, t()), 7);
        assert_eq!(u64::conditional_select(&7, &9, f()), 9);
        assert_eq!(u128::conditional_select(&u128::MAX, &0, t()), u128::MAX);
        assert_eq!(i32::conditional_select(&-5, &5, t()), -5);
        assert_eq!(i32::conditional_select(&-5, &5, f()), 5);
    }

    #[test]
    fn assign_and_swap() {
        let mut x = 10u32;
        x.conditional_assign(&20, f());
        assert_eq!(x, 10);
        x.conditional_assign(&20, t());
        assert_eq!(x, 20);

        let (mut a, mut b) = (1u16, 2u16);
        u16::conditional_swap(&mut a, &mut b, f());
        assert_eq!((a, b), (1, 2));
        u16::conditional_swap(&mut a, &mut b, t());
        assert_eq!((a, b), (2, 1));
    }

    #[test]
    fn swapped_order_all_widths() {
        macro_rules! check {
            ($($t:ty),+ $(,)?) => {$(
                let a: $t = 3;
                let b: $t = 5;
                assert_eq!(<$t>::conditional_select(&b, &a, t()), b);
                assert_eq!(<$t>::conditional_select(&b, &a, f()), a);
                let (lo, hi) = (<$t>::MIN, <$t>::MAX);
                assert_eq!(<$t>::conditional_select(&hi, &lo, t()), hi);
                assert_eq!(<$t>::conditional_select(&hi, &lo, f()), lo);
            )+};
        }
        check!(
            u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize
        );

        let a = [1u8, 2, 3];
        let b = [4u8, 5, 6];
        assert_eq!(<[u8; 3]>::conditional_select(&b, &a, t()), b);
        assert_eq!(<[u8; 3]>::conditional_select(&b, &a, f()), a);
        let a = [u64::MAX; 4];
        let b = [0u64; 4];
        assert_eq!(<[u64; 4]>::conditional_select(&b, &a, t()), b);
        assert_eq!(<[u64; 4]>::conditional_select(&b, &a, f()), a);

        let c = Choice::from(1);
        let d = Choice::from(0);
        assert_eq!(Choice::conditional_select(&d, &c, t()).unwrap_u8(), 0);
        assert_eq!(Choice::conditional_select(&d, &c, f()).unwrap_u8(), 1);
    }

    #[test]
    fn u8_select_exhaustive() {
        for a in 0u8..=u8::MAX {
            for b in 0u8..=u8::MAX {
                assert_eq!(u8::conditional_select(&b, &a, t()), b);
                assert_eq!(u8::conditional_select(&b, &a, f()), a);
            }
        }
    }

    #[test]
    fn slice_helpers() {
        assert_eq!(limb_mask(t()), u64::MAX);
        assert_eq!(limb_mask(f()), 0);
        let a = [1u64, u64::MAX, 3, 0];
        let b = [9u64, 8, u64::MAX, 0];
        let mut out = [0u64; 4];
        select_limbs_into(&a, &b, t(), &mut out);
        assert_eq!(out, a);
        select_limbs_into(&a, &b, f(), &mut out);
        assert_eq!(out, b);
        let mut d = a;
        assign_limbs(&mut d, &b, f());
        assert_eq!(d, a);
        assign_limbs(&mut d, &b, t());
        assert_eq!(d, b);
    }

    #[test]
    fn mismatched_limb_lengths_panic_before_writing() {
        for choice in [t(), f()] {
            for (a_len, b_len, out_len) in [(1, 2, 2), (2, 1, 2), (2, 2, 1)] {
                let mut out = [0; 2];
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    select_limbs_into(
                        &[1; 2][..a_len],
                        &[2; 2][..b_len],
                        choice,
                        &mut out[..out_len],
                    );
                }));
                assert!(result.is_err());
                assert_eq!(out, [0; 2]);
            }
            let mut dst = [0; 2];
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assign_limbs(&mut dst, &[1], choice);
            }));
            assert!(result.is_err());
            assert_eq!(dst, [0; 2]);
        }
    }

    #[test]
    fn arrays() {
        let a = [1u8, 2, 3];
        let b = [4u8, 5, 6];
        assert_eq!(<[u8; 3]>::conditional_select(&a, &b, t()), a);
        assert_eq!(<[u8; 3]>::conditional_select(&a, &b, f()), b);
    }
}
