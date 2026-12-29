//! Constant-time equality.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use super::{Choice, barrier};

/// Equality testing that runs in time independent of the values compared.
///
/// Slices and arrays of bytes (`u8`) and limbs (`u64`) accumulate differences
/// across the entire input. Slice lengths are public and may differ.
pub trait ConstantTimeEq {
    /// Returns a [`Choice`] that is true iff `self` and `other` are equal.
    fn ct_eq(&self, other: &Self) -> Choice;

    /// Returns a [`Choice`] that is true iff `self` and `other` differ.
    #[inline]
    fn ct_ne(&self, other: &Self) -> Choice {
        !self.ct_eq(other)
    }
}

macro_rules! impl_ct_eq_uint {
    ($($t:ty),+ $(,)?) => {$(
        impl ConstantTimeEq for $t {
            #[inline]
            fn ct_eq(&self, other: &$t) -> Choice {
                // `x` is zero iff the inputs are equal.
                let x = self ^ other;
                // The top bit of `x | -x` is 1 iff `x != 0`; shifting it down
                // yields 1 for "different" and 0 for "equal".
                let differ = (x | x.wrapping_neg()) >> (<$t>::BITS - 1);
                // Flip to the "equal" sense; `Choice::from` applies the barrier.
                Choice::from_low_bit((differ as u8) ^ 1)
            }
        }
    )+};
}

impl_ct_eq_uint!(u8, u16, u32, u64, u128, usize);

macro_rules! impl_ct_eq_int {
    ($($t:ty => $u:ty),+ $(,)?) => {$(
        impl ConstantTimeEq for $t {
            #[inline]
            fn ct_eq(&self, other: &$t) -> Choice {
                // Equality of signed values is bit-pattern equality.
                (*self as $u).ct_eq(&(*other as $u))
            }
        }
    )+};
}

impl_ct_eq_int!(i8 => u8, i16 => u16, i32 => u32, i64 => u64, i128 => u128, isize => usize);

impl ConstantTimeEq for bool {
    #[inline]
    fn ct_eq(&self, other: &bool) -> Choice {
        (*self as u8).ct_eq(&(*other as u8))
    }
}

// Make the entire OR of differences observable before testing for zero.
// Otherwise an optimizer could replace the reduction with a short-circuit
// equality test. Scalar ct_eq then protects the resulting Choice as usual.
// Keep slice implementations specific to bytes and limbs. A blanket loop
// calling each element's ct_eq would pay for a Choice barrier per element
// instead of two barriers total for any pair of equal-length slices.
#[inline]
fn all_equal(diff: u64) -> Choice {
    barrier::opaque(diff).ct_eq(&0)
}

impl ConstantTimeEq for [u8] {
    /// Lengths are public. For equal lengths, compare every word and tail byte.
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        if self.len() != other.len() {
            return Choice::from(0);
        }
        let (a, a_tail) = self.as_chunks::<8>();
        let (b, b_tail) = other.as_chunks::<8>();
        let mut diff = 0;
        for (&x, &y) in a.iter().zip(b) {
            diff |= u64::from_ne_bytes(x) ^ u64::from_ne_bytes(y);
        }
        for (x, y) in a_tail.iter().zip(b_tail) {
            diff |= u64::from(x ^ y);
        }
        all_equal(diff)
    }
}

impl ConstantTimeEq for [u64] {
    /// Lengths are public. For equal lengths, compare every limb.
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        if self.len() != other.len() {
            return Choice::from(0);
        }
        let mut diff = 0;
        for (x, y) in self.iter().zip(other) {
            diff |= x ^ y;
        }
        all_equal(diff)
    }
}

impl<T, const N: usize> ConstantTimeEq for [T; N]
where
    [T]: ConstantTimeEq,
{
    #[inline]
    fn ct_eq(&self, other: &[T; N]) -> Choice {
        self[..].ct_eq(&other[..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eq(c: Choice) -> bool {
        c.into()
    }

    #[test]
    fn u8_exhaustive() {
        for a in 0u8..=u8::MAX {
            for b in 0u8..=u8::MAX {
                assert_eq!(eq(a.ct_eq(&b)), a == b);
                assert_eq!(eq(a.ct_ne(&b)), a != b);
            }
        }
    }

    #[test]
    fn i8_exhaustive() {
        for a in i8::MIN..=i8::MAX {
            for b in i8::MIN..=i8::MAX {
                assert_eq!(eq(a.ct_eq(&b)), a == b);
            }
        }
    }

    #[test]
    fn wide_edges() {
        assert!(eq(0u32.ct_eq(&0)));
        assert!(eq(u32::MAX.ct_eq(&u32::MAX)));
        assert!(!eq(0u32.ct_eq(&1)));
        assert!(!eq(u32::MAX.ct_eq(&(u32::MAX - 1))));

        assert!(eq(u64::MAX.ct_eq(&u64::MAX)));
        assert!(!eq(1u64.ct_eq(&(1u64 << 63))));

        assert!(eq(u128::MAX.ct_eq(&u128::MAX)));
        assert!(!eq(0u128.ct_eq(&(1u128 << 100))));

        assert!(eq(true.ct_eq(&true)));
        assert!(!eq(true.ct_eq(&false)));
    }

    #[test]
    fn slices_and_arrays() {
        let a = [1u8, 2, 3, 4];
        let b = [1u8, 2, 3, 4];
        let c = [1u8, 2, 3, 5];
        assert!(eq(a.ct_eq(&b)));
        assert!(!eq(a.ct_eq(&c)));
        assert!(eq(a[..].ct_eq(&b[..])));
        // Differing lengths compare unequal.
        assert!(!eq(a[..].ct_eq(&a[..3])));
        // Empty slices are equal.
        assert!(eq((&[] as &[u8]).ct_eq(&[])));
    }

    #[test]
    fn byte_words_and_tails() {
        let a: [u8; 65] = core::array::from_fn(|i| i as u8);
        let mut b = [0; 66];
        b[1..].copy_from_slice(&a);
        for len in 0..=a.len() {
            let x = &a[..len];
            let y = &mut b[1..][..len];
            assert!(eq(x.ct_eq(y)));
            for i in 0..len {
                y[i] ^= 0x80;
                assert!(!eq(x.ct_eq(y)), "len {len}, byte {i}");
                y[i] ^= 0x80;
            }
        }
        // Equal differences in the same lane of successive words must survive.
        assert!(!eq([0u8; 16].ct_eq(&[1; 16])));
    }

    #[test]
    fn limb_slices_and_arrays() {
        let a = [0u64; 4];
        assert!(eq(a.ct_eq(&a)));
        assert!(!eq(a[..].ct_eq(&a[..3])));
        for i in 0..a.len() {
            let mut b = a;
            b[i] = 1 << 63;
            assert!(!eq(a.ct_eq(&b)));
        }
        assert!(!eq(a.ct_eq(&[1; 4])));
    }
}
