//! Overwriting memory with zeros by volatile stores, which the compiler cannot leave out even
//! where nothing reads the memory again. This is the one place in the family for that, but for the
//! vector registers of `straumr-crypto`. Every function here is safe to call.
//!
//! What was copied elsewhere before, by a move, a growing `Vec`, the compiler or the system, is
//! not reached.
#![allow(unsafe_code)]

use std::{
    mem::MaybeUninit,
    ptr::write_volatile,
    sync::atomic::{Ordering, compiler_fence},
};

/// Keeps the stores before it from being moved past what follows.
#[inline(always)]
fn fence() {
    compiler_fence(Ordering::SeqCst);
}

mod sealed {
    pub trait Sealed {}
}

/// A primitive, for which zero bytes are a value and its default.
pub trait Plain: Copy + sealed::Sealed {}

macro_rules! plain {
    ($($t:ty),+ $(,)?) => {$(
        impl sealed::Sealed for $t {}
        impl Plain for $t {}
    )+};
}

plain!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, bool, char, f32, f64
);

/// Puts `value` into `dst`.
#[inline]
pub fn store<T: Copy>(dst: &mut T, value: T) {
    // SAFETY: `dst` is an exclusive reference to a live and aligned `T`. As `T` is `Copy`,
    // no destructor of the old value is passed over.
    unsafe { write_volatile(dst, value) };
    fence();
}

/// Overwrites every element with zeros.
#[inline]
pub fn slice<T: Plain>(slice: &mut [T]) {
    // SAFETY: only this module implements `Plain`, for primitives: integers, `bool`, `char` and
    // floats, for all of which zero bytes are a valid value.
    unsafe { zero_bytes_of(slice) };
}

/// Overwrites memory that may never have been written. Nothing is read from it.
#[inline]
pub fn spare<T>(slice: &mut [MaybeUninit<T>]) {
    // SAFETY: `MaybeUninit` takes any bytes, and it drops nothing.
    unsafe { zero_bytes_of(slice) };
}

/// Overwrites the whole allocation and empties the string. It keeps its capacity.
#[inline]
pub fn string(text: &mut String) {
    // SAFETY: the vector is empty when the borrow ends, which is valid UTF-8.
    let bytes = unsafe { text.as_mut_vec() };
    slice(bytes);
    bytes.clear();
    spare(bytes.spare_capacity_mut());
}

/// Overwrites the text with as many NUL characters as it has bytes.
#[inline]
pub fn text(text: &mut str) {
    // SAFETY: zero bytes are valid UTF-8.
    slice(unsafe { text.as_bytes_mut() });
}

/// Zeros over every byte, a machine word at a time where the alignment allows it. A volatile
/// store is never merged with another, so going by bytes would take one for each of them.
///
/// # Safety
///
/// Zero bytes must be a valid value of `T`, and the values that they replace need no drop.
#[inline]
unsafe fn zero_bytes_of<T>(slice: &mut [T]) {
    const W: usize = size_of::<usize>();

    let len = size_of_val(slice);
    let ptr = slice.as_mut_ptr().cast::<u8>();
    let mut i = 0usize;

    // Single bytes until the cursor is aligned. For a `T` that is aligned like a word this is
    // known when it is compiled, and the whole part goes away.
    let misalign = if align_of::<T>() >= W {
        0
    } else {
        ptr.addr() % W
    };
    if misalign != 0 {
        let head = (W - misalign).min(len);
        while i < head {
            // SAFETY: `i < len`, and `slice` is an exclusive borrow of `len` bytes from `ptr`.
            // The caller allows zero bytes.
            unsafe { write_volatile(ptr.add(i), 0u8) };
            i += 1;
        }
    }
    while i + W <= len {
        // SAFETY: the whole word is within the slice, and the cursor is aligned by now.
        unsafe { write_volatile(ptr.add(i).cast::<usize>(), 0usize) };
        i += W;
    }
    while i < len {
        // SAFETY: as for the first bytes.
        unsafe { write_volatile(ptr.add(i), 0u8) };
        i += 1;
    }
    fence();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every start within a word and every length around it: all of the range is wiped, and
    /// nothing on either side of it.
    #[test]
    fn exactly_the_range_is_wiped() {
        const PAD: usize = 8;
        for start in 0..16usize {
            for len in 0..40usize {
                let mut buf = [0xA5u8; PAD + 16 + 40 + PAD];
                let from = PAD + start;
                slice(&mut buf[from..from + len]);
                assert!(buf[from..from + len].iter().all(|&b| b == 0));
                assert!(buf[..from].iter().all(|&b| b == 0xA5), "{start} {len}");
                assert!(buf[from + len..].iter().all(|&b| b == 0xA5));
            }
        }
        // The length in bytes is not always a whole number of words.
        for len in 0..10usize {
            let mut buf = [0xDEAD_BEEFu32; 12];
            slice(&mut buf[1..=len]);
            assert_eq!(buf[0], 0xDEAD_BEEF);
            assert!(buf[1..=len].iter().all(|&w| w == 0));
            assert!(buf[1 + len..].iter().all(|&w| w == 0xDEAD_BEEF));
        }
    }

    #[test]
    fn every_primitive_becomes_its_default() {
        fn check<T: Plain + Default + PartialEq + std::fmt::Debug>(value: T) {
            let mut values = [value; 5];
            slice(&mut values);
            assert_eq!(values, [T::default(); 5]);
            let mut one = value;
            store(&mut one, T::default());
            assert_eq!(one, T::default());
        }
        check(u16::MAX);
        check(u64::MAX);
        check(u128::MAX);
        check(i32::MIN);
        check(true);
        check('x');
        check(-2.25f64);
    }

    #[test]
    fn spare_capacity_is_wiped_too() {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&[0xAAu8; 48]);
        bytes.truncate(16);
        slice(&mut bytes);
        spare(bytes.spare_capacity_mut());
        let capacity = bytes.capacity();
        // SAFETY: every byte of the capacity was written just now.
        unsafe { bytes.set_len(capacity) };
        assert!(bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn text_stays_valid() {
        let mut owned = String::with_capacity(64);
        owned.push_str("a longer secret with an \u{f8}");
        owned.truncate(6);
        let capacity = owned.capacity();
        string(&mut owned);
        assert_eq!((owned.as_str(), owned.capacity()), ("", capacity));
        let mut bytes = owned.into_bytes();
        // SAFETY: every byte of the capacity was written just now.
        unsafe { bytes.set_len(capacity) };
        assert!(bytes.iter().all(|&b| b == 0));

        let mut fixed: Box<str> = "s\u{f8}t".into();
        text(&mut fixed);
        assert_eq!(&*fixed, "\0\0\0\0");
    }
}
