//! Overwriting memory with zeros in a way that the compiler cannot leave out, even where nothing
//! reads the memory again. This is the one place in the family for that, but for the
//! vector registers of `straumr-crypto`. Every function here is safe to call.
//!
//! One value is overwritten by a volatile store. A range is filled with the `memset` of the
//! platform, and then an empty block of assembly is given its address and length. The compiler has
//! to take that block for one that reads the range, so the zeros must be there by then. Volatile
//! stores would do for a range too, but they are never merged, and by words they made the sending of
//! large WebSocket messages almost three times as slow. They are what is left where there is no such block.
//!
//! What was copied elsewhere before, by a move, a growing `Vec`, the compiler or the system, is
//! not reached. Reserve enough capacity before putting secrets into a growable buffer.
//!
//! [`Zeroize`] overwrites a value, leaving it valid for reuse or drop. [`Zeroizing`] calls it
//! on drop. [`ZeroizeOnDrop`] marks types that already wipe their own secrets when dropped.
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

#[doc(hidden)]
/// A primitive, for which zero bytes are a value and its default.
pub trait Plain: Copy + sealed::Sealed {}

macro_rules! plain {
    ($($t:ty),+ $(,)?) => {$(
        impl sealed::Sealed for $t {}
        impl Plain for $t {}
    )+};
}

/// Applies a callback macro to the primitive types supported by [`crate::wipe::slice`].
macro_rules! for_each_wipe_primitive {
    ($callback:ident) => {
        $callback!(
            u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, bool, char, f32, f64
        );
    };
}

for_each_wipe_primitive!(plain);

mod zeroize;
pub use zeroize::{DefaultIsZeroes, Zeroize, ZeroizeOnDrop, Zeroizing};

#[doc(hidden)]
/// Puts `value` into `dst`.
#[inline]
pub fn store<T: Copy>(dst: &mut T, value: T) {
    // SAFETY: `dst` is an exclusive reference to a live and aligned `T`. As `T` is `Copy`,
    // no destructor of the old value is passed over.
    unsafe { write_volatile(dst, value) };
    fence();
}

#[doc(hidden)]
/// Overwrites every element with zeros.
#[inline]
pub fn slice<T: Plain>(slice: &mut [T]) {
    // SAFETY: only this module implements `Plain`, for primitives: integers, `bool`, `char` and
    // floats, for all of which zero bytes are a valid value.
    unsafe { zero_bytes_of(slice) };
}

#[doc(hidden)]
/// Overwrites memory that may never have been written. Nothing is read from it.
#[inline]
pub fn spare<T>(slice: &mut [MaybeUninit<T>]) {
    // SAFETY: `MaybeUninit` takes any bytes, and it drops nothing.
    unsafe { zero_bytes_of(slice) };
}

#[doc(hidden)]
/// Overwrites the whole allocation and empties the string. It keeps its capacity.
#[inline]
pub fn string(text: &mut String) {
    // SAFETY: the vector is empty when the borrow ends, which is valid UTF-8.
    let bytes = unsafe { text.as_mut_vec() };
    bytes.clear();
    // Emptied first, so that all of the allocation is spare and is written once.
    spare(bytes.spare_capacity_mut());
}

#[doc(hidden)]
/// Overwrites the text with as many NUL characters as it has bytes.
#[inline]
pub fn text(text: &mut str) {
    // SAFETY: zero bytes are valid UTF-8.
    slice(unsafe { text.as_bytes_mut() });
}

/// Zeros over every byte.
///
/// # Safety
///
/// Zero bytes must be a valid value of `T`, and the values that they replace need no drop.
#[inline]
unsafe fn zero_bytes_of<T>(slice: &mut [T]) {
    let len = size_of_val(slice);
    let ptr = slice.as_mut_ptr().cast::<u8>();
    if len == 0 {
        return;
    }
    // SAFETY: `slice` is an exclusive borrow of `len` bytes from `ptr`, and the caller allows
    // zeros in them.
    unsafe {
        #[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri)))]
        fill(ptr, len);
        #[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri))))]
        volatile_words(ptr, len);
    }
    fence();
}

/// A plain fill, and then assembly that may read all of it.
///
/// # Safety
///
/// `ptr` must be valid for writes of `len` bytes.
#[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri)))]
#[inline]
unsafe fn fill(ptr: *mut u8, len: usize) {
    // SAFETY: the caller vouches for the range. The template is a comment and executes nothing.
    // As neither `pure` nor `nomem` is said, the compiler may not drop the block, and has to
    // assume that it reads what `ptr` leads to.
    unsafe {
        ptr.write_bytes(0, len);
        core::arch::asm!(
            "/* {0} {1} */",
            in(reg) ptr,
            in(reg) len,
            options(readonly, nostack, preserves_flags)
        );
    }
}

/// Volatile stores, a machine word at a time where the alignment allows it. One is never merged
/// with another, so going by bytes would take one for each of them.
///
/// # Safety
///
/// `ptr` must be valid for writes of `len` bytes.
#[cfg(any(test, miri, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
unsafe fn volatile_words(ptr: *mut u8, len: usize) {
    const W: usize = size_of::<usize>();

    let mut i = 0usize;

    // Single bytes until the cursor is aligned.
    let misalign = ptr.addr() % W;
    if misalign != 0 {
        let head = (W - misalign).min(len);
        while i < head {
            // SAFETY: `i < len`, and the caller vouches for `len` bytes from `ptr`.
            unsafe { write_volatile(ptr.add(i), 0u8) };
            i += 1;
        }
    }
    while i + W <= len {
        // SAFETY: the whole word is within the range, and the cursor is aligned by now.
        unsafe { write_volatile(ptr.add(i).cast::<usize>(), 0usize) };
        i += W;
    }
    while i < len {
        // SAFETY: as for the first bytes.
        unsafe { write_volatile(ptr.add(i), 0u8) };
        i += 1;
    }
}

#[doc(hidden)]
/// Bytes that can hold application secrets. Only slices are exposed for mutation:
/// growing a Vec directly can release the old allocation before we can erase it.
#[derive(Default)]
pub struct Bytes(Vec<u8>);

impl From<Vec<u8>> for Bytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl std::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for Bytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        self.0.clear();
        spare(self.0.spare_capacity_mut());
    }
}

impl Bytes {
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        let needed = self
            .len()
            .checked_add(bytes.len())
            .expect("buffer too long");
        if needed > self.0.capacity() {
            let mut next = Vec::with_capacity(needed.max(self.0.capacity().saturating_mul(2)));
            next.extend_from_slice(self);
            *self = Self(next);
        }
        self.0.extend_from_slice(bytes);
    }

    /// Erase the duplicate tail left by moving unread bytes to the front.
    pub fn consume(&mut self, count: usize) {
        if count == self.len() {
            *self = Self::default();
        } else if count != 0 {
            self.0.copy_within(count.., 0);
            let keep = self.len() - count;
            slice(&mut self.0[keep..]);
            self.0.truncate(keep);
        }
    }

    /// Give ownership to the caller, who takes responsibility for erasure.
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    /// Exchange storage with an empty destination. Otherwise copy and erase
    /// the source, preserving its allocation for reuse.
    pub fn drain_into(&mut self, out: &mut Vec<u8>) -> usize {
        let count = self.len();
        if out.is_empty() {
            std::mem::swap(&mut self.0, out);
        } else {
            let mut destination = Self(std::mem::take(out));
            destination.extend_from_slice(self);
            *out = destination.into_vec();
            slice(self);
            self.0.clear();
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The way of the platforms without the other, which the tests below go by.
    #[test]
    fn volatile_words_wipe_exactly_the_range() {
        for start in 0..16usize {
            for len in 0..40usize {
                let mut buf = [0xA5u8; 72];
                let range = &mut buf[8 + start..8 + start + len];
                // SAFETY: the range is borrowed exclusively.
                unsafe { volatile_words(range.as_mut_ptr(), len) };
                let wiped = 8 + start..8 + start + len;
                for (i, &b) in buf.iter().enumerate() {
                    let expected = if wiped.contains(&i) { 0 } else { 0xA5 };
                    assert_eq!(b, expected, "{start} {len} {i}");
                }
            }
        }
    }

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

    #[test]
    fn secret_bytes_preserve_the_suffix_and_erase_copied_storage() {
        let mut bytes = Bytes::from(b"first second".to_vec());
        bytes.consume(6);
        assert_eq!(&*bytes, b"second");
        let mut out = b"prefix".to_vec();
        assert_eq!(bytes.drain_into(&mut out), 6);
        assert_eq!(out, b"prefixsecond");
        assert!(bytes.is_empty());
        let room = bytes.0.capacity();
        // SAFETY: consume erased the tail and drain_into erased the rest.
        unsafe { bytes.0.set_len(12) };
        assert_eq!(&*bytes, &[0; 12]);
        bytes.extend_from_slice(&vec![1; room + 1]);
        let at = bytes.as_ptr();
        out.clear();
        assert_eq!(bytes.drain_into(&mut out), 13 + room);
        assert_eq!(at, out.as_ptr());
        assert!(bytes.is_empty());
        bytes.consume(0);
        assert_eq!(bytes.0.capacity(), 0);
    }
}
