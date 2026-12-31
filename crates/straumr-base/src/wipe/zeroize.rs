#![deny(unsafe_code)]
use crate::wipe;

/// Types whose contents can be overwritten with zeros.
///
/// The compiler cannot leave the overwriting out. Copies that it or
/// the system made elsewhere, in registers, by a move or in swap, are not reached.
/// Implementations must leave the value in a valid state (an
/// all-zero one for plain data; an empty one for containers such as `Vec`), so
/// that a zeroized value can still be dropped or reused normally.
pub trait Zeroize {
    /// Overwrites `self` with zeros, which the compiler cannot elide.
    fn zeroize(&mut self);

    /// Slice dispatch stays on the element trait so downstream types can
    /// implement `Zeroize` directly. A private supertrait would seal it.
    /// An override controls only slices of the implementor's own type.
    /// Plain data uses one fence per slice through `DefaultIsZeroes`.
    #[doc(hidden)]
    #[inline]
    fn zeroize_slice(slice: &mut [Self])
    where
        Self: Sized,
    {
        for z in slice.iter_mut() {
            z.zeroize();
        }
    }

    /// Whether a container may drop a value without a call of `zeroize`, if it then overwrites
    /// all the memory that the value was in. Not so for anything that owns or refers to other
    /// memory, or whose destructor looks at the secret. To say no is always right.
    #[doc(hidden)]
    #[inline]
    fn is_only_bytes() -> bool
    where
        Self: Sized,
    {
        false
    }
}

/// Marker for types that wipe their secrets when dropped.
///
/// Generic code can require this guarantee. For shared secrets, the last owner
/// wipes the allocation. The limits on copies described above still apply.
/// [`Zeroizing`] implements it.
pub trait ZeroizeOnDrop {}

/// Marker for `Copy` types whose [`Default`] value is the all-zero bit
/// pattern, which is the only thing needed to wipe them.
///
/// Implemented for every primitive integer, `bool`, `char`, `f32` and `f64`.
/// Hidden, for the crates of the family: a `Vec` overwrites the bytes of such values without
/// asking them, so whatever is secret has to be in the bytes themselves. The slice hook lets
/// primitives and fixed-width integers share the blanket implementation while each
/// is wiped as one range of bytes.
#[doc(hidden)]
pub trait DefaultIsZeroes: Copy + Default {
    /// Stores a valid default for each element. The primitives and what is made of
    /// them wipe whole slices of `straumr_base::wipe::Plain` instead.
    #[doc(hidden)]
    #[inline]
    fn zeroize_slice_impl(slice: &mut [Self]) {
        for z in slice.iter_mut() {
            wipe::store(z, Self::default());
        }
    }
}

macro_rules! impl_default_is_zeroes {
    ($($t:ty),+ $(,)?) => {$(
        impl DefaultIsZeroes for $t {
            #[inline]
            fn zeroize_slice_impl(slice: &mut [Self]) {
                wipe::slice(slice);
            }
        }
    )+};
}

for_each_wipe_primitive!(impl_default_is_zeroes);

impl<Z: DefaultIsZeroes> Zeroize for Z {
    #[inline]
    fn zeroize(&mut self) {
        wipe::store(self, Z::default());
    }

    #[inline]
    fn zeroize_slice(slice: &mut [Self]) {
        Z::zeroize_slice_impl(slice);
    }

    #[inline]
    fn is_only_bytes() -> bool {
        true
    }
}

impl<Z: Zeroize, const N: usize> Zeroize for [Z; N] {
    #[inline]
    fn zeroize(&mut self) {
        self.as_mut_slice().zeroize();
    }

    #[inline]
    fn is_only_bytes() -> bool {
        Z::is_only_bytes()
    }
}

impl<Z: Zeroize> Zeroize for [Z] {
    #[inline]
    fn zeroize(&mut self) {
        Z::zeroize_slice(self);
    }
}

impl<Z: Zeroize> Zeroize for Option<Z> {
    /// Wipes the inner value (if any) and sets `self` to `None`.
    #[inline]
    fn zeroize(&mut self) {
        if let Some(z) = self.as_mut() {
            z.zeroize();
        }
        // The inner wipe supplies the barrier. Dropping the wiped value also
        // releases any allocation that it owns.
        *self = None;
    }
}

impl<Z: Zeroize> Zeroize for Vec<Z> {
    /// Wipes every live element that has more to it than its bytes, empties the vector, then
    /// zeroes the **whole capacity** as raw bytes - so elements that were previously popped,
    /// truncated or drained do not survive in the spare capacity.
    ///
    /// The capacity is kept, so the buffer can be reused without reallocating.
    /// This cannot reach copies left behind by earlier reallocations (growing a
    /// `Vec` moves its contents to a fresh buffer and frees the old one
    /// unwiped); reserve the final capacity up front for buffers that will hold
    /// secrets.
    fn zeroize(&mut self) {
        // An element's wipe or destructor may unwind. Always cover the spare
        // capacity, including any slots vacated by clear, without touching
        // elements that are still live.
        struct WipeSpare<'a, T>(&'a mut Vec<T>);

        impl<T> Drop for WipeSpare<'_, T> {
            fn drop(&mut self) {
                wipe::spare(self.0.spare_capacity_mut());
            }
        }

        let guard = WipeSpare(self);
        if !Z::is_only_bytes() || core::mem::needs_drop::<Z>() {
            guard.0.as_mut_slice().zeroize();
        }
        guard.0.clear();
    }
}

impl Zeroize for String {
    /// Wipes the whole capacity of the backing buffer and empties the string.
    #[inline]
    fn zeroize(&mut self) {
        wipe::string(self);
    }
}

// There is deliberately no `impl<Z: Zeroize> Zeroize for Box<Z>`: `Box` is
// `#[fundamental]`, so coherence must assume a downstream crate could implement
// `DefaultIsZeroes for Box<Local>`, which would overlap the blanket impl.
// Callers wipe a `Box<Z>` through `DerefMut` (`(**b).zeroize()`).
impl<Z: Zeroize> Zeroize for Box<[Z]> {
    /// Wipes the boxed slice through the `[Z]` impl, so plain-data element
    /// types are wiped as one range rather than by one
    /// volatile store and fence per element.
    #[inline]
    fn zeroize(&mut self) {
        Zeroize::zeroize(&mut **self);
    }
}

impl Zeroize for Box<str> {
    /// Overwrites every byte with `0` (which is valid UTF-8, so the string
    /// stays well-formed at the same length).
    #[inline]
    fn zeroize(&mut self) {
        wipe::text(self);
    }
}

/// A guard that wipes the wrapped value when dropped.
///
/// `Zeroizing<Z>` dereferences to `Z`, so it can be used wherever the plain
/// value would be, and calls [`Zeroize::zeroize`] on it in `Drop`. Its
/// [`Debug`](core::fmt::Debug) output is always `Zeroizing([REDACTED])` and it
/// deliberately implements no equality trait: compare the contents through
/// a constant-time comparison instead.
///
/// ```
/// use straumr_base::wipe::Zeroizing;
///
/// let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(64));
/// buf.extend_from_slice(b"shared secret");
/// assert_eq!(&buf[..6], b"shared");
/// // dropped here: contents and spare capacity wiped
/// ```
pub struct Zeroizing<Z: Zeroize>(Z);

impl<Z: Zeroize> Zeroizing<Z> {
    /// Wraps `value` so it is wiped on drop.
    #[inline]
    pub const fn new(value: Z) -> Self {
        Zeroizing(value)
    }
}

impl<Z: Zeroize> From<Z> for Zeroizing<Z> {
    #[inline]
    fn from(value: Z) -> Self {
        Zeroizing(value)
    }
}

impl<Z: Zeroize> core::ops::Deref for Zeroizing<Z> {
    type Target = Z;
    #[inline]
    fn deref(&self) -> &Z {
        &self.0
    }
}

impl<Z: Zeroize> core::ops::DerefMut for Zeroizing<Z> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Z {
        &mut self.0
    }
}

impl<Z: Zeroize> AsRef<Z> for Zeroizing<Z> {
    #[inline]
    fn as_ref(&self) -> &Z {
        &self.0
    }
}

impl<Z: Zeroize> AsMut<Z> for Zeroizing<Z> {
    #[inline]
    fn as_mut(&mut self) -> &mut Z {
        &mut self.0
    }
}

impl<Z: Zeroize> Zeroize for Zeroizing<Z> {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<Z: Zeroize> Drop for Zeroizing<Z> {
    #[inline]
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<Z: Zeroize> ZeroizeOnDrop for Zeroizing<Z> {}

impl<Z: Zeroize + Clone> Clone for Zeroizing<Z> {
    #[inline]
    fn clone(&self) -> Self {
        Zeroizing(self.0.clone())
    }
}

impl<Z: Zeroize + Default> Default for Zeroizing<Z> {
    #[inline]
    fn default() -> Self {
        Zeroizing(Z::default())
    }
}

impl<Z: Zeroize> core::fmt::Debug for Zeroizing<Z> {
    /// Always prints `Zeroizing([REDACTED])`, never the contents.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Zeroizing([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn primitives() {
        macro_rules! check {
            ($($t:ty => $v:expr),+ $(,)?) => {$(
                let mut x: $t = $v;
                x.zeroize();
                assert_eq!(x, <$t>::default());
            )+};
        }
        check!(
            u8 => 0xAB, u16 => 0xABCD, u32 => 0xDEAD_BEEF, u64 => u64::MAX,
            u128 => u128::MAX, usize => usize::MAX, i8 => -1, i16 => i16::MIN,
            i32 => -7, i64 => i64::MIN, i128 => -1, isize => isize::MIN,
            bool => true, char => 'x', f32 => 1.5, f64 => -2.25,
        );
    }

    #[test]
    fn arrays_and_slices() {
        let mut a = [0xABu8; 16];
        a.zeroize();
        assert_eq!(a, [0u8; 16]);

        let mut w = [0xDEAD_BEEFu32; 8];
        w.zeroize();
        assert_eq!(w, [0u32; 8]);

        let mut nested = [[0xFFu8; 4]; 3];
        nested.zeroize();
        assert_eq!(nested, [[0u8; 4]; 3]);

        let mut buf = [0x11u64; 5];
        buf[1..4].zeroize();
        assert_eq!(buf, [0x11, 0, 0, 0, 0x11]);

        let mut empty: [u8; 0] = [];
        empty.zeroize();
    }

    #[test]
    fn option_becomes_none() {
        let mut some = Some([0xAAu8; 8]);
        some.zeroize();
        assert!(some.is_none());

        let mut none: Option<u32> = None;
        none.zeroize();
        assert!(none.is_none());
    }

    #[test]
    #[allow(unsafe_code)]
    fn vec_wipes_whole_capacity() {
        let mut v: Vec<u8> = Vec::with_capacity(64);
        let cap = v.capacity();
        v.extend_from_slice(&[0xAA; 48]);
        v.truncate(16); // 32 stale bytes now sit in the spare capacity
        v.zeroize();
        assert!(v.is_empty());
        assert_eq!(v.capacity(), cap);
        // SAFETY: `zeroize` has just written every byte of the capacity.
        unsafe { v.set_len(cap) };
        assert!(v.iter().all(|&b| b == 0));

        let mut words = std::vec![0xDEAD_BEEFu32; 10];
        words.zeroize();
        assert!(words.is_empty());
        words.push(1);
        assert_eq!(words, [1]);

        let mut nested: Vec<[u8; 4]> = std::vec![[0xFF; 4]; 3];
        nested.zeroize();
        assert!(nested.is_empty());

        let mut empty: Vec<u64> = Vec::new();
        empty.zeroize();
        assert_eq!(empty.capacity(), 0);

        struct Zst;
        impl Zeroize for Zst {
            fn zeroize(&mut self) {}
        }
        let mut zst: Vec<Zst> = Vec::with_capacity(5);
        zst.push(Zst);
        zst.zeroize();
        assert!(zst.is_empty());
    }

    #[test]
    #[allow(unsafe_code)]
    fn vec_wipes_spare_capacity_during_unwind() {
        struct Element(u8);

        impl Zeroize for Element {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }

        impl Drop for Element {
            fn drop(&mut self) {
                panic!("element destructor");
            }
        }

        let mut values = Vec::with_capacity(2);
        values.push(Element(1));
        let spare = values.spare_capacity_mut();
        spare.last_mut().unwrap().write(Element(42));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| values.zeroize()));
        assert!(result.is_err());
        let last = values.spare_capacity_mut().last().unwrap();
        // SAFETY: the last slot was initialized above and stayed spare.
        // Both its original byte and a wiped byte are valid for Element.
        assert_eq!(unsafe { last.assume_init_ref() }.0, 0);
    }

    #[test]
    fn string_and_boxes() {
        let mut s = String::from("hunter2");
        let cap = s.capacity();
        s.zeroize();
        assert!(s.is_empty());
        assert_eq!(s.capacity(), cap);
        s.push_str("ok");
        assert_eq!(s, "ok");

        let mut bs: Box<str> = "secret".into();
        bs.zeroize();
        assert_eq!(bs.len(), 6);
        assert!(bs.bytes().all(|b| b == 0));

        let mut b: Box<[u16]> = std::vec![0xFFFF; 7].into_boxed_slice();
        b.zeroize();
        assert_eq!(b.len(), 7);
        assert!(b.iter().all(|&w| w == 0));
    }

    /// A `Zeroize` type that records whether it was wiped.
    struct Spy<'a>(&'a Cell<u32>);

    impl Zeroize for Spy<'_> {
        fn zeroize(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    /// Elements with a wipe of their own get it while they are alive, also within arrays.
    #[test]
    fn a_vector_wipes_elements_that_are_more_than_bytes() {
        assert!(<[[u8; 4]; 3]>::is_only_bytes());
        assert!(!Option::<u8>::is_only_bytes());
        assert!(!Vec::<u8>::is_only_bytes());
        assert!(!<[Zeroizing<u8>; 2]>::is_only_bytes());
        let wipes = Cell::new(0);
        let mut spies = std::vec![[Spy(&wipes), Spy(&wipes)], [Spy(&wipes), Spy(&wipes)]];
        spies.zeroize();
        assert!(spies.is_empty());
        assert_eq!(wipes.get(), 4);
    }

    #[test]
    fn zeroizing_wipes_on_drop() {
        let wipes = Cell::new(0);
        {
            let guard = Zeroizing::new(Spy(&wipes));
            assert_eq!(wipes.get(), 0);
            let _ = &*guard;
        }
        assert_eq!(wipes.get(), 1);

        let guard: Zeroizing<Spy<'_>> = Spy(&wipes).into();
        drop(guard);
        assert_eq!(wipes.get(), 2);
    }

    #[test]
    fn zeroizing_deref_and_explicit_wipe() {
        let mut z = Zeroizing::new([0x55u8; 4]);
        assert_eq!(*z, [0x55; 4]);
        z[0] = 1;
        assert_eq!(z.as_ref()[0], 1);
        z.as_mut()[1] = 2;
        assert_eq!(&z[..2], &[1, 2]);
        z.zeroize();
        assert_eq!(*z, [0u8; 4]);

        let d: Zeroizing<u64> = Zeroizing::default();
        assert_eq!(*d, 0);
        let c = Zeroizing::new(7u8);
        let c2 = c.clone();
        assert_eq!(*c2, 7);
    }

    #[test]
    fn zeroizing_debug_is_redacted() {
        use core::fmt::Write;
        let z = Zeroizing::new([0xAAu8; 4]);
        let mut out = heapless_string::Buf::default();
        write!(out, "{z:?}").unwrap();
        assert_eq!(out.as_str(), "Zeroizing([REDACTED])");
        assert!(!out.as_str().contains("170"));
    }

    /// A tiny fixed-capacity `fmt::Write` sink, so the redaction test checks
    /// the formatted bytes without allocating.
    mod heapless_string {
        #[derive(Default)]
        pub(super) struct Buf {
            bytes: [u8; 32],
            len: usize,
        }

        impl Buf {
            pub(super) fn as_str(&self) -> &str {
                core::str::from_utf8(&self.bytes[..self.len]).unwrap()
            }
        }

        impl core::fmt::Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let end = self.len + s.len();
                if end > self.bytes.len() {
                    return Err(core::fmt::Error);
                }
                self.bytes[self.len..end].copy_from_slice(s.as_bytes());
                self.len = end;
                Ok(())
            }
        }
    }
}
