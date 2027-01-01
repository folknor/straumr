/// A vector register's worth of plain integers, for which every bit pattern
/// is a value. It proves nothing about the CPU.
///
/// # Safety
/// The type has no padding and is valid for every bit pattern.
pub(crate) unsafe trait Vector: Copy {}

#[cfg(target_arch = "x86_64")]
mod vectors {
    use core::arch::x86_64::{__m128i, __m256i, __m512i};
    // SAFETY: vectors of integers.
    unsafe impl super::Vector for __m128i {}
    // SAFETY: as above.
    unsafe impl super::Vector for __m256i {}
    // SAFETY: as above.
    unsafe impl super::Vector for __m512i {}
}
#[cfg(target_arch = "aarch64")]
mod vectors {
    use core::arch::aarch64::{uint8x16_t, uint32x4_t, uint64x2_t};
    // SAFETY: vectors of integers.
    unsafe impl super::Vector for uint8x16_t {}
    // SAFETY: as above.
    unsafe impl super::Vector for uint32x4_t {}
    // SAFETY: as above.
    unsafe impl super::Vector for uint64x2_t {}
}

// The registers of the model that Arm's SHA-512 kernel is tested over.
#[cfg(all(test, not(target_arch = "aarch64")))]
mod modelled_vectors {
    // SAFETY: arrays of integers.
    unsafe impl super::Vector for [u8; 16] {}
    // SAFETY: as above.
    unsafe impl super::Vector for [u64; 2] {}
}

/// An array element of integers: one of them, or an AES block.
///
/// # Safety
/// The type has no padding and is valid for every bit pattern.
pub(crate) unsafe trait Word: Copy {}
// SAFETY: primitive integers.
unsafe impl Word for u8 {}
// SAFETY: as above.
unsafe impl Word for u32 {}
// SAFETY: as above.
unsafe impl Word for u64 {}
// SAFETY: an array of integers.
#[cfg(target_arch = "x86_64")]
unsafe impl Word for [u8; 16] {}

/// Reads the vector at `p`, which needs no alignment.
///
/// # Safety
/// `p` must be valid for reads of `size_of::<V>()` bytes.
#[inline(always)]
unsafe fn load<V: Vector>(p: *const u8) -> V {
    // SAFETY: the caller vouches for the bytes, and any bytes are a `V`.
    unsafe { p.cast::<V>().read_unaligned() }
}

/// Writes `v` to `p`, which needs no alignment.
///
/// # Safety
/// `p` must be valid for writes of `size_of::<V>()` bytes.
#[inline(always)]
unsafe fn store<V: Vector>(p: *mut u8, v: V) {
    // SAFETY: the caller vouches for the bytes.
    unsafe { p.cast::<V>().write_unaligned(v) }
}

/// The vector whose bytes are `words`, in memory order.
#[inline(always)]
pub(crate) fn from_array<V: Vector, T: Word, const N: usize>(words: &[T; N]) -> V {
    const { assert!(size_of::<V>() == size_of::<[T; N]>()) };
    // SAFETY: `words` is exactly as many readable bytes.
    unsafe { load(words.as_ptr().cast()) }
}

/// The bytes of `v` as `words`, in memory order.
#[inline(always)]
pub(crate) fn to_array<V: Vector, T: Word, const N: usize>(words: &mut [T; N], v: V) {
    const { assert!(size_of::<V>() == size_of::<[T; N]>()) };
    // SAFETY: `words` is exactly as many writable bytes.
    unsafe { store(words.as_mut_ptr().cast(), v) }
}

/// `N` vectors that kernels write whole and read back by the word, such as a
/// hash's message schedule. The bounds are checked; in a kernel whose rounds
/// are unrolled the checks fold away.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(32))]
pub(crate) struct WordBuffer<V: Vector, const N: usize>([V; N]);

#[cfg(target_arch = "x86_64")]
impl<V: Vector, const N: usize> WordBuffer<V, N> {
    #[inline(always)]
    pub(crate) fn zeroed() -> Self {
        // SAFETY: all-zero bytes are a value of every `Vector`.
        unsafe { core::mem::zeroed() }
    }

    /// Writes vector `i`.
    #[inline(always)]
    pub(crate) fn put(&mut self, i: usize, v: V) {
        self.0[i] = v;
    }

    /// Reads word `i` of the whole buffer.
    #[inline(always)]
    pub(crate) fn word<T: Word>(&self, i: usize) -> T {
        assert!(i < size_of::<[V; N]>() / size_of::<T>());
        // SAFETY: `i` is in bounds, a vector is aligned for its words, and
        // any bytes are a `Word`.
        unsafe { self.0.as_ptr().cast::<T>().add(i).read() }
    }
}

#[cfg(target_arch = "x86_64")]
impl<V: Vector, const N: usize> Drop for WordBuffer<V, N> {
    #[inline(always)]
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Kernel-owned storage for schedules, powers, accumulators and keystream.
/// The guard covers early exits as well as the normal return. Registers
/// and spill slots chosen by the compiler remain outside this guarantee.
pub(crate) struct Wiped<V: Vector, const N: usize>(pub(crate) [V; N]);

impl<V: Vector, const N: usize> core::ops::Deref for Wiped<V, N> {
    type Target = [V; N];
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<V: Vector, const N: usize> core::ops::DerefMut for Wiped<V, N> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<V: Vector, const N: usize> Drop for Wiped<V, N> {
    #[inline(always)]
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Use the family range wipe even for vendor vectors. This needs no
/// optional instructions, including when called outside a kernel.
#[inline(always)]
pub(crate) fn wipe<V: Vector>(vectors: &mut [V]) {
    #[cfg(test)]
    WIPED.set(WIPED.get().wrapping_add(vectors.len()));
    // SAFETY: Vector promises initialized bytes without padding and permits
    // every bit pattern. The exclusive borrow covers exactly this byte range.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(vectors.as_mut_ptr().cast::<u8>(), size_of_val(vectors))
    };
    straumr_base::wipe::slice(bytes);
}

#[cfg(all(test, not(target_arch = "aarch64")))]
#[test]
fn vector_guards_cover_unwinding() {
    let count = count_wiped(|| {
        let result = std::panic::catch_unwind(|| {
            let _guard = Wiped([[42u8; 16]; 3]);
            panic!("leave the kernel");
        });
        assert!(result.is_err());
    });
    assert_eq!(count, 3);
}

#[cfg(test)]
std::thread_local! {
    static WIPED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Counts the vectors that `f` wipes on this thread. A kernel's result does
/// not show whether it left its copies of the key behind.
#[cfg(test)]
pub(crate) fn count_wiped(f: impl FnOnce()) -> usize {
    let before = WIPED.get();
    f();
    WIPED.get().wrapping_sub(before)
}
