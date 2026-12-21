//! Multi-block AES and GHASH kernels for x86_64, written once over the vector
//! width and instantiated for three tiers:
//!
//! | tier  | register | blocks / vector | needs                                   |
//! |-------|----------|-----------------|-----------------------------------------|
//! | `Xmm` | 128-bit  | 1               | AES-NI, PCLMULQDQ, SSSE3                |
//! | `Ymm` | 256-bit  | 2               | + AVX2, VAES, VPCLMULQDQ (YMM OS state) |
//! | `Zmm` | 512-bit  | 4               | + AVX-512F/BW (opmask/ZMM OS state)     |
//!
//! The kernels (ECB, CBC, GHASH and the
//! stitched AES-CTR + GHASH loop of GCM) are generic `#[inline(always)]`
//! functions over the [`Lanes`] trait, whose methods are thin wrappers around
//! one intrinsic each. They carry no `#[target_feature]` themselves: each tier
//! has a set of `#[target_feature]` entry points (the [`for_each_tier`] macro)
//! into which the whole generic body inlines, so the intrinsics are emitted
//! with that tier's encoding. The callers pick the entry point from
//! [`tier`], which reports only what [`crate::cpu`] confirmed (including the
//! OS-enabled register state), so the `#[target_feature]` contract holds.
//!
//! Every kernel keeps eight vectors in flight (8, 16 or 32 blocks): enough
//! independent AES chains to cover the round latency on every core that has
//! the instructions. Shorter remainders go through four-, two- and
//! one-vector groups, and what is left below one vector through the 128-bit
//! forms.
//!
//! Everything here is constant-time: AES rounds and carry-less multiplies
//! are data-independent instructions, the counter arithmetic is branch-free
//! and the only branches are on public
//! lengths.
#![allow(unsafe_code)]
#![allow(unused_unsafe)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use core::arch::x86_64::*;

/// The widest kernel tier this CPU can run (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Tier {
    Xmm = 1,
    Ymm = 2,
    Zmm = 3,
}

/// Probes the hardware (cached in [`crate::cpu`]).
#[inline]
fn detect() -> Option<Tier> {
    use crate::cpu;
    if !(cpu::sse2() && cpu::ssse3() && cpu::aes() && cpu::pclmulqdq()) {
        return None;
    }
    if !(cpu::avx2() && cpu::vaes() && cpu::vpclmulqdq()) {
        return Some(Tier::Xmm);
    }
    if !(cpu::avx512f() && cpu::avx512bw()) {
        return Some(Tier::Ymm);
    }
    Some(Tier::Zmm)
}

/// The kernel tier to use, `None` when even the 128-bit kernels cannot run
/// (no AES-NI/PCLMULQDQ/SSSE3, or a test selected the
/// portable path). In unit tests, capped by [`test_cap::with`].
#[inline]
pub(super) fn tier() -> Option<Tier> {
    let t = detect();
    #[cfg(test)]
    let t = test_cap::apply(t);
    t
}

/// Test hook: runs a closure with the kernel tier capped, so the differential
/// tests reach every tier the host supports (and the portable fallback) in a
/// single run. Thread-local, so parallel tests do not interfere.
///
/// This is the crate's one dispatch cap: AES-ECB/CBC, GHASH and GCM all
/// dispatch through [`tier`], so they share it. The other accelerated
/// backends (SHA, Keccak, ChaCha20, Poly1305, the curve ladders) are tested
/// by calling each kernel directly against its reference, which needs no
/// cap; every one reports its coverage through `crate::cpu::report_kernel`.
#[cfg(test)]
pub(super) mod test_cap {
    use super::Tier;
    use core::cell::Cell;

    std::thread_local! {
        static CAP: Cell<u8> = const { Cell::new(u8::MAX) };
    }

    pub(super) fn apply(t: Option<Tier>) -> Option<Tier> {
        let cap = CAP.with(Cell::get);
        match t? {
            _ if cap == 0 => None,
            t if t as u8 <= cap => Some(t),
            _ if cap == 1 => Some(Tier::Xmm),
            _ => Some(Tier::Ymm),
        }
    }

    /// Runs `f` with the tier capped at `cap` (`None`: no wide kernels).
    pub(in crate::cipher) fn with<R>(cap: Option<Tier>, f: impl FnOnce() -> R) -> R {
        struct Restore(u8);
        impl Drop for Restore {
            fn drop(&mut self) {
                CAP.with(|c| c.set(self.0));
            }
        }
        let _restore = Restore(CAP.with(Cell::get));
        CAP.with(|c| c.set(cap.map_or(0, |t| t as u8)));
        f()
    }

    pub(in crate::cipher) fn fill(seed: u64, out: &mut [u8]) {
        let mut x = seed | 1;
        for b in out.iter_mut() {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            *b = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }

    /// Every cap worth testing on this host: the portable path plus each
    /// tier up to the detected one. Logs which tiers run, so a log shows
    /// whether the wide kernels were actually exercised.
    pub(in crate::cipher) fn caps(what: &str) -> std::vec::Vec<Option<Tier>> {
        let top = super::detect();
        let mut v = std::vec![None];
        for t in [Tier::Xmm, Tier::Ymm, Tier::Zmm] {
            let ran = top.is_some_and(|top| t <= top);
            if crate::cpu::report_kernel(what, &format_args!("{t:?} tier vs portable"), ran) {
                v.push(Some(t));
            }
        }
        v
    }
}

// --- The vector abstraction ---------------------------------------------------

/// A vector of `L` AES blocks (one per 128-bit lane). Each method is one
/// intrinsic (or a short fixed sequence); the tier's entry point supplies
/// the target features.
pub(super) trait Lanes: Copy {
    /// Blocks per vector.
    const L: usize;
    unsafe fn zero() -> Self;
    /// Unaligned load of `16 * L` bytes.
    unsafe fn load(p: *const u8) -> Self;
    /// Unaligned store of `16 * L` bytes.
    unsafe fn store(self, p: *mut u8);
    /// `b` in every lane.
    unsafe fn splat(b: __m128i) -> Self;
    /// `b` in lane 0, zero elsewhere.
    unsafe fn lane0(b: __m128i) -> Self;
    /// Lane 0.
    unsafe fn first(self) -> __m128i;
    /// XOR of all lanes.
    unsafe fn fold(self) -> __m128i;
    /// `[prev, cur₀, ..., cur_{L-2}]`: the vector one block behind `cur`.
    unsafe fn shift_in(prev: __m128i, cur: Self) -> Self;
    unsafe fn xor(self, o: Self) -> Self;
    unsafe fn add32(self, o: Self) -> Self;
    /// Byte reversal within each 128-bit lane.
    unsafe fn bswap(self) -> Self;
    /// Swaps the two 64-bit halves of each lane.
    unsafe fn swap64(self) -> Self;
    unsafe fn enc(self, k: Self) -> Self;
    unsafe fn enc_last(self, k: Self) -> Self;
    unsafe fn dec(self, k: Self) -> Self;
    unsafe fn dec_last(self, k: Self) -> Self;
    /// Carry-less product of the low halves of each lane.
    unsafe fn clmul00(self, o: Self) -> Self;
    /// Carry-less product of the high halves of each lane.
    unsafe fn clmul11(self, o: Self) -> Self;
}

/// The byte-reversal shuffle control (one 128-bit lane).
#[inline(always)]
unsafe fn rev_mask() -> __m128i {
    unsafe { _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15) }
}

#[derive(Clone, Copy)]
pub(super) struct Xmm(pub(super) __m128i);

impl Lanes for Xmm {
    const L: usize = 1;
    #[inline(always)]
    unsafe fn zero() -> Self {
        unsafe { Xmm(_mm_setzero_si128()) }
    }
    #[inline(always)]
    unsafe fn load(p: *const u8) -> Self {
        unsafe { Xmm(_mm_loadu_si128(p as *const __m128i)) }
    }
    #[inline(always)]
    unsafe fn store(self, p: *mut u8) {
        unsafe { _mm_storeu_si128(p as *mut __m128i, self.0) }
    }
    #[inline(always)]
    unsafe fn splat(b: __m128i) -> Self {
        Xmm(b)
    }
    #[inline(always)]
    unsafe fn lane0(b: __m128i) -> Self {
        Xmm(b)
    }
    #[inline(always)]
    unsafe fn first(self) -> __m128i {
        self.0
    }
    #[inline(always)]
    unsafe fn fold(self) -> __m128i {
        self.0
    }
    #[inline(always)]
    unsafe fn shift_in(prev: __m128i, _cur: Self) -> Self {
        Xmm(prev)
    }
    #[inline(always)]
    unsafe fn xor(self, o: Self) -> Self {
        unsafe { Xmm(_mm_xor_si128(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn add32(self, o: Self) -> Self {
        unsafe { Xmm(_mm_add_epi32(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn bswap(self) -> Self {
        unsafe { Xmm(_mm_shuffle_epi8(self.0, rev_mask())) }
    }
    #[inline(always)]
    unsafe fn swap64(self) -> Self {
        unsafe { Xmm(_mm_shuffle_epi32::<0x4e>(self.0)) }
    }
    #[inline(always)]
    unsafe fn enc(self, k: Self) -> Self {
        unsafe { Xmm(_mm_aesenc_si128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn enc_last(self, k: Self) -> Self {
        unsafe { Xmm(_mm_aesenclast_si128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn dec(self, k: Self) -> Self {
        unsafe { Xmm(_mm_aesdec_si128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn dec_last(self, k: Self) -> Self {
        unsafe { Xmm(_mm_aesdeclast_si128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn clmul00(self, o: Self) -> Self {
        unsafe { Xmm(_mm_clmulepi64_si128::<0x00>(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn clmul11(self, o: Self) -> Self {
        unsafe { Xmm(_mm_clmulepi64_si128::<0x11>(self.0, o.0)) }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Ymm(__m256i);

impl Lanes for Ymm {
    const L: usize = 2;
    #[inline(always)]
    unsafe fn zero() -> Self {
        unsafe { Ymm(_mm256_setzero_si256()) }
    }
    #[inline(always)]
    unsafe fn load(p: *const u8) -> Self {
        unsafe { Ymm(_mm256_loadu_si256(p as *const __m256i)) }
    }
    #[inline(always)]
    unsafe fn store(self, p: *mut u8) {
        unsafe { _mm256_storeu_si256(p as *mut __m256i, self.0) }
    }
    #[inline(always)]
    unsafe fn splat(b: __m128i) -> Self {
        unsafe { Ymm(_mm256_broadcastsi128_si256(b)) }
    }
    #[inline(always)]
    unsafe fn lane0(b: __m128i) -> Self {
        unsafe { Ymm(_mm256_zextsi128_si256(b)) }
    }
    #[inline(always)]
    unsafe fn first(self) -> __m128i {
        unsafe { _mm256_castsi256_si128(self.0) }
    }
    #[inline(always)]
    unsafe fn fold(self) -> __m128i {
        unsafe {
            _mm_xor_si128(
                _mm256_castsi256_si128(self.0),
                _mm256_extracti128_si256::<1>(self.0),
            )
        }
    }
    #[inline(always)]
    unsafe fn shift_in(prev: __m128i, cur: Self) -> Self {
        // Low lane from `prev`, high lane from `cur`'s low lane.
        unsafe {
            Ymm(_mm256_permute2x128_si256::<0x20>(
                _mm256_castsi128_si256(prev),
                cur.0,
            ))
        }
    }
    #[inline(always)]
    unsafe fn xor(self, o: Self) -> Self {
        unsafe { Ymm(_mm256_xor_si256(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn add32(self, o: Self) -> Self {
        unsafe { Ymm(_mm256_add_epi32(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn bswap(self) -> Self {
        unsafe {
            Ymm(_mm256_shuffle_epi8(
                self.0,
                _mm256_broadcastsi128_si256(rev_mask()),
            ))
        }
    }
    #[inline(always)]
    unsafe fn swap64(self) -> Self {
        unsafe { Ymm(_mm256_shuffle_epi32::<0x4e>(self.0)) }
    }
    #[inline(always)]
    unsafe fn enc(self, k: Self) -> Self {
        unsafe { Ymm(_mm256_aesenc_epi128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn enc_last(self, k: Self) -> Self {
        unsafe { Ymm(_mm256_aesenclast_epi128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn dec(self, k: Self) -> Self {
        unsafe { Ymm(_mm256_aesdec_epi128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn dec_last(self, k: Self) -> Self {
        unsafe { Ymm(_mm256_aesdeclast_epi128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn clmul00(self, o: Self) -> Self {
        unsafe { Ymm(_mm256_clmulepi64_epi128::<0x00>(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn clmul11(self, o: Self) -> Self {
        unsafe { Ymm(_mm256_clmulepi64_epi128::<0x11>(self.0, o.0)) }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Zmm(__m512i);

impl Lanes for Zmm {
    const L: usize = 4;
    #[inline(always)]
    unsafe fn zero() -> Self {
        unsafe { Zmm(_mm512_setzero_si512()) }
    }
    #[inline(always)]
    unsafe fn load(p: *const u8) -> Self {
        unsafe { Zmm(_mm512_loadu_si512(p as *const _)) }
    }
    #[inline(always)]
    unsafe fn store(self, p: *mut u8) {
        unsafe { _mm512_storeu_si512(p as *mut _, self.0) }
    }
    #[inline(always)]
    unsafe fn splat(b: __m128i) -> Self {
        unsafe { Zmm(_mm512_broadcast_i32x4(b)) }
    }
    #[inline(always)]
    unsafe fn lane0(b: __m128i) -> Self {
        unsafe { Zmm(_mm512_zextsi128_si512(b)) }
    }
    #[inline(always)]
    unsafe fn first(self) -> __m128i {
        unsafe { _mm512_castsi512_si128(self.0) }
    }
    #[inline(always)]
    unsafe fn fold(self) -> __m128i {
        unsafe {
            let y = _mm256_xor_si256(
                _mm512_castsi512_si256(self.0),
                _mm512_extracti64x4_epi64::<1>(self.0),
            );
            _mm_xor_si128(_mm256_castsi256_si128(y), _mm256_extracti128_si256::<1>(y))
        }
    }
    #[inline(always)]
    unsafe fn shift_in(prev: __m128i, cur: Self) -> Self {
        // (cur : splat(prev)) >> 6 qwords = [prev, cur₀, cur₁, cur₂].
        unsafe {
            Zmm(_mm512_alignr_epi64::<6>(
                cur.0,
                _mm512_broadcast_i32x4(prev),
            ))
        }
    }
    #[inline(always)]
    unsafe fn xor(self, o: Self) -> Self {
        unsafe { Zmm(_mm512_xor_si512(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn add32(self, o: Self) -> Self {
        unsafe { Zmm(_mm512_add_epi32(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn bswap(self) -> Self {
        unsafe {
            Zmm(_mm512_shuffle_epi8(
                self.0,
                _mm512_broadcast_i32x4(rev_mask()),
            ))
        }
    }
    #[inline(always)]
    unsafe fn swap64(self) -> Self {
        unsafe { Zmm(_mm512_shuffle_epi32::<0x4e>(self.0)) }
    }
    #[inline(always)]
    unsafe fn enc(self, k: Self) -> Self {
        unsafe { Zmm(_mm512_aesenc_epi128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn enc_last(self, k: Self) -> Self {
        unsafe { Zmm(_mm512_aesenclast_epi128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn dec(self, k: Self) -> Self {
        unsafe { Zmm(_mm512_aesdec_epi128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn dec_last(self, k: Self) -> Self {
        unsafe { Zmm(_mm512_aesdeclast_epi128(self.0, k.0)) }
    }
    #[inline(always)]
    unsafe fn clmul00(self, o: Self) -> Self {
        unsafe { Zmm(_mm512_clmulepi64_epi128::<0x00>(self.0, o.0)) }
    }
    #[inline(always)]
    unsafe fn clmul11(self, o: Self) -> Self {
        unsafe { Zmm(_mm512_clmulepi64_epi128::<0x11>(self.0, o.0)) }
    }
}

// --- Shared helpers -----------------------------------------------------------

/// Vectors in flight per group.
pub(super) const G: usize = 8;

/// Best-effort wipe of vector temporaries (volatile stores plus a compiler
/// fence, the contract of [`crate::zeroize::Zeroize`], which cannot take a
/// vendor vector type): round keys, keystream and hash-key powers in the
/// register spill slots.
#[inline(always)]
pub(super) unsafe fn wipe<V: Lanes>(v: &mut [V]) {
    for x in v.iter_mut() {
        // SAFETY: `x` is a live exclusive reference.
        unsafe { core::ptr::write_volatile(x, V::zero()) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

macro_rules! for_each_tier {
    ($entries:ident) => {
        $entries!(xmm, Xmm, "aes,pclmulqdq,sse2,ssse3");
        $entries!(
            ymm,
            Ymm,
            "aes,pclmulqdq,sse2,ssse3,avx,avx2,vaes,vpclmulqdq"
        );
        $entries!(
            zmm,
            Zmm,
            "aes,pclmulqdq,sse2,ssse3,avx,avx2,avx512f,avx512bw,vaes,vpclmulqdq"
        );
    };
}
pub(super) use for_each_tier;

#[test]
fn cpu_profile_tier() {
    match crate::cpu::test_profile() {
        crate::cpu::TestProfile::Portable => assert!(tier().is_none()),
        crate::cpu::TestProfile::SandyBridge
            if std::is_x86_feature_detected!("aes")
                && std::is_x86_feature_detected!("pclmulqdq")
                && std::is_x86_feature_detected!("ssse3") =>
        {
            assert!(matches!(tier(), Some(Tier::Xmm)));
        }
        _ => {}
    }
}
