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
//! one intrinsic each. Every operation takes the token of its own tier, so a
//! kernel can run an instruction only by holding the proof for it: the
//! 128-bit remainder of a wider kernel narrows its token with
//! [`WideCpu::xmm`], and nothing widens one. Each tier has an entry point per
//! kernel ([`for_each_tier`]) into which the whole generic body inlines, so
//! the intrinsics are emitted with that tier's encoding.
//!
//! `unsafe` in the generic code is about memory only: the kernels walk their
//! buffers with raw pointers.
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

use crate::cpu::{Vector, WideXmm, WideYmm, WideZmm};
use core::arch::x86_64::{__m128i, __m256i, __m512i};

/// A kernel tier this CPU can run, with the proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tier {
    Xmm(WideXmm),
    Ymm(WideYmm),
    Zmm(WideZmm),
}

impl Tier {
    /// The widest tier, `None` when even the 128-bit kernels cannot run.
    #[inline]
    pub(super) fn get() -> Option<Self> {
        WideZmm::get()
            .map(Tier::Zmm)
            .or_else(|| WideYmm::get().map(Tier::Ymm))
            .or_else(|| WideXmm::get().map(Tier::Xmm))
    }

    /// What every tier can run.
    #[inline]
    pub(super) fn xmm(self) -> WideXmm {
        match self {
            Tier::Xmm(isa) => isa,
            Tier::Ymm(isa) => isa.xmm(),
            Tier::Zmm(isa) => isa.xmm(),
        }
    }

    /// Every tier the host has, narrowest first, for the tests that drive the
    /// kernels directly.
    #[cfg(test)]
    pub(super) fn all(what: &str) -> std::vec::Vec<Self> {
        let tiers = [
            ("Xmm", WideXmm::get().map(Tier::Xmm)),
            ("Ymm", WideYmm::get().map(Tier::Ymm)),
            ("Zmm", WideZmm::get().map(Tier::Zmm)),
        ];
        for (name, tier) in &tiers {
            crate::cpu::report_kernel(
                what,
                &format_args!("{name} tier vs portable"),
                tier.is_some(),
            );
        }
        tiers.into_iter().filter_map(|(_, tier)| tier).collect()
    }
}

/// Deterministic test bytes.
#[cfg(test)]
pub(super) fn fill(seed: u64, out: &mut [u8]) {
    let mut x = seed | 1;
    for b in out.iter_mut() {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *b = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
    }
}

mod sealed {
    pub trait Sealed {}
}

/// The proof one tier's kernels carry.
pub(super) trait WideCpu: Copy + sealed::Sealed {
    /// The proof for the 128-bit forms, which every tier can run.
    fn xmm(self) -> WideXmm;
}
impl sealed::Sealed for WideXmm {}
impl WideCpu for WideXmm {
    #[inline(always)]
    fn xmm(self) -> WideXmm {
        self
    }
}
impl sealed::Sealed for WideYmm {}
impl WideCpu for WideYmm {
    #[inline(always)]
    fn xmm(self) -> WideXmm {
        *self
    }
}
impl sealed::Sealed for WideZmm {}
impl WideCpu for WideZmm {
    #[inline(always)]
    fn xmm(self) -> WideXmm {
        **self
    }
}

// --- The vector abstraction ---------------------------------------------------

/// A vector of `L` AES blocks (one per 128-bit lane). Each method is one
/// intrinsic (or a short fixed sequence) of the tier whose token it takes.
/// Sealed: the kernels' pointer arithmetic rests on the vector being `16 * L`
/// bytes.
pub(super) trait Lanes: Vector + sealed::Sealed {
    /// The proof that these vectors can be used.
    type Cpu: WideCpu;
    /// Blocks per vector.
    const L: usize;
    fn zero(isa: Self::Cpu) -> Self;
    /// Unaligned load of `16 * L` bytes.
    ///
    /// # Safety
    /// `p` must be valid for that read.
    #[inline(always)]
    unsafe fn load(p: *const u8) -> Self {
        // SAFETY: the caller's obligation.
        unsafe { crate::cpu::load::<Self>(p) }
    }
    /// Unaligned store of `16 * L` bytes.
    ///
    /// # Safety
    /// `p` must be valid for that write.
    #[inline(always)]
    unsafe fn store(self, p: *mut u8) {
        // SAFETY: the caller's obligation.
        unsafe { crate::cpu::store::<Self>(p, self) }
    }
    /// `b` in every lane.
    fn splat(isa: Self::Cpu, b: __m128i) -> Self;
    /// `b` in lane 0, zero elsewhere.
    fn lane0(isa: Self::Cpu, b: __m128i) -> Self;
    /// Lane 0.
    fn first(self, isa: Self::Cpu) -> __m128i;
    /// XOR of all lanes.
    fn fold(self, isa: Self::Cpu) -> __m128i;
    /// `[prev, cur₀, ..., cur_{L-2}]`: the vector one block behind `cur`.
    fn shift_in(isa: Self::Cpu, prev: __m128i, cur: Self) -> Self;
    fn xor(self, isa: Self::Cpu, o: Self) -> Self;
    fn add32(self, isa: Self::Cpu, o: Self) -> Self;
    /// Byte reversal within each 128-bit lane.
    fn bswap(self, isa: Self::Cpu) -> Self;
    /// Swaps the two 64-bit halves of each lane.
    fn swap64(self, isa: Self::Cpu) -> Self;
    fn enc(self, isa: Self::Cpu, k: Self) -> Self;
    fn enc_last(self, isa: Self::Cpu, k: Self) -> Self;
    fn dec(self, isa: Self::Cpu, k: Self) -> Self;
    fn dec_last(self, isa: Self::Cpu, k: Self) -> Self;
    /// Carry-less product of the low halves of each lane.
    fn clmul00(self, isa: Self::Cpu, o: Self) -> Self;
    /// Carry-less product of the high halves of each lane.
    fn clmul11(self, isa: Self::Cpu, o: Self) -> Self;
}

/// The byte-reversal shuffle control (one 128-bit lane).
#[inline(always)]
fn rev_mask(isa: WideXmm) -> __m128i {
    isa._mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
}

#[derive(Clone, Copy)]
#[repr(transparent)]
pub(super) struct Xmm(__m128i);

// SAFETY: a transparent wrapper of a vector of integers.
unsafe impl Vector for Xmm {}
impl sealed::Sealed for Xmm {}
impl Lanes for Xmm {
    type Cpu = WideXmm;
    const L: usize = 1;
    #[inline(always)]
    fn zero(isa: Self::Cpu) -> Self {
        Xmm(isa._mm_setzero_si128())
    }
    #[inline(always)]
    fn splat(_: Self::Cpu, b: __m128i) -> Self {
        Xmm(b)
    }
    #[inline(always)]
    fn lane0(_: Self::Cpu, b: __m128i) -> Self {
        Xmm(b)
    }
    #[inline(always)]
    fn first(self, _: Self::Cpu) -> __m128i {
        self.0
    }
    #[inline(always)]
    fn fold(self, _: Self::Cpu) -> __m128i {
        self.0
    }
    #[inline(always)]
    fn shift_in(_: Self::Cpu, prev: __m128i, _cur: Self) -> Self {
        Xmm(prev)
    }
    #[inline(always)]
    fn xor(self, isa: Self::Cpu, o: Self) -> Self {
        Xmm(isa._mm_xor_si128(self.0, o.0))
    }
    #[inline(always)]
    fn add32(self, isa: Self::Cpu, o: Self) -> Self {
        Xmm(isa._mm_add_epi32(self.0, o.0))
    }
    #[inline(always)]
    fn bswap(self, isa: Self::Cpu) -> Self {
        Xmm(isa._mm_shuffle_epi8(self.0, rev_mask(isa.xmm())))
    }
    #[inline(always)]
    fn swap64(self, isa: Self::Cpu) -> Self {
        Xmm(isa._mm_shuffle_epi32::<0x4e>(self.0))
    }
    #[inline(always)]
    fn enc(self, isa: Self::Cpu, k: Self) -> Self {
        Xmm(isa._mm_aesenc_si128(self.0, k.0))
    }
    #[inline(always)]
    fn enc_last(self, isa: Self::Cpu, k: Self) -> Self {
        Xmm(isa._mm_aesenclast_si128(self.0, k.0))
    }
    #[inline(always)]
    fn dec(self, isa: Self::Cpu, k: Self) -> Self {
        Xmm(isa._mm_aesdec_si128(self.0, k.0))
    }
    #[inline(always)]
    fn dec_last(self, isa: Self::Cpu, k: Self) -> Self {
        Xmm(isa._mm_aesdeclast_si128(self.0, k.0))
    }
    #[inline(always)]
    fn clmul00(self, isa: Self::Cpu, o: Self) -> Self {
        Xmm(isa._mm_clmulepi64_si128::<0x00>(self.0, o.0))
    }
    #[inline(always)]
    fn clmul11(self, isa: Self::Cpu, o: Self) -> Self {
        Xmm(isa._mm_clmulepi64_si128::<0x11>(self.0, o.0))
    }
}

#[derive(Clone, Copy)]
#[repr(transparent)]
pub(super) struct Ymm(__m256i);

// SAFETY: a transparent wrapper of a vector of integers.
unsafe impl Vector for Ymm {}
impl sealed::Sealed for Ymm {}
impl Lanes for Ymm {
    type Cpu = WideYmm;
    const L: usize = 2;
    #[inline(always)]
    fn zero(isa: Self::Cpu) -> Self {
        Ymm(isa._mm256_setzero_si256())
    }
    #[inline(always)]
    fn splat(isa: Self::Cpu, b: __m128i) -> Self {
        Ymm(isa._mm256_broadcastsi128_si256(b))
    }
    #[inline(always)]
    fn lane0(isa: Self::Cpu, b: __m128i) -> Self {
        Ymm(isa._mm256_zextsi128_si256(b))
    }
    #[inline(always)]
    fn first(self, isa: Self::Cpu) -> __m128i {
        isa._mm256_castsi256_si128(self.0)
    }
    #[inline(always)]
    fn fold(self, isa: Self::Cpu) -> __m128i {
        isa._mm_xor_si128(
            isa._mm256_castsi256_si128(self.0),
            isa._mm256_extracti128_si256::<1>(self.0),
        )
    }
    #[inline(always)]
    fn shift_in(isa: Self::Cpu, prev: __m128i, cur: Self) -> Self {
        // Low lane from `prev`, high lane from `cur`'s low lane.
        Ymm(isa._mm256_permute2x128_si256::<0x20>(isa._mm256_castsi128_si256(prev), cur.0))
    }
    #[inline(always)]
    fn xor(self, isa: Self::Cpu, o: Self) -> Self {
        Ymm(isa._mm256_xor_si256(self.0, o.0))
    }
    #[inline(always)]
    fn add32(self, isa: Self::Cpu, o: Self) -> Self {
        Ymm(isa._mm256_add_epi32(self.0, o.0))
    }
    #[inline(always)]
    fn bswap(self, isa: Self::Cpu) -> Self {
        Ymm(isa._mm256_shuffle_epi8(self.0, isa._mm256_broadcastsi128_si256(rev_mask(isa.xmm()))))
    }
    #[inline(always)]
    fn swap64(self, isa: Self::Cpu) -> Self {
        Ymm(isa._mm256_shuffle_epi32::<0x4e>(self.0))
    }
    #[inline(always)]
    fn enc(self, isa: Self::Cpu, k: Self) -> Self {
        Ymm(isa._mm256_aesenc_epi128(self.0, k.0))
    }
    #[inline(always)]
    fn enc_last(self, isa: Self::Cpu, k: Self) -> Self {
        Ymm(isa._mm256_aesenclast_epi128(self.0, k.0))
    }
    #[inline(always)]
    fn dec(self, isa: Self::Cpu, k: Self) -> Self {
        Ymm(isa._mm256_aesdec_epi128(self.0, k.0))
    }
    #[inline(always)]
    fn dec_last(self, isa: Self::Cpu, k: Self) -> Self {
        Ymm(isa._mm256_aesdeclast_epi128(self.0, k.0))
    }
    #[inline(always)]
    fn clmul00(self, isa: Self::Cpu, o: Self) -> Self {
        Ymm(isa._mm256_clmulepi64_epi128::<0x00>(self.0, o.0))
    }
    #[inline(always)]
    fn clmul11(self, isa: Self::Cpu, o: Self) -> Self {
        Ymm(isa._mm256_clmulepi64_epi128::<0x11>(self.0, o.0))
    }
}

#[derive(Clone, Copy)]
#[repr(transparent)]
pub(super) struct Zmm(__m512i);

// SAFETY: a transparent wrapper of a vector of integers.
unsafe impl Vector for Zmm {}
impl sealed::Sealed for Zmm {}
impl Lanes for Zmm {
    type Cpu = WideZmm;
    const L: usize = 4;
    #[inline(always)]
    fn zero(isa: Self::Cpu) -> Self {
        Zmm(isa._mm512_setzero_si512())
    }
    #[inline(always)]
    fn splat(isa: Self::Cpu, b: __m128i) -> Self {
        Zmm(isa._mm512_broadcast_i32x4(b))
    }
    #[inline(always)]
    fn lane0(isa: Self::Cpu, b: __m128i) -> Self {
        Zmm(isa._mm512_zextsi128_si512(b))
    }
    #[inline(always)]
    fn first(self, isa: Self::Cpu) -> __m128i {
        isa._mm512_castsi512_si128(self.0)
    }
    #[inline(always)]
    fn fold(self, isa: Self::Cpu) -> __m128i {
        let y = isa._mm256_xor_si256(
            isa._mm512_castsi512_si256(self.0),
            isa._mm512_extracti64x4_epi64::<1>(self.0),
        );
        isa._mm_xor_si128(
            isa._mm256_castsi256_si128(y),
            isa._mm256_extracti128_si256::<1>(y),
        )
    }
    #[inline(always)]
    fn shift_in(isa: Self::Cpu, prev: __m128i, cur: Self) -> Self {
        // (cur : splat(prev)) >> 6 qwords = [prev, cur₀, cur₁, cur₂].
        Zmm(isa._mm512_alignr_epi64::<6>(cur.0, isa._mm512_broadcast_i32x4(prev)))
    }
    #[inline(always)]
    fn xor(self, isa: Self::Cpu, o: Self) -> Self {
        Zmm(isa._mm512_xor_si512(self.0, o.0))
    }
    #[inline(always)]
    fn add32(self, isa: Self::Cpu, o: Self) -> Self {
        Zmm(isa._mm512_add_epi32(self.0, o.0))
    }
    #[inline(always)]
    fn bswap(self, isa: Self::Cpu) -> Self {
        Zmm(isa._mm512_shuffle_epi8(self.0, isa._mm512_broadcast_i32x4(rev_mask(isa.xmm()))))
    }
    #[inline(always)]
    fn swap64(self, isa: Self::Cpu) -> Self {
        Zmm(isa._mm512_shuffle_epi32::<0x4e>(self.0))
    }
    #[inline(always)]
    fn enc(self, isa: Self::Cpu, k: Self) -> Self {
        Zmm(isa._mm512_aesenc_epi128(self.0, k.0))
    }
    #[inline(always)]
    fn enc_last(self, isa: Self::Cpu, k: Self) -> Self {
        Zmm(isa._mm512_aesenclast_epi128(self.0, k.0))
    }
    #[inline(always)]
    fn dec(self, isa: Self::Cpu, k: Self) -> Self {
        Zmm(isa._mm512_aesdec_epi128(self.0, k.0))
    }
    #[inline(always)]
    fn dec_last(self, isa: Self::Cpu, k: Self) -> Self {
        Zmm(isa._mm512_aesdeclast_epi128(self.0, k.0))
    }
    #[inline(always)]
    fn clmul00(self, isa: Self::Cpu, o: Self) -> Self {
        Zmm(isa._mm512_clmulepi64_epi128::<0x00>(self.0, o.0))
    }
    #[inline(always)]
    fn clmul11(self, isa: Self::Cpu, o: Self) -> Self {
        Zmm(isa._mm512_clmulepi64_epi128::<0x11>(self.0, o.0))
    }
}

impl From<__m128i> for Xmm {
    #[inline(always)]
    fn from(v: __m128i) -> Self {
        Xmm(v)
    }
}

// --- Shared helpers -----------------------------------------------------------

/// Vectors in flight per group.
pub(super) const G: usize = 8;

/// Invokes `$entries!(module, vector, token)` for each tier.
macro_rules! for_each_tier {
    ($entries:ident) => {
        $entries!(xmm, Xmm, WideXmm);
        $entries!(ymm, Ymm, WideYmm);
        $entries!(zmm, Zmm, WideZmm);
    };
}
pub(super) use for_each_tier;
