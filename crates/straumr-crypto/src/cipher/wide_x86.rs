//! Multi-block AES and GHASH kernels for x86_64, written once over the vector
//! width and instantiated for three tiers:
//!
//! | tier  | register | blocks / vector | needs                                   |
//! |-------|----------|-----------------|-----------------------------------------|
//! | Xmm   | 128-bit  | 1               | AES-NI, PCLMULQDQ, SSSE3                |
//! | Ymm   | 256-bit  | 2               | + AVX2, VAES, VPCLMULQDQ (YMM OS state) |
//! | Zmm   | 512-bit  | 4               | + AVX-512F/BW (opmask/ZMM OS state)     |
//!
//! GHASH and the stitched AES-CTR + GHASH loop of GCM are generic
//! `#[inline(always)]` functions over [`Lanes`]. Its methods wrap individual
//! intrinsics. Every operation takes the token of its own tier, so a
//! kernel can run an instruction only by holding the proof for it: the
//! 128-bit remainder of a wider kernel narrows its token with
//! [`WideCpu::xmm`], and nothing widens one. Each tier has an entry point per
//! kernel ([`for_each_tier`]) into which the whole generic body inlines, so
//! the intrinsics are emitted with that tier's encoding.
//!
//! Nothing here is `unsafe`. A kernel cuts its blocks into vectors with
//! [`Lanes::chunks`] and reads and writes each through a reference to exactly
//! one vector of them ([`Lanes::Chunk`]).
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

use crate::cpu::{self, Isa, Vector, WideXmm, WideYmm, WideZmm};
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

    /// The instruction set that it is the proof of.
    pub(super) fn isa(self) -> Isa {
        match self {
            Tier::Xmm(isa) => Isa::of(isa),
            Tier::Ymm(isa) => Isa::of(isa),
            Tier::Zmm(isa) => Isa::of(isa),
        }
    }

    /// Every tier the host has, narrowest first, for the tests that drive the
    /// kernels directly.
    #[cfg(test)]
    pub(super) fn all(what: &str) -> std::vec::Vec<Self> {
        use crate::cpu::granted;
        [
            granted(what, WideXmm::get()).map(Tier::Xmm),
            granted(what, WideYmm::get()).map(Tier::Ymm),
            granted(what, WideZmm::get()).map(Tier::Zmm),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

#[cfg(test)]
pub(super) use straumr_test_support::random::Stream;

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
pub(super) trait Lanes: Vector + sealed::Sealed {
    /// The proof that these vectors can be used.
    type Cpu: WideCpu;
    /// Blocks per vector.
    const L: usize;
    /// The `L` blocks that one vector holds, as they are in memory.
    type Chunk;
    /// Cuts `blocks` into vectors and what is left below one.
    fn chunks(blocks: &[[u8; 16]]) -> (&[Self::Chunk], &[[u8; 16]]);
    /// As [`chunks`](Self::chunks), to write to.
    fn chunks_mut(blocks: &mut [[u8; 16]]) -> (&mut [Self::Chunk], &mut [[u8; 16]]);
    /// The blocks of `from`, which needs no alignment.
    fn load(from: &Self::Chunk) -> Self;
    /// Writes the vector over the blocks of `to`, which needs no alignment.
    fn store(self, to: &mut Self::Chunk);
    fn zero(isa: Self::Cpu) -> Self;
    /// `l` in lane `l`: how far its counter is ahead of that of lane 0.
    fn lane_index() -> Self;
    /// `b` in every lane.
    fn splat(isa: Self::Cpu, b: __m128i) -> Self;
    /// `b` in lane 0, zero elsewhere.
    fn lane0(isa: Self::Cpu, b: __m128i) -> Self;
    /// Lane 0.
    fn first(self, isa: Self::Cpu) -> __m128i;
    /// XOR of all lanes.
    fn fold(self, isa: Self::Cpu) -> __m128i;
    fn xor(self, isa: Self::Cpu, o: Self) -> Self;
    fn add32(self, isa: Self::Cpu, o: Self) -> Self;
    /// Byte reversal within each 128-bit lane.
    fn bswap(self, isa: Self::Cpu) -> Self;
    /// Swaps the two 64-bit halves of each lane.
    fn swap64(self, isa: Self::Cpu) -> Self;
    fn enc(self, isa: Self::Cpu, k: Self) -> Self;
    fn enc_last(self, isa: Self::Cpu, k: Self) -> Self;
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

impl sealed::Sealed for __m128i {}
impl Lanes for __m128i {
    type Cpu = WideXmm;
    const L: usize = 1;
    type Chunk = [[u8; 16]; 1];
    #[inline(always)]
    fn chunks(blocks: &[[u8; 16]]) -> (&[Self::Chunk], &[[u8; 16]]) {
        blocks.as_chunks()
    }
    #[inline(always)]
    fn chunks_mut(blocks: &mut [[u8; 16]]) -> (&mut [Self::Chunk], &mut [[u8; 16]]) {
        blocks.as_chunks_mut()
    }
    #[inline(always)]
    fn load(from: &Self::Chunk) -> Self {
        cpu::from_array(from)
    }
    #[inline(always)]
    fn store(self, to: &mut Self::Chunk) {
        cpu::to_array(to, self);
    }
    #[inline(always)]
    fn lane_index() -> Self {
        cpu::from_array(&[0u64; 2])
    }
    #[inline(always)]
    fn zero(isa: Self::Cpu) -> Self {
        isa._mm_setzero_si128()
    }
    #[inline(always)]
    fn splat(_: Self::Cpu, b: __m128i) -> Self {
        b
    }
    #[inline(always)]
    fn lane0(_: Self::Cpu, b: __m128i) -> Self {
        b
    }
    #[inline(always)]
    fn first(self, _: Self::Cpu) -> __m128i {
        self
    }
    #[inline(always)]
    fn fold(self, _: Self::Cpu) -> __m128i {
        self
    }
    #[inline(always)]
    fn xor(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm_xor_si128(self, o)
    }
    #[inline(always)]
    fn add32(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm_add_epi32(self, o)
    }
    #[inline(always)]
    fn bswap(self, isa: Self::Cpu) -> Self {
        isa._mm_shuffle_epi8(self, rev_mask(isa.xmm()))
    }
    #[inline(always)]
    fn swap64(self, isa: Self::Cpu) -> Self {
        isa._mm_shuffle_epi32::<0x4e>(self)
    }
    #[inline(always)]
    fn enc(self, isa: Self::Cpu, k: Self) -> Self {
        isa._mm_aesenc_si128(self, k)
    }
    #[inline(always)]
    fn enc_last(self, isa: Self::Cpu, k: Self) -> Self {
        isa._mm_aesenclast_si128(self, k)
    }
    #[inline(always)]
    fn clmul00(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm_clmulepi64_si128::<0x00>(self, o)
    }
    #[inline(always)]
    fn clmul11(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm_clmulepi64_si128::<0x11>(self, o)
    }
}

impl sealed::Sealed for __m256i {}
impl Lanes for __m256i {
    type Cpu = WideYmm;
    const L: usize = 2;
    type Chunk = [[u8; 16]; 2];
    #[inline(always)]
    fn chunks(blocks: &[[u8; 16]]) -> (&[Self::Chunk], &[[u8; 16]]) {
        blocks.as_chunks()
    }
    #[inline(always)]
    fn chunks_mut(blocks: &mut [[u8; 16]]) -> (&mut [Self::Chunk], &mut [[u8; 16]]) {
        blocks.as_chunks_mut()
    }
    #[inline(always)]
    fn load(from: &Self::Chunk) -> Self {
        cpu::from_array(from)
    }
    #[inline(always)]
    fn store(self, to: &mut Self::Chunk) {
        cpu::to_array(to, self);
    }
    #[inline(always)]
    fn lane_index() -> Self {
        cpu::from_array(&[0u64, 0, 1, 0])
    }
    #[inline(always)]
    fn zero(isa: Self::Cpu) -> Self {
        isa._mm256_setzero_si256()
    }
    #[inline(always)]
    fn splat(isa: Self::Cpu, b: __m128i) -> Self {
        isa._mm256_broadcastsi128_si256(b)
    }
    #[inline(always)]
    fn lane0(isa: Self::Cpu, b: __m128i) -> Self {
        isa._mm256_zextsi128_si256(b)
    }
    #[inline(always)]
    fn first(self, isa: Self::Cpu) -> __m128i {
        isa._mm256_castsi256_si128(self)
    }
    #[inline(always)]
    fn fold(self, isa: Self::Cpu) -> __m128i {
        isa._mm_xor_si128(
            isa._mm256_castsi256_si128(self),
            isa._mm256_extracti128_si256::<1>(self),
        )
    }
    #[inline(always)]
    fn xor(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm256_xor_si256(self, o)
    }
    #[inline(always)]
    fn add32(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm256_add_epi32(self, o)
    }
    #[inline(always)]
    fn bswap(self, isa: Self::Cpu) -> Self {
        isa._mm256_shuffle_epi8(self, isa._mm256_broadcastsi128_si256(rev_mask(isa.xmm())))
    }
    #[inline(always)]
    fn swap64(self, isa: Self::Cpu) -> Self {
        isa._mm256_shuffle_epi32::<0x4e>(self)
    }
    #[inline(always)]
    fn enc(self, isa: Self::Cpu, k: Self) -> Self {
        isa._mm256_aesenc_epi128(self, k)
    }
    #[inline(always)]
    fn enc_last(self, isa: Self::Cpu, k: Self) -> Self {
        isa._mm256_aesenclast_epi128(self, k)
    }
    #[inline(always)]
    fn clmul00(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm256_clmulepi64_epi128::<0x00>(self, o)
    }
    #[inline(always)]
    fn clmul11(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm256_clmulepi64_epi128::<0x11>(self, o)
    }
}

impl sealed::Sealed for __m512i {}
impl Lanes for __m512i {
    type Cpu = WideZmm;
    const L: usize = 4;
    type Chunk = [[u8; 16]; 4];
    #[inline(always)]
    fn chunks(blocks: &[[u8; 16]]) -> (&[Self::Chunk], &[[u8; 16]]) {
        blocks.as_chunks()
    }
    #[inline(always)]
    fn chunks_mut(blocks: &mut [[u8; 16]]) -> (&mut [Self::Chunk], &mut [[u8; 16]]) {
        blocks.as_chunks_mut()
    }
    #[inline(always)]
    fn load(from: &Self::Chunk) -> Self {
        cpu::from_array(from)
    }
    #[inline(always)]
    fn store(self, to: &mut Self::Chunk) {
        cpu::to_array(to, self);
    }
    #[inline(always)]
    fn lane_index() -> Self {
        cpu::from_array(&[0u64, 0, 1, 0, 2, 0, 3, 0])
    }
    #[inline(always)]
    fn zero(isa: Self::Cpu) -> Self {
        isa._mm512_setzero_si512()
    }
    #[inline(always)]
    fn splat(isa: Self::Cpu, b: __m128i) -> Self {
        isa._mm512_broadcast_i32x4(b)
    }
    #[inline(always)]
    fn lane0(isa: Self::Cpu, b: __m128i) -> Self {
        isa._mm512_zextsi128_si512(b)
    }
    #[inline(always)]
    fn first(self, isa: Self::Cpu) -> __m128i {
        isa._mm512_castsi512_si128(self)
    }
    #[inline(always)]
    fn fold(self, isa: Self::Cpu) -> __m128i {
        let y = isa._mm256_xor_si256(
            isa._mm512_castsi512_si256(self),
            isa._mm512_extracti64x4_epi64::<1>(self),
        );
        isa._mm_xor_si128(
            isa._mm256_castsi256_si128(y),
            isa._mm256_extracti128_si256::<1>(y),
        )
    }
    #[inline(always)]
    fn xor(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm512_xor_si512(self, o)
    }
    #[inline(always)]
    fn add32(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm512_add_epi32(self, o)
    }
    #[inline(always)]
    fn bswap(self, isa: Self::Cpu) -> Self {
        isa._mm512_shuffle_epi8(self, isa._mm512_broadcast_i32x4(rev_mask(isa.xmm())))
    }
    #[inline(always)]
    fn swap64(self, isa: Self::Cpu) -> Self {
        isa._mm512_shuffle_epi32::<0x4e>(self)
    }
    #[inline(always)]
    fn enc(self, isa: Self::Cpu, k: Self) -> Self {
        isa._mm512_aesenc_epi128(self, k)
    }
    #[inline(always)]
    fn enc_last(self, isa: Self::Cpu, k: Self) -> Self {
        isa._mm512_aesenclast_epi128(self, k)
    }
    #[inline(always)]
    fn clmul00(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm512_clmulepi64_epi128::<0x00>(self, o)
    }
    #[inline(always)]
    fn clmul11(self, isa: Self::Cpu, o: Self) -> Self {
        isa._mm512_clmulepi64_epi128::<0x11>(self, o)
    }
}

// --- Shared helpers -----------------------------------------------------------

/// Vectors in flight per group.
pub(super) const G: usize = 8;

/// Invokes `$entries!` for each tier with its module, vector and token, and the
/// identities of its kernels: sealing, opening and GHASH.
macro_rules! for_each_tier {
    ($entries:ident) => {
        $entries!(
            xmm,
            core::arch::x86_64::__m128i,
            WideXmm,
            GCM_XMM_SEAL,
            GCM_XMM_OPEN,
            GHASH_XMM
        );
        $entries!(
            ymm,
            core::arch::x86_64::__m256i,
            WideYmm,
            GCM_YMM_SEAL,
            GCM_YMM_OPEN,
            GHASH_YMM
        );
        $entries!(
            zmm,
            core::arch::x86_64::__m512i,
            WideZmm,
            GCM_ZMM_SEAL,
            GCM_ZMM_OPEN,
            GHASH_ZMM
        );
    };
}
pub(super) use for_each_tier;
