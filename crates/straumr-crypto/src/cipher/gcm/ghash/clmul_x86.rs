//! GHASH works in the POLYVAL-style ("Montgomery") form: a byte-reversed GCM
//! block is a polynomial in the natural bit order, and with the hash-key
//! powers pre-multiplied by `x` the product of the carry-less multiplier
//! needs only a multiply by `x⁻¹²⁸`, done as two folding steps by the
//! constant `x⁶³ + x⁶² + x⁵⁷` (no bit shifts across the 256-bit product).
//! Each eight-vector chunk is aggregated (Karatsuba products summed
//! unreduced) and reduced once.
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use crate::cipher::wide_x86::*;
use crate::cpu::{self, WideXmm};
use core::arch::x86_64::__m128i;

/// Number of entries of the GHASH key table: the powers for one full
/// eight-vector chunk of the widest tier.
const HTAB_LEN: usize = G * 4;

/// The GHASH key table: `htab[i] = H^(HTAB_LEN − i) · x` in the bit-reflected
/// (POLYVAL) form, so a chunk of `m` blocks multiplies block `t` by
/// `htab[HTAB_LEN − m + t]` and a vector of consecutive blocks loads its
/// powers with one load. Each power is in memory as its vector lane is.
#[derive(Clone)]
pub(in crate::cipher) struct HTable([[u8; 16]; HTAB_LEN]);
impl straumr_base::wipe::Zeroize for HTable {
    fn zeroize(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

// --- GHASH --------------------------------------------------------------------

/// Unreduced Karatsuba accumulator: the 256-bit sum `lo + mid·x⁶⁴ + hi·x¹²⁸`
/// per lane, with `mid` still holding `(a₀ ⊕ a₁)(b₀ ⊕ b₁)` sums (fixed up in
/// [`Acc::reduce`]).
#[derive(Clone, Copy)]
pub(in crate::cipher) struct Acc<V> {
    lo: V,
    mid: V,
    hi: V,
}

impl<V: Lanes> Acc<V> {
    #[inline(always)]
    pub(in crate::cipher) fn new(isa: V::Cpu) -> Self {
        Acc {
            lo: V::zero(isa),
            mid: V::zero(isa),
            hi: V::zero(isa),
        }
    }

    /// `+= d · h`, with `hk = h ⊕ swap64(h)` (the Karatsuba middle operand).
    #[inline(always)]
    pub(in crate::cipher) fn mul(&mut self, isa: V::Cpu, d: V, h: V, hk: V) {
        self.lo = self.lo.xor(isa, d.clmul00(isa, h));
        self.hi = self.hi.xor(isa, d.clmul11(isa, h));
        self.mid = self
            .mid
            .xor(isa, d.xor(isa, d.swap64(isa)).clmul00(isa, hk));
    }

    /// Reduces the sum: `Σ · x⁻¹²⁸ mod (x¹²⁸ + x¹²⁷ + x¹²⁶ + x¹²¹ + 1)`, the
    /// POLYVAL product, lane-wise, then folds the lanes (the reduction is
    /// linear, so folding after it is the same as before). Two Montgomery
    /// steps, each cancelling the low 64 bits `v₀` by adding `v₀·P` and
    /// dividing by `x⁶⁴`: `v₀·P/x⁶⁴ = v₀·(x⁶³ + x⁶² + x⁵⁷) + v₀·x⁶⁴`.
    #[inline(always)]
    pub(in crate::cipher) fn reduce(self, isa: V::Cpu) -> __m128i {
        let poly = V::splat(
            isa,
            isa.xmm()._mm_set_epi64x(0, 0xc200_0000_0000_0000u64 as i64),
        );
        let mid = self.mid.xor(isa, self.lo).xor(isa, self.hi);
        let w = mid
            .xor(isa, self.lo.swap64(isa))
            .xor(isa, self.lo.clmul00(isa, poly));
        self.hi
            .xor(isa, w.swap64(isa))
            .xor(isa, w.clmul00(isa, poly))
            .fold(isa)
    }
}

/// The powers by which the vectors of one chunk are multiplied, and the
/// Karatsuba halves of them.
pub(in crate::cipher) struct Powers<V: Lanes> {
    pub(in crate::cipher) h: cpu::Wiped<V, G>,
    pub(in crate::cipher) hk: cpu::Wiped<V, G>,
}

impl<V: Lanes> Powers<V> {
    #[inline(always)]
    fn none(isa: V::Cpu) -> Self {
        Powers {
            h: cpu::Wiped([V::zero(isa); G]),
            hk: cpu::Wiped([V::zero(isa); G]),
        }
    }

    /// Those for a full group, as the stitched loop always hashes.
    #[inline(always)]
    pub(in crate::cipher) fn of_group(isa: V::Cpu, htab: &HTable) -> Self {
        let mut powers = Self::none(isa);
        powers.load(isa, htab, G);
        powers
    }

    /// Takes those for a chunk of `n` vectors, `m` blocks: vector `j` holds
    /// `htab[HTAB_LEN − m + j·L ..]`.
    #[inline(always)]
    fn load(&mut self, isa: V::Cpu, htab: &HTable, n: usize) {
        const { assert!(G * V::L <= HTAB_LEN && HTAB_LEN.is_multiple_of(V::L)) };
        // The last n vectors of the table, which end with the first power.
        let powers = V::chunks(&htab.0).0.iter().rev().take(n).rev();
        for ((h, hk), power) in self.h.iter_mut().zip(self.hk.iter_mut()).zip(powers) {
            *h = V::load(power);
            *hk = h.xor(isa, h.swap64(isa));
        }
    }
}

/// Byte-reverse each GHASH block for the reflected representation.
#[inline(always)]
pub(in crate::cipher) fn load_data<V: Lanes>(isa: V::Cpu, from: &V::Chunk) -> V {
    V::load(from).bswap(isa)
}

/// Folds a full group into `a` with one reduction.
#[inline(always)]
pub(in crate::cipher) fn ghash_group<V: Lanes>(
    isa: V::Cpu,
    a: __m128i,
    powers: &Powers<V>,
    group: &[V::Chunk; G],
) -> __m128i {
    ghash_chunk(isa, a, powers, group)
}

/// Folds the vectors of `chunk`, at most `G`, into `a` with one reduction,
/// using the powers for exactly as many.
#[inline(always)]
fn ghash_chunk<V: Lanes>(
    isa: V::Cpu,
    a: __m128i,
    powers: &Powers<V>,
    chunk: &[V::Chunk],
) -> __m128i {
    let Some((first, rest)) = chunk.split_first() else {
        return a;
    };
    let mut acc = Acc::<V>::new(isa);
    let d = load_data::<V>(isa, first).xor(isa, V::lane0(isa, a));
    acc.mul(isa, d, powers.h[0], powers.hk[0]);
    for (j, vector) in (1..).zip(rest) {
        // An index, so that a longer chunk would fail and not be cut short.
        let d = load_data::<V>(isa, vector);
        acc.mul(isa, d, powers.h[j], powers.hk[j]);
    }
    acc.reduce(isa)
}

/// GHASH over `blocks`: full chunks of `G · L` blocks, then one chunk of the
/// whole vectors left, then (wider `V` only) the last `< L` blocks in 128-bit
/// form.
#[inline(always)]
pub(in crate::cipher) fn ghash_run<V: Lanes>(
    isa: V::Cpu,
    htab: &HTable,
    mut a: __m128i,
    blocks: &[[u8; 16]],
) -> __m128i {
    let (vectors, blocks) = V::chunks(blocks);
    if !vectors.is_empty() {
        let mut powers = Powers::<V>::none(isa);
        let (groups, rest) = vectors.as_chunks::<G>();
        if !groups.is_empty() {
            powers.load(isa, htab, G);
            for group in groups {
                a = ghash_group(isa, a, &powers, group);
            }
        }
        if !rest.is_empty() {
            powers.load(isa, htab, rest.len());
            a = ghash_chunk(isa, a, &powers, rest);
        }
    }
    if !blocks.is_empty() {
        let isa = isa.xmm();
        let mut powers = Powers::<__m128i>::none(isa);
        powers.load(isa, htab, blocks.len());
        a = ghash_chunk(isa, a, &powers, __m128i::chunks(blocks).0);
    }
    a
}

#[inline(always)]
fn ghash_kernel<V: Lanes>(isa: V::Cpu, htab: &HTable, x: u128, data: &[[u8; 16]]) -> u128 {
    let a = cpu::from_array(&x.to_le_bytes());
    let a = ghash_run::<V>(isa, htab, a, data);
    let mut out = [0u8; 16];
    cpu::to_array(&mut out, a);
    u128::from_le_bytes(out)
}

/// The POLYVAL product `a · b · x⁻¹²⁸` of two reflected elements.
#[inline(always)]
fn dot(isa: WideXmm, a: u128, b: u128) -> u128 {
    let a: __m128i = cpu::from_array(&a.to_le_bytes());
    let b: __m128i = cpu::from_array(&b.to_le_bytes());
    let mut acc = Acc::<__m128i>::new(isa);
    acc.mul(isa, a, b, b.xor(isa, b.swap64(isa)));
    let mut out = [0u8; 16];
    cpu::to_array(&mut out, acc.reduce(isa));
    u128::from_le_bytes(out)
}

/// Builds the key table from the POLYVAL-form key `k1` (powers in the
/// POLYVAL sense: `k_{i+1} = dot(k_i, k1)`).
#[inline(always)]
fn table_from(isa: WideXmm, k1: u128) -> HTable {
    let mut t = [[0; 16]; HTAB_LEN];
    let mut k = k1;
    for power in t.iter_mut().rev() {
        *power = k.to_le_bytes();
        k = dot(isa, k, k1);
    }
    straumr_base::wipe::Zeroize::zeroize(&mut k);
    HTable(t)
}

/// The GHASH key table for hash subkey `h` (a GCM block read big-endian).
///
/// Byte-reversing a GCM block gives the same 128-bit integer read
/// little-endian, which is the reflected polynomial; with `ψ(a) = rev(a)·x`
/// the GCM product satisfies `ψ(a ⊗ b) = dot(ψ(a), ψ(b))`, so the table holds
/// the POLYVAL powers of `ψ(H) = h·x` and `dot(rev(X), ψ(Hᵏ)) = rev(X ⊗ Hᵏ)`.
#[inline(always)]
fn ghash_table_body(isa: WideXmm, h: u128) -> HTable {
    // mulX in POLYVAL's field: shift, and reduce by x¹²⁸ = x¹²⁷+x¹²⁶+x¹²¹+1.
    let mask = crate::ct::barrier::mask_from_bit_u128(h >> 127);
    let hx = (h << 1) ^ (mask.wide() & 0xc200_0000_0000_0000_0000_0000_0000_0001);
    table_from(isa, hx)
}

// --- Per-tier entry points ------------------------------------------------------

cpu::entry! { WideXmm => @CLMUL_X86_GHASH_TABLE
    /// Builds the key table; any tier's kernels use it.
    pub(in crate::cipher) fn ghash_table(h: u128) -> HTable => ghash_table_body;
}

/// The entry point of one tier, into which the generic body inlines.
macro_rules! tier_entries {
    ($m:ident, $V:ty, $Token:ident, $seal:ident, $open:ident, $ghash:ident) => {
        mod $m {
            use super::*;

            cpu::entry! { $Token => @$ghash
                pub(super) fn ghash(htab: &HTable, x: u128, data: &[[u8;16]]) -> u128
                    => ghash_kernel::<$V>;
            }
        }
    };
}

for_each_tier!(tier_entries);

/// GHASH of the whole blocks of `data` into the accumulator `x`.
#[inline]
pub(in crate::cipher::gcm) fn hash_blocks(
    t: Tier,
    htab: &HTable,
    x: u128,
    data: &[[u8; 16]],
) -> u128 {
    match t {
        Tier::Xmm(isa) => xmm::ghash(isa, htab, x, data),
        Tier::Ymm(isa) => ymm::ghash(isa, htab, x, data),
        Tier::Zmm(isa) => zmm::ghash(isa, htab, x, data),
    }
}

#[test]
fn table_reduction_uses_shared_mask() {
    if let Some(isa) = WideXmm::get() {
        let masks = crate::ct::barrier::count_masks(|| {
            let _ = ghash_table(isa, 1 << 127);
        });
        assert_eq!(masks, 1);
    }
}
