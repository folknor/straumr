//! GHASH works in the POLYVAL-style ("Montgomery") form: a byte-reversed GCM
//! block is a polynomial in the natural bit order, and with the hash-key
//! powers pre-multiplied by `x` the product of the carry-less multiplier
//! needs only a multiply by `x⁻¹²⁸`, done as two folding steps by the
//! constant `x⁶³ + x⁶² + x⁵⁷` (no bit shifts across the 256-bit product).
//! Each eight-vector chunk is aggregated (Karatsuba products summed
//! unreduced) and reduced once.
#![allow(unsafe_code)]
#![allow(unused_unsafe)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use crate::cipher::wide_x86::*;
use core::arch::x86_64::*;

/// Byte-reverses a 128-bit value. GCM blocks are big-endian; the reflected
/// GHASH reduction works on the byte-swapped representation.
#[inline]
#[target_feature(enable = "sse2,ssse3")]
unsafe fn bswap(v: __m128i) -> __m128i {
    unsafe {
        let mask = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        _mm_shuffle_epi8(v, mask)
    }
}

/// Carryless 128×128 multiply on the byte-swapped representation, returning
/// the UNREDUCED 256-bit product as `(lo, hi)` (Intel white-paper Figure 5).
/// Separated from the reduction so several products can be XOR-accumulated
/// and reduced once - the aggregated-reduction trick (the reduction is
/// XOR-linear, so `reduce(Σ pᵢ) = Σ reduce(pᵢ)`).
///
/// Uses Karatsuba: 3 PCLMULQDQ instead of the 4 of the schoolbook form -
/// the two cross terms `a₀b₁ ⊕ a₁b₀` are recovered from one multiply as
/// `(a₀⊕a₁)(b₀⊕b₁) ⊕ a₀b₀ ⊕ a₁b₁` (carryless, so additions are XOR).
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
unsafe fn clmul_halves(a: __m128i, b: __m128i) -> (__m128i, __m128i) {
    unsafe {
        let t3 = _mm_clmulepi64_si128(a, b, 0x00); // a₀·b₀
        let t6 = _mm_clmulepi64_si128(a, b, 0x11); // a₁·b₁
        let ax = _mm_xor_si128(a, _mm_srli_si128(a, 8)); // low 64 = a₀⊕a₁
        let bx = _mm_xor_si128(b, _mm_srli_si128(b, 8)); // low 64 = b₀⊕b₁
        let mid = _mm_clmulepi64_si128(ax, bx, 0x00);
        let mid = _mm_xor_si128(mid, _mm_xor_si128(t3, t6)); // a₀b₁ ⊕ a₁b₀
        let t5 = _mm_slli_si128(mid, 8);
        let t4 = _mm_srli_si128(mid, 8);
        (_mm_xor_si128(t3, t5), _mm_xor_si128(t6, t4))
    }
}

/// Two-phase reduction modulo x¹²⁸ + x⁷ + x² + x + 1 of an unreduced
/// 256-bit product `(lo, hi)` into a 128-bit field element.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
unsafe fn reduce(lo: __m128i, hi: __m128i) -> __m128i {
    unsafe {
        let mut t3 = lo;
        let mut t6 = hi;
        // First phase: <<1 across the 256-bit product (reflected rep).
        let t7 = _mm_srli_epi32(t3, 31);
        let t8 = _mm_srli_epi32(t6, 31);
        t3 = _mm_slli_epi32(t3, 1);
        t6 = _mm_slli_epi32(t6, 1);
        let t9 = _mm_srli_si128(t7, 12);
        let t8 = _mm_slli_si128(t8, 4);
        let t7 = _mm_slli_si128(t7, 4);
        t3 = _mm_or_si128(t3, t7);
        t6 = _mm_or_si128(t6, t8);
        t6 = _mm_or_si128(t6, t9);

        // Second phase: reduce modulo x¹²⁸ + x⁷ + x² + x + 1.
        let t7 = _mm_slli_epi32(t3, 31);
        let t8 = _mm_slli_epi32(t3, 30);
        let t9 = _mm_slli_epi32(t3, 25);
        let t7 = _mm_xor_si128(t7, t8);
        let t7 = _mm_xor_si128(t7, t9);
        let t8 = _mm_srli_si128(t7, 4);
        let t7 = _mm_slli_si128(t7, 12);
        t3 = _mm_xor_si128(t3, t7);
        let t2 = _mm_srli_epi32(t3, 1);
        let t4 = _mm_srli_epi32(t3, 2);
        let t5 = _mm_srli_epi32(t3, 7);
        let t2 = _mm_xor_si128(t2, t4);
        let t2 = _mm_xor_si128(t2, t5);
        let t2 = _mm_xor_si128(t2, t8);
        t3 = _mm_xor_si128(t3, t2);
        _mm_xor_si128(t6, t3)
    }
}

/// Carryless 128×128 → reduced 128-bit GCM product (multiply then reduce).
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
unsafe fn gfmul(a: __m128i, b: __m128i) -> __m128i {
    unsafe {
        let (lo, hi) = clmul_halves(a, b);
        reduce(lo, hi)
    }
}

/// GCM-convention GF(2¹²⁸) product matching `super::soft::gf_mul`.
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub(super) unsafe fn gf_mul(x: u128, y: u128) -> u128 {
    unsafe {
        let a = bswap(_mm_loadu_si128(x.to_be_bytes().as_ptr() as *const __m128i));
        let b = bswap(_mm_loadu_si128(y.to_be_bytes().as_ptr() as *const __m128i));
        let p = bswap(gfmul(a, b));
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, p);
        u128::from_be_bytes(out)
    }
}

/// Number of entries of the GHASH key table: the powers for one full
/// eight-vector chunk of the widest tier.
const HTAB_LEN: usize = G * 4;

/// The GHASH key table: `htab[i] = H^(HTAB_LEN − i) · x` in the bit-reflected
/// (POLYVAL) form, so a chunk of `m` blocks multiplies block `t` by
/// `htab[HTAB_LEN − m + t]` and a vector of consecutive blocks loads its
/// powers with one load.
pub(in crate::cipher) type HTable = [u128; HTAB_LEN];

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
    pub(in crate::cipher) unsafe fn new() -> Self {
        unsafe {
            Acc {
                lo: V::zero(),
                mid: V::zero(),
                hi: V::zero(),
            }
        }
    }

    /// `+= d · h`, with `hk = h ⊕ swap64(h)` (the Karatsuba middle operand).
    #[inline(always)]
    pub(in crate::cipher) unsafe fn mul(&mut self, d: V, h: V, hk: V) {
        unsafe {
            self.lo = self.lo.xor(d.clmul00(h));
            self.hi = self.hi.xor(d.clmul11(h));
            self.mid = self.mid.xor(d.xor(d.swap64()).clmul00(hk));
        }
    }

    /// Reduces the sum: `Σ · x⁻¹²⁸ mod (x¹²⁸ + x¹²⁷ + x¹²⁶ + x¹²¹ + 1)`, the
    /// POLYVAL product, lane-wise, then folds the lanes (the reduction is
    /// linear, so folding after it is the same as before). Two Montgomery
    /// steps, each cancelling the low 64 bits `v₀` by adding `v₀·P` and
    /// dividing by `x⁶⁴`: `v₀·P/x⁶⁴ = v₀·(x⁶³ + x⁶² + x⁵⁷) + v₀·x⁶⁴`.
    #[inline(always)]
    pub(in crate::cipher) unsafe fn reduce(self) -> __m128i {
        unsafe {
            let poly = V::splat(_mm_set_epi64x(0, 0xc200_0000_0000_0000u64 as i64));
            let mid = self.mid.xor(self.lo).xor(self.hi);
            let w = mid.xor(self.lo.swap64()).xor(self.lo.clmul00(poly));
            self.hi.xor(w.swap64()).xor(w.clmul00(poly)).fold()
        }
    }
}

/// The `n` power vectors (and their Karatsuba halves) for a chunk of `m`
/// blocks: vector `j` holds `htab[HTAB_LEN − m + j·L ..]`.
#[inline(always)]
pub(in crate::cipher) unsafe fn load_powers<V: Lanes>(
    htab: &HTable,
    m: usize,
    n: usize,
    hp: &mut [V; G],
    hk: &mut [V; G],
) {
    debug_assert!(m <= HTAB_LEN && n * V::L <= m && n <= G);
    unsafe {
        let base = htab.as_ptr().add(HTAB_LEN - m) as *const u8;
        for j in 0..n {
            let h = V::load(base.add(16 * V::L * j));
            hp[j] = h;
            hk[j] = h.xor(h.swap64());
        }
    }
}

/// Byte-reverse each GHASH block for the reflected representation.
#[inline(always)]
pub(in crate::cipher) unsafe fn load_data<V: Lanes>(p: *const u8) -> V {
    unsafe {
        let v = V::load(p);
        v.bswap()
    }
}

/// Folds the `n · L` blocks at `p` into `a` with one reduction, using the
/// powers in `hp`/`hk` (from [`load_powers`] for exactly `n · L` blocks).
#[inline(always)]
pub(in crate::cipher) unsafe fn ghash_chunk<V: Lanes>(
    a: __m128i,
    hp: &[V; G],
    hk: &[V; G],
    p: *const u8,
    n: usize,
) -> __m128i {
    unsafe {
        let mut acc = Acc::<V>::new();
        for j in 0..n {
            let mut d = load_data::<V>(p.add(16 * V::L * j));
            if j == 0 {
                d = d.xor(V::lane0(a));
            }
            acc.mul(d, hp[j], hk[j]);
        }
        acc.reduce()
    }
}

/// GHASH over the `n` blocks at `p`: full chunks of `G · L` blocks,
/// then one chunk of the whole vectors left, then (narrower `V` only) the
/// last `< L` blocks in 128-bit form.
#[inline(always)]
pub(in crate::cipher) unsafe fn ghash_run<V: Lanes>(
    htab: &HTable,
    mut a: __m128i,
    mut p: *const u8,
    mut n: usize,
) -> __m128i {
    unsafe {
        let l = V::L;
        let mut hp = [V::zero(); G];
        let mut hk = [V::zero(); G];
        if n >= G * l {
            load_powers(htab, G * l, G, &mut hp, &mut hk);
            while n >= G * l {
                a = ghash_chunk::<V>(a, &hp, &hk, p, G);
                p = p.add(16 * G * l);
                n -= G * l;
            }
        }
        let v = n / l;
        if v > 0 {
            load_powers(htab, v * l, v, &mut hp, &mut hk);
            a = ghash_chunk::<V>(a, &hp, &hk, p, v);
            p = p.add(16 * v * l);
            n -= v * l;
        }
        wipe(&mut hp);
        wipe(&mut hk);
        if n > 0 {
            let mut hp = [Xmm::zero(); G];
            let mut hk = [Xmm::zero(); G];
            load_powers(htab, n, n, &mut hp, &mut hk);
            a = ghash_chunk::<Xmm>(a, &hp, &hk, p, n);
            wipe(&mut hp);
            wipe(&mut hk);
        }
        a
    }
}

#[inline(always)]
unsafe fn ghash_kernel<V: Lanes>(htab: &HTable, x: u128, data: &[u8]) -> u128 {
    debug_assert!(data.len().is_multiple_of(16));
    unsafe {
        let a = _mm_loadu_si128(x.to_le_bytes().as_ptr() as *const __m128i);
        let a = ghash_run::<V>(htab, a, data.as_ptr(), data.len() / 16);
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, a);
        u128::from_le_bytes(out)
    }
}

/// The POLYVAL product `a · b · x⁻¹²⁸` of two reflected elements.
#[inline(always)]
unsafe fn dot(a: u128, b: u128) -> u128 {
    unsafe {
        let a = Xmm::load(a.to_le_bytes().as_ptr());
        let b = Xmm::load(b.to_le_bytes().as_ptr());
        let mut acc = Acc::<Xmm>::new();
        acc.mul(a, b, b.xor(b.swap64()));
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, acc.reduce());
        u128::from_le_bytes(out)
    }
}

/// Builds the key table from the POLYVAL-form key `k1` (powers in the
/// POLYVAL sense: `k_{i+1} = dot(k_i, k1)`).
#[inline(always)]
unsafe fn table_from(k1: u128) -> HTable {
    unsafe {
        let mut t = [0u128; HTAB_LEN];
        let mut k = k1;
        for i in (0..HTAB_LEN).rev() {
            t[i] = k;
            k = dot(k, k1);
        }
        crate::zeroize::Zeroize::zeroize(&mut k);
        t
    }
}

/// The GHASH key table for hash subkey `h` (a GCM block read big-endian).
///
/// Byte-reversing a GCM block gives the same 128-bit integer read
/// little-endian, which is the reflected polynomial; with `ψ(a) = rev(a)·x`
/// the GCM product satisfies `ψ(a ⊗ b) = dot(ψ(a), ψ(b))`, so the table holds
/// the POLYVAL powers of `ψ(H) = h·x` and `dot(rev(X), ψ(Hᵏ)) = rev(X ⊗ Hᵏ)`.
///
/// # Safety
/// Requires PCLMULQDQ, SSSE3 and SSE2 (any [`Tier`]).
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub(in crate::cipher) unsafe fn ghash_table(h: u128) -> HTable {
    // mulX in POLYVAL's field: shift, and reduce by x¹²⁸ = x¹²⁷+x¹²⁶+x¹²¹+1.
    let hx = (h << 1) ^ (0u128.wrapping_sub(h >> 127) & 0xc200_0000_0000_0000_0000_0000_0000_0001);
    unsafe { table_from(hx) }
}

// --- Per-tier entry points ------------------------------------------------------

/// Instantiates the generic kernels for one tier inside `#[target_feature]`
/// functions, which is where the generic bodies inline and get their
/// encoding.
macro_rules! tier_entries {
    ($m:ident, $V:ty, $feat:literal) => {
        mod $m {
            use super::*;

            #[target_feature(enable = $feat)]
            pub(super) unsafe fn ghash(htab: &HTable, x: u128, data: &[u8]) -> u128 {
                unsafe { super::ghash_kernel::<$V>(htab, x, data) }
            }
        }
    };
}

for_each_tier!(tier_entries);

#[inline]
pub(super) unsafe fn hash_blocks(t: Tier, htab: &HTable, x: u128, data: &[u8]) -> u128 {
    assert!(data.len().is_multiple_of(16), "whole blocks only");
    // SAFETY: `t` came from `tier()`; the length was checked.
    unsafe {
        match t {
            Tier::Xmm => xmm::ghash(htab, x, data),
            Tier::Ymm => ymm::ghash(htab, x, data),
            Tier::Zmm => zmm::ghash(htab, x, data),
        }
    }
}
