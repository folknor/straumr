//! GHASH works in the POLYVAL-style ("Montgomery") form: a byte-reversed GCM
//! block is a polynomial in the natural bit order, and with the hash-key
//! powers pre-multiplied by `x` the product of the carry-less multiplier
//! needs only a multiply by `x⁻¹²⁸`, done as two folding steps by the
//! constant `x⁶³ + x⁶² + x⁵⁷` (no bit shifts across the 256-bit product).
//! Each eight-vector chunk is aggregated (Karatsuba products summed
//! unreduced) and reduced once.
#![allow(unsafe_code)]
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
/// powers with one load.
#[derive(Clone)]
pub(in crate::cipher) struct HTable([u128; HTAB_LEN]);
impl crate::Zeroize for HTable {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl HTable {
    fn descending(&self, count: usize) -> &[u128] {
        &self.0[HTAB_LEN - count..]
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

/// The `n` power vectors (and their Karatsuba halves) for a chunk of `m`
/// blocks: vector `j` holds `htab[HTAB_LEN − m + j·L ..]`.
#[inline(always)]
pub(in crate::cipher) fn load_powers<V: Lanes>(
    isa: V::Cpu,
    htab: &HTable,
    m: usize,
    n: usize,
    hp: &mut [V; G],
    hk: &mut [V; G],
) {
    assert!(m <= HTAB_LEN && n <= G && n * V::L <= m);
    let base = htab.descending(m).as_ptr().cast::<u8>();
    for j in 0..n {
        // SAFETY: vector j ends at (j + 1) * V::L <= m blocks from base.
        let h = unsafe { V::load(base.add(16 * V::L * j)) };
        hp[j] = h;
        hk[j] = h.xor(isa, h.swap64(isa));
    }
}

/// Byte-reverse each GHASH block for the reflected representation.
///
/// # Safety
/// `p` must be readable for `16 * V::L` bytes.
#[inline(always)]
pub(in crate::cipher) unsafe fn load_data<V: Lanes>(isa: V::Cpu, p: *const u8) -> V {
    // SAFETY: The caller provides one full unaligned vector.
    let v = unsafe { V::load(p) };
    v.bswap(isa)
}

/// Folds the `n · L` blocks at `p` into `a` with one reduction, using the
/// powers in `hp`/`hk` (from [`load_powers`] for exactly `n · L` blocks).
///
/// # Safety
/// `1 <= n <= G`. Provide `16 * n * V::L` readable bytes at `p` in one allocation.
#[inline(always)]
pub(in crate::cipher) unsafe fn ghash_chunk<V: Lanes>(
    isa: V::Cpu,
    a: __m128i,
    hp: &[V; G],
    hk: &[V; G],
    p: *const u8,
    n: usize,
) -> __m128i {
    let mut acc = Acc::<V>::new(isa);
    for j in 0..n {
        // SAFETY: j is below the group size, so vector j fits in the supplied range.
        let mut d = unsafe { load_data::<V>(isa, p.add(16 * V::L * j)) };
        if j == 0 {
            d = d.xor(isa, V::lane0(isa, a));
        }
        acc.mul(isa, d, hp[j], hk[j]);
    }
    acc.reduce(isa)
}

/// GHASH over the `n` blocks at `p`: full chunks of `G · L` blocks,
/// then one chunk of the whole vectors left, then (narrower `V` only) the
/// last `< L` blocks in 128-bit form.
///
/// # Safety
/// `p` must be readable for `16 * n` bytes in one allocation.
#[inline(always)]
pub(in crate::cipher) unsafe fn ghash_run<V: Lanes>(
    isa: V::Cpu,
    htab: &HTable,
    mut a: __m128i,
    mut p: *const u8,
    mut n: usize,
) -> __m128i {
    // SAFETY: Each group checks its block count against the remaining n before
    // advancing by that many blocks. The scalar tail uses one block per lane.
    unsafe {
        let l = V::L;
        let mut hp = [V::zero(isa); G];
        let mut hk = [V::zero(isa); G];
        if n >= G * l {
            load_powers(isa, htab, G * l, G, &mut hp, &mut hk);
            while n >= G * l {
                a = ghash_chunk::<V>(isa, a, &hp, &hk, p, G);
                p = p.add(16 * G * l);
                n -= G * l;
            }
        }
        let v = n / l;
        if v > 0 {
            load_powers(isa, htab, v * l, v, &mut hp, &mut hk);
            a = ghash_chunk::<V>(isa, a, &hp, &hk, p, v);
            p = p.add(16 * v * l);
            n -= v * l;
        }
        cpu::wipe(&mut hp);
        cpu::wipe(&mut hk);
        if n > 0 {
            let isa = isa.xmm();
            let mut hp = [Xmm::zero(isa); G];
            let mut hk = [Xmm::zero(isa); G];
            load_powers(isa, htab, n, n, &mut hp, &mut hk);
            a = ghash_chunk::<Xmm>(isa, a, &hp, &hk, p, n);
            cpu::wipe(&mut hp);
            cpu::wipe(&mut hk);
        }
        a
    }
}

#[inline(always)]
fn ghash_kernel<V: Lanes>(isa: V::Cpu, htab: &HTable, x: u128, data: &[u8]) -> u128 {
    assert!(data.len().is_multiple_of(16), "whole blocks only");
    // SAFETY: the pointer covers exactly the whole blocks of `data`.
    unsafe {
        let a = cpu::from_array(&x.to_le_bytes());
        let a = ghash_run::<V>(isa, htab, a, data.as_ptr(), data.len() / 16);
        let mut out = [0u8; 16];
        cpu::to_array(&mut out, a);
        u128::from_le_bytes(out)
    }
}

/// The POLYVAL product `a · b · x⁻¹²⁸` of two reflected elements.
#[inline(always)]
fn dot(isa: WideXmm, a: u128, b: u128) -> u128 {
    {
        let a = Xmm::from(cpu::from_array::<__m128i, _, _>(&a.to_le_bytes()));
        let b = Xmm::from(cpu::from_array::<__m128i, _, _>(&b.to_le_bytes()));
        let mut acc = Acc::<Xmm>::new(isa);
        acc.mul(isa, a, b, b.xor(isa, b.swap64(isa)));
        let mut out = [0u8; 16];
        cpu::to_array(&mut out, acc.reduce(isa));
        u128::from_le_bytes(out)
    }
}

/// Builds the key table from the POLYVAL-form key `k1` (powers in the
/// POLYVAL sense: `k_{i+1} = dot(k_i, k1)`).
#[inline(always)]
fn table_from(isa: WideXmm, k1: u128) -> HTable {
    {
        let mut t = [0u128; HTAB_LEN];
        let mut k = k1;
        for i in (0..HTAB_LEN).rev() {
            t[i] = k;
            k = dot(isa, k, k1);
        }
        crate::zeroize::Zeroize::zeroize(&mut k);
        HTable(t)
    }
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
    ($m:ident, $V:ident, $Token:ident, $gcm:ident, $ghash:ident) => {
        mod $m {
            use super::*;

            cpu::entry! { $Token => @$ghash
                pub(super) fn ghash(htab: &HTable, x: u128, data: &[u8]) -> u128
                    => ghash_kernel::<$V>;
            }
        }
    };
}

for_each_tier!(tier_entries);

/// GHASH of the whole blocks of `data` into the accumulator `x`.
#[inline]
pub(super) fn hash_blocks(t: Tier, htab: &HTable, x: u128, data: &[u8]) -> u128 {
    match t {
        Tier::Xmm(isa) => xmm::ghash(isa, htab, x, data),
        Tier::Ymm(isa) => ymm::ghash(isa, htab, x, data),
        Tier::Zmm(isa) => zmm::ghash(isa, htab, x, data),
    }
}

#[test]
fn powers_reject_short_table_suffix() {
    if let Some(isa) = WideXmm::get() {
        let result = std::panic::catch_unwind(|| {
            let mut hp = [Xmm::zero(isa); G];
            let mut hk = [Xmm::zero(isa); G];
            load_powers(isa, &HTable([0; HTAB_LEN]), 1, 2, &mut hp, &mut hk);
        });
        assert!(result.is_err());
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
