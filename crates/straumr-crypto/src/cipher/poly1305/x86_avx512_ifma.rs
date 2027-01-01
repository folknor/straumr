//! AVX-512 IFMA multi-block Poly1305 (x86_64), in the scalar path's own
//! radix 2⁴⁴: eight consecutive 16-byte blocks sit one per 64-bit lane of a
//! `__m512i` per limb, and `vpmadd52luq`/`vpmadd52huq` produce the low and
//! high 52 bits of each 44×49-bit partial product directly - three limbs
//! instead of AVX2's five, so a block costs far fewer multiplies. Four such
//! 8-lane accumulators take the 128-byte groups round-robin and each
//! advances by `r³²` (`h = h·r³² + m`, parallel Horner), so four carry
//! chains overlap (measured on Zen 5: 0.131 → 0.117 cycles/byte going from
//! two chains to four); a final lane-wise multiply by the matching powers
//! and a horizontal sum fold them back into the scalar accumulator, with no
//! limb conversion.
//!
//! Bounds: inputs to the multiplier stay below 2⁴⁶ (`h`) and 2⁴⁹ (`20·r`),
//! inside IFMA's 52-bit operand width; each column's low halves sum below
//! 2⁵⁵ and the carry chain is the scalar one. Multiply/add/shift/mask only -
//! no secret-dependent branches or lookups. The lane power vectors are built
//! per call from `r, r², r⁴, r⁸, r¹⁶, r³²` with six vector multiplies (no
//! table to store, copy or wipe in the state).
//!
//! Pinned to the scalar path by a differential test over every length in
//! `0..=1100`, large messages, extreme limbs and odd-sized streaming chunks.
use super::scalar;
use crate::cpu::{self, Avx512Ifma};
use core::arch::x86_64::{__m512i, __mmask8};
use straumr_base::wipe::Zeroize;

/// Below this many bytes the scalar path wins: the power vectors and the
/// fold cost more than they save (measured on Zen 5: ~1.8 vs 1.5 cycles
/// per byte at 256 bytes, 1.2 vs 1.4 at 384).
pub(super) const MIN_LEN: crate::tuning::MinBytes = crate::tuning::x86::POLY_IFMA;

/// Accumulators advancing in lockstep (each over every fourth group).
const CHAINS: usize = 4;

const M44: i64 = 0x0fff_ffff_ffff;
const M42: i64 = 0x03ff_ffff_ffff;

/// A group of eight message blocks, one per lane.
type Group = [u8; 128];

cpu::entry! { Avx512Ifma => @POLY_IFMA_BLOCKS
    /// Absorbs `groups` into `st`.
    pub(super) fn blocks(st: &mut scalar::State, groups: &[Group]) => absorb_all;
}

/// Lane mask of the lanes whose fold exponent `e = 8 − j` (for the block
/// `j` that [`load8`] places in the lane) has bit `bit` set in `e − 1`.
const fn exp_mask(bit: u32) -> __mmask8 {
    let mut m = 0;
    let mut lane = 0;
    while lane < 8 {
        let j = lane / 2 + 4 * (lane % 2);
        if ((7 - j) >> bit) & 1 == 1 {
            m |= 1 << lane;
        }
        lane += 1;
    }
    m
}

/// `20·r` per lane (the wrap-around multiples of limbs 1 and 2).
#[inline(always)]
fn times20(isa: Avx512Ifma, r: __m512i) -> __m512i {
    isa._mm512_add_epi64(isa._mm512_slli_epi64::<4>(r), isa._mm512_slli_epi64::<2>(r))
}

/// Eight consecutive full blocks as radix-2⁴⁴ limbs with the 2¹²⁸ bit.
/// Lane `2k` holds block `k`, lane `2k + 1` block `4 + k`.
#[inline(always)]
fn load8(isa: Avx512Ifma, group: &Group) -> [__m512i; 3] {
    let (halves, _) = group.as_chunks::<64>();
    let a = cpu::from_array(&halves[0]);
    let b = cpu::from_array(&halves[1]);
    let t0 = isa._mm512_unpacklo_epi64(a, b);
    let t1 = isa._mm512_unpackhi_epi64(a, b);
    let m44 = isa._mm512_set1_epi64(M44);
    [
        isa._mm512_and_si512(t0, m44),
        isa._mm512_and_si512(
            isa._mm512_or_si512(
                isa._mm512_srli_epi64::<44>(t0),
                isa._mm512_slli_epi64::<20>(t1),
            ),
            m44,
        ),
        isa._mm512_or_si512(
            isa._mm512_srli_epi64::<24>(t1),
            isa._mm512_set1_epi64(1 << 40),
        ),
    ]
}

/// Lane-wise `h·r + m mod 2¹³⁰−5` with the scalar path's carry chain.
/// `s = [20·r₁, 20·r₂]`. Output limbs: `h₀ < 2⁴⁴`, `h₁ < 2⁴⁴ + 2¹⁴`,
/// `h₂ < 2⁴²`.
#[inline(always)]
fn mul_add(
    isa: Avx512Ifma,
    h: &[__m512i; 3],
    r: &[__m512i; 3],
    s: &[__m512i; 2],
    m: &[__m512i; 3],
) -> [__m512i; 3] {
    let z = isa._mm512_setzero_si512();
    let lo = |acc, a, b| isa._mm512_madd52lo_epu64(acc, a, b);
    let hi = |acc, a, b| isa._mm512_madd52hi_epu64(acc, a, b);
    // Column k: d_k = Σ h_i·r_j over i + j ≡ k, split into the low
    // 52 bits (`l`, weight 2^(44k)) and the rest (`u`, weight
    // 2^(44k + 52)). Ordered h₂, h₀, h₁: the carry chain below
    // finishes `h₂` first and `h₁` last, so the next step's
    // multiplies can start early (measured: 0.141 → 0.131
    // cycles/byte with two chains).
    let l0 = lo(lo(lo(m[0], h[2], s[0]), h[0], r[0]), h[1], s[1]);
    let l1 = lo(lo(lo(m[1], h[2], s[1]), h[0], r[1]), h[1], r[0]);
    let l2 = lo(lo(lo(m[2], h[2], r[0]), h[0], r[2]), h[1], r[1]);
    let u0 = hi(hi(hi(z, h[2], s[0]), h[0], r[0]), h[1], s[1]);
    let u1 = hi(hi(hi(z, h[2], s[1]), h[0], r[1]), h[1], r[0]);
    let u2 = hi(hi(hi(z, h[2], r[0]), h[0], r[2]), h[1], r[1]);

    let m44 = isa._mm512_set1_epi64(M44);
    let m42 = isa._mm512_set1_epi64(M42);
    let add = |a, b| isa._mm512_add_epi64(a, b);
    // 2⁵² = 2⁴⁴·2⁸ moves `u_k` one limb up; past limb 2 the weight
    // is 2¹³⁰·2¹⁰ ≡ 5·2¹⁰.
    let l1 = add(
        l1,
        add(
            isa._mm512_srli_epi64::<44>(l0),
            isa._mm512_slli_epi64::<8>(u0),
        ),
    );
    let h0 = isa._mm512_and_si512(l0, m44);
    let l2 = add(
        l2,
        add(
            isa._mm512_srli_epi64::<44>(l1),
            isa._mm512_slli_epi64::<8>(u1),
        ),
    );
    let h1 = isa._mm512_and_si512(l1, m44);
    let c = add(
        isa._mm512_srli_epi64::<42>(l2),
        isa._mm512_slli_epi64::<10>(u2),
    );
    let h2 = isa._mm512_and_si512(l2, m42);
    let h0 = add(h0, add(c, isa._mm512_slli_epi64::<2>(c)));
    let h1 = add(h1, isa._mm512_srli_epi64::<44>(h0));
    let h0 = isa._mm512_and_si512(h0, m44);
    [h0, h1, h2]
}

/// The per-call constants: the fold powers and the stride.
struct Pow {
    /// `pw[k]` = `r^(8k + 8 − j)` per lane: what a chain owes when its
    /// final group is `k` groups before the message's last one.
    pw: [[__m512i; 3]; CHAINS],
    /// `r^(8·CHAINS)` = `r³²` in every lane and its `20·r` multiples.
    step: [__m512i; 3],
    step_s: [__m512i; 2],
}

impl Drop for Pow {
    /// Scrubs the powers of `r` (one lane of `pw[0]` is `r` itself).
    #[inline(always)]
    fn drop(&mut self) {
        cpu::wipe(self.pw.as_flattened_mut());
        cpu::wipe(&mut self.step);
        cpu::wipe(&mut self.step_s);
    }
}

#[inline(always)]
fn bcast(isa: Avx512Ifma, x: &[u64; 3]) -> [__m512i; 3] {
    core::array::from_fn(|l| isa._mm512_set1_epi64(x[l] as i64))
}

#[inline(always)]
fn mults(isa: Avx512Ifma, r: &[__m512i; 3]) -> [__m512i; 2] {
    [times20(isa, r[1]), times20(isa, r[2])]
}

/// Builds the lane power vectors. Lane `L` holds block `j(L)` of a group
/// and, in the chain holding the final group, owes `r^(8 − j)`:
/// `r · Π r^(2^i)` over the set bits `i` of `7 − j`.
#[inline(always)]
fn setup(isa: Avx512Ifma, st: &scalar::State) -> Pow {
    let z = [isa._mm512_setzero_si512(); 3];
    let mut rp = st.r_pows();
    let one = [
        isa._mm512_set1_epi64(1),
        isa._mm512_setzero_si512(),
        isa._mm512_setzero_si512(),
    ];
    let pick = |mask: __mmask8, x: &[u64; 3]| -> [__m512i; 3] {
        let b = bcast(isa, x);
        core::array::from_fn(|l| isa._mm512_mask_blend_epi64(mask, one[l], b[l]))
    };
    let x0 = pick(exp_mask(0), &rp[0]);
    let x1 = pick(exp_mask(1), &rp[1]);
    let x2 = pick(exp_mask(2), &rp[2]);
    let r1 = bcast(isa, &rp[0]);
    let x01 = mul_add(isa, &x0, &x1, &mults(isa, &x1), &z);
    let x2r = mul_add(isa, &x2, &r1, &mults(isa, &r1), &z);
    let lo_pow = mul_add(isa, &x01, &x2r, &mults(isa, &x2r), &z);
    let r8 = bcast(isa, &rp[3]);
    let r16 = bcast(isa, &rp[4]);
    let p1 = mul_add(isa, &lo_pow, &r8, &mults(isa, &r8), &z);
    let p2 = mul_add(isa, &lo_pow, &r16, &mults(isa, &r16), &z);
    let p3 = mul_add(isa, &p1, &r16, &mults(isa, &r16), &z);
    let step = bcast(isa, &rp[5]);
    let step_s = mults(isa, &step);
    rp.zeroize();
    Pow {
        pw: [lo_pow, p1, p2, p3],
        step,
        step_s,
    }
}

/// Starts a chain on each of `groups` (at most `CHAINS`; the chains left
/// over stay zero), with the running `h` joining lane 0 of chain 0
/// (block 0, the oldest).
#[inline(always)]
fn start(isa: Avx512Ifma, st: &scalar::State, groups: &[Group]) -> [[__m512i; 3]; CHAINS] {
    let mut acc = [[isa._mm512_setzero_si512(); 3]; CHAINS];
    for (x, group) in acc.iter_mut().zip(groups) {
        *x = load8(isa, group);
    }
    let h = st.h44();
    for (x, &hl) in acc[0].iter_mut().zip(h.iter()) {
        *x = isa._mm512_add_epi64(*x, isa._mm512_set_epi64(0, 0, 0, 0, 0, 0, 0, hl as i64));
    }
    acc
}

/// Advances one chain by each of `groups`, from chain 0 on.
#[inline(always)]
fn step(isa: Avx512Ifma, acc: &mut [[__m512i; 3]; CHAINS], pow: &Pow, groups: &[Group]) {
    for (x, group) in acc.iter_mut().zip(groups) {
        *x = mul_add(isa, x, &pow.step, &pow.step_s, &load8(isa, group));
    }
}

/// Folds the chains after `groups` groups in total back into `st.h`:
/// chain `c`'s last group is `(groups − 1 − c) mod CHAINS` groups before
/// the final one (a chain with no groups is zero and its power is
/// irrelevant), then every lane of every chain is summed - at most 32
/// limbs below 2⁴⁴ + 2¹⁴, far from overflow.
#[inline(always)]
fn fold(
    isa: Avx512Ifma,
    st: &mut scalar::State,
    pow: &Pow,
    acc: &[[__m512i; 3]; CHAINS],
    groups: usize,
) {
    let z = [isa._mm512_setzero_si512(); 3];
    let mut tot = cpu::Wiped(z);
    for (c, x) in acc.iter().enumerate() {
        let k = (groups + CHAINS - 1 - c) % CHAINS;
        let f = mul_add(isa, x, &pow.pw[k], &mults(isa, &pow.pw[k]), &z);
        for (t, v) in tot.iter_mut().zip(f.iter()) {
            *t = isa._mm512_add_epi64(*t, *v);
        }
    }
    let sum: [u64; 3] = core::array::from_fn(|l| isa._mm512_reduce_add_epi64(tot[l]) as u64);
    st.set_h44(sum);
}

#[inline(always)]
fn absorb_all(isa: Avx512Ifma, st: &mut scalar::State, groups: &[Group]) {
    if groups.is_empty() {
        return;
    }
    let pow = setup(isa, st);
    let (first, rest) = groups.split_at(groups.len().min(CHAINS));
    let mut acc = Chains(start(isa, st, first));
    let (rounds, last) = rest.as_chunks::<CHAINS>();
    for round in rounds {
        step(isa, &mut acc.0, &pow, round);
    }
    step(isa, &mut acc.0, &pow, last);
    fold(isa, st, &pow, &acc.0, groups.len());
}

struct Chains([[__m512i; 3]; CHAINS]);
impl Drop for Chains {
    #[inline(always)]
    fn drop(&mut self) {
        cpu::wipe(self.0.as_flattened_mut());
    }
}

/// ChaCha20-Poly1305's stitched-loop handle: absorbs 128-byte groups
/// one at a time (so the cipher can call it between its rounds) into
/// the same four chains as [`absorb_all`], and folds them back into
/// the state when finished.
///
/// Dropping it (after [`finish`](Self::finish), or on any other path
/// out of the caller) scrubs the powers of `r` and the accumulators in
/// place.
pub(in crate::cipher) struct Stitch<'a> {
    isa: Avx512Ifma,
    st: &'a mut scalar::State,
    pow: Pow,
    acc: Chains,
    groups: usize,
}

impl<'a> Stitch<'a> {
    #[inline(always)]
    pub(super) fn new(isa: Avx512Ifma, st: &'a mut scalar::State) -> Self {
        Stitch {
            isa,
            pow: setup(isa, st),
            st,
            acc: Chains([[isa._mm512_setzero_si512(); 3]; CHAINS]),
            groups: 0,
        }
    }

    /// Absorbs the next group.
    #[inline(always)]
    pub(in crate::cipher) fn absorb(&mut self, group: &Group) {
        let isa = self.isa;
        let g = self.groups;
        let c = g % CHAINS;
        if g < CHAINS {
            if g == 0 {
                self.acc.0 = start(isa, self.st, core::slice::from_ref(group));
            } else {
                self.acc.0[c] = load8(isa, group);
            }
        } else {
            let pow = &self.pow;
            self.acc.0[c] = mul_add(
                isa,
                &self.acc.0[c],
                &pow.step,
                &pow.step_s,
                &load8(isa, group),
            );
        }
        self.groups = g + 1;
    }

    /// Folds the chains back into the Poly1305 state. Call it once,
    /// last. It borrows rather than consumes the handle: taking `self`
    /// by value would move (copy) the powers and accumulators to a
    /// second stack location, and the drop-time wipe would then scrub
    /// only that copy.
    #[inline(always)]
    pub(in crate::cipher) fn finish(&mut self) {
        if self.groups != 0 {
            fold(self.isa, self.st, &self.pow, &self.acc.0, self.groups);
        }
    }
}
