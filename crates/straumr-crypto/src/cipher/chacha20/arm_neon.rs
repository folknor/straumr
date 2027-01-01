//! NEON 4-way ChaCha20 keystream (aarch64), two independent 4-block sets per
//! pass so one set's eight quarter-round dependency chains overlap with the
//! other's. Each of the 16 state words is a `uint32x4_t` holding one
//! consecutive block counter per lane, so the quarter-round indices are the
//! scalar ones and no diagonalisation is needed; the lane-to-block transpose
//! at the end is two `trn1`/`trn2` levels per 4-word group.
//!
//! Rotations: `<<< 16` is a `rev32.16` (swap halves), `<<< 8` a byte shuffle
//! (`tbl`), and `<<< 12` / `<<< 7` a shift plus shift-right-insert (`sri`),
//! two instructions instead of the shift/shift/or trio. Pinned
//! byte-for-byte to the scalar path by a differential test over every length
//! in `0..=1024` and beyond.
/// Minimum input in bytes, including the partial pass.
pub(super) const MIN_LEN: crate::tuning::MinBytes = crate::tuning::CHACHA_NEON;

use super::CONSTANTS;
use crate::cpu::{self, Neon};
use core::arch::aarch64::{uint8x16_t, uint32x4_t};

cpu::entry! { Neon => @CHACHA_NEON_APPLY_KEYSTREAM
    /// Applies the keystream to as much of `buf` as the wide kernels cover
    /// and returns `(untouched tail, next block counter)`. The remainder is at
    /// most 128 bytes, left for the caller's scalar loop (for a tail that
    /// short, a 4-wide pass would mostly compute discarded blocks).
    pub(super) fn apply_keystream{'a}[](
        key: &[u32; 8],
        nonce: super::Nonce96,
        counter: super::BlockCounter,
        buf: &'a mut [u8],
    ) -> super::Remainder<'a> => apply;
}

#[inline(always)]
fn rot16(isa: Neon, x: uint32x4_t) -> uint32x4_t {
    isa.vreinterpretq_u32_u16(isa.vrev32q_u16(isa.vreinterpretq_u16_u32(x)))
}

#[inline(always)]
fn rot12(isa: Neon, x: uint32x4_t) -> uint32x4_t {
    isa.vsriq_n_u32::<20>(isa.vshlq_n_u32::<12>(x), x)
}

#[inline(always)]
fn rot8(isa: Neon, x: uint32x4_t, tbl: uint8x16_t) -> uint32x4_t {
    isa.vreinterpretq_u32_u8(isa.vqtbl1q_u8(isa.vreinterpretq_u8_u32(x), tbl))
}

#[inline(always)]
fn rot7(isa: Neon, x: uint32x4_t) -> uint32x4_t {
    isa.vsriq_n_u32::<25>(isa.vshlq_n_u32::<7>(x), x)
}

#[inline(always)]
fn qr(
    isa: Neon,
    v: &mut [uint32x4_t; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    tbl: uint8x16_t,
) {
    v[a] = isa.vaddq_u32(v[a], v[b]);
    v[d] = rot16(isa, isa.veorq_u32(v[d], v[a]));
    v[c] = isa.vaddq_u32(v[c], v[d]);
    v[b] = rot12(isa, isa.veorq_u32(v[b], v[c]));
    v[a] = isa.vaddq_u32(v[a], v[b]);
    v[d] = rot8(isa, isa.veorq_u32(v[d], v[a]), tbl);
    v[c] = isa.vaddq_u32(v[c], v[d]);
    v[b] = rot7(isa, isa.veorq_u32(v[b], v[c]));
}

/// One double round (column round, then diagonal round) on a 4-block set.
#[inline(always)]
fn double_round(isa: Neon, v: &mut [uint32x4_t; 16], tbl: uint8x16_t) {
    qr(isa, v, 0, 4, 8, 12, tbl);
    qr(isa, v, 1, 5, 9, 13, tbl);
    qr(isa, v, 2, 6, 10, 14, tbl);
    qr(isa, v, 3, 7, 11, 15, tbl);
    qr(isa, v, 0, 5, 10, 15, tbl);
    qr(isa, v, 1, 6, 11, 12, tbl);
    qr(isa, v, 2, 7, 8, 13, tbl);
    qr(isa, v, 3, 4, 9, 14, tbl);
}

/// The initial state for blocks `ctr .. ctr + 4`, lane = block.
#[inline(always)]
fn init4(
    isa: Neon,
    key: &[u32; 8],
    n: &super::NonceWords,
    ctr: super::BlockCounter,
) -> [uint32x4_t; 16] {
    let lanes = cpu::from_array(&[0u32, 1, 2, 3]);
    [
        isa.vdupq_n_u32(CONSTANTS[0]),
        isa.vdupq_n_u32(CONSTANTS[1]),
        isa.vdupq_n_u32(CONSTANTS[2]),
        isa.vdupq_n_u32(CONSTANTS[3]),
        isa.vdupq_n_u32(key[0]),
        isa.vdupq_n_u32(key[1]),
        isa.vdupq_n_u32(key[2]),
        isa.vdupq_n_u32(key[3]),
        isa.vdupq_n_u32(key[4]),
        isa.vdupq_n_u32(key[5]),
        isa.vdupq_n_u32(key[6]),
        isa.vdupq_n_u32(key[7]),
        isa.vaddq_u32(isa.vdupq_n_u32(ctr.0 as u32), lanes),
        isa.vdupq_n_u32(n.0[0]),
        isa.vdupq_n_u32(n.0[1]),
        isa.vdupq_n_u32(n.0[2]),
    ]
}

/// Feed-forward, transpose lane-major into four 64-byte blocks, and either
/// XOR them into `out` (`XOR`) or store the raw keystream there.
#[inline(always)]
fn emit4<const XOR: bool>(
    isa: Neon,
    v: &[uint32x4_t; 16],
    init: &[uint32x4_t; 16],
    out: &mut [u8; 256],
) {
    let out = out.as_chunks_mut::<16>().0;
    for g in 0..4 {
        let w0 = isa.vaddq_u32(v[4 * g], init[4 * g]);
        let w1 = isa.vaddq_u32(v[4 * g + 1], init[4 * g + 1]);
        let w2 = isa.vaddq_u32(v[4 * g + 2], init[4 * g + 2]);
        let w3 = isa.vaddq_u32(v[4 * g + 3], init[4 * g + 3]);
        // 4×4 transpose of 32-bit lanes: row i = words 4g..4g+4 of
        // block i.
        let t0 = isa.vreinterpretq_u64_u32(isa.vtrn1q_u32(w0, w1));
        let t1 = isa.vreinterpretq_u64_u32(isa.vtrn2q_u32(w0, w1));
        let t2 = isa.vreinterpretq_u64_u32(isa.vtrn1q_u32(w2, w3));
        let t3 = isa.vreinterpretq_u64_u32(isa.vtrn2q_u32(w2, w3));
        let rows = [
            isa.vreinterpretq_u8_u64(isa.vtrn1q_u64(t0, t2)),
            isa.vreinterpretq_u8_u64(isa.vtrn1q_u64(t1, t3)),
            isa.vreinterpretq_u8_u64(isa.vtrn2q_u64(t0, t2)),
            isa.vreinterpretq_u8_u64(isa.vtrn2q_u64(t1, t3)),
        ];
        for (i, r) in rows.into_iter().enumerate() {
            let q = &mut out[4 * i + g];
            let word = if XOR {
                isa.veorq_u8(cpu::from_array(q), r)
            } else {
                r
            };
            cpu::to_array(q, word);
        }
    }
}

#[inline(always)]
fn apply<'a>(
    isa: Neon,
    key: &[u32; 8],
    nonce: super::Nonce96,
    counter: super::BlockCounter,
    buf: &'a mut [u8],
) -> super::Remainder<'a> {
    let n = super::nonce_words(nonce);
    let tbl = cpu::from_array(&[3u8, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14]);

    let mut ctr = counter;
    // The two state sets live outside the loops so that one wipe at
    // the end covers them; every pass fully overwrites them.
    let mut ia = cpu::Wiped([isa.vdupq_n_u32(0); 16]);
    let mut ib = cpu::Wiped(*ia);
    let mut a = cpu::Wiped(*ia);
    let mut b = cpu::Wiped(*ib);

    // Eight blocks per pass: two independent 4-block sets whose round
    // computations interleave.
    let (sets, mut rest) = buf.as_chunks_mut::<256>();
    let (pairs, odd) = sets.as_chunks_mut::<2>();
    for [first, second] in pairs {
        *ia = init4(isa, key, &n, ctr);
        *ib = init4(isa, key, &n, ctr.advance(4));
        *a = *ia;
        *b = *ib;
        for _ in 0..10 {
            double_round(isa, &mut a, tbl);
            double_round(isa, &mut b, tbl);
        }
        emit4::<true>(isa, &a, &ia, first);
        emit4::<true>(isa, &b, &ib, second);
        ctr = ctr.advance(8);
    }
    // At most one more full 4-block set.
    for set in odd {
        *ia = init4(isa, key, &n, ctr);
        *a = *ia;
        for _ in 0..10 {
            double_round(isa, &mut a, tbl);
        }
        emit4::<true>(isa, &a, &ia, set);
        ctr = ctr.advance(4);
    }
    // Tail of three or four blocks (129..256 bytes): generate a
    // 4-block set into scratch and XOR what is needed. Blocks past the
    // end of `buf` are computed and discarded, so the counter wrap
    // they could incur is harmless.
    if MIN_LEN.admits(rest.len()) {
        *ia = init4(isa, key, &n, ctr);
        *a = *ia;
        for _ in 0..10 {
            double_round(isa, &mut a, tbl);
        }
        let mut ks = straumr_base::wipe::Zeroizing::new([0u8; 256]);
        emit4::<false>(isa, &a, &ia, &mut ks);
        for (dst, k) in rest.iter_mut().zip(ks.iter()) {
            *dst ^= *k;
        }
        ctr = ctr.advance(rest.len().div_ceil(64) as u32);
        rest = &mut [];
    }
    super::Progress {
        prefix: (),
        tail: rest,
        next: ctr,
    }
}
