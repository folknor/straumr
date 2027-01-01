//! AVX-512 16-way ChaCha20 keystream (x86_64). Same shape as the AVX2 kernel
//! in `x86_avx2`, with each of the 16 state words held in a `__m512i` lane-per-block
//! across sixteen consecutive counters, so one pass emits 1 KiB of keystream.
//!
//! `vprold` rotates in one instruction where AVX2 needs a shuffle or a
//! shift/shift/or trio, which matters because ChaCha20 is four rotates per
//! quarter-round and little else. The word-sliced state is turned back into
//! sixteen 64-byte blocks entirely in registers (a 4×4 32-bit transpose
//! inside each 128-bit lane, then a 4×4 transpose of the 128-bit lanes) and
//! XORed straight into the buffer; only the final partial block of a call
//! goes through a stack scratch block. A single trailing block is left to
//! the scalar path; anything longer gets a (partial) 16-way pass, which on
//! Zen 5 costs no more than an 8-way one.
//! Pinned byte-for-byte against the scalar path by a differential test.
/// Minimum input in bytes, including the partial pass.
pub(super) const MIN_LEN: crate::tuning::MinBytes = crate::tuning::x86::CHACHA_AVX512;

use super::CONSTANTS;
use super::Interleave;
use crate::cpu::{self, Avx512f};
use core::arch::x86_64::__m512i;

cpu::entry! { Avx512f => @CHACHA_SIMD512_APPLY_KEYSTREAM
    /// XORs the keystream from block `counter` into `buf`, except for a
    /// tail of at most one block, which is left for the caller's scalar
    /// loop. Returns the untouched tail and the counter to resume from.
    pub(super) fn apply_keystream{'a}[](
        key: &[u32; 8],
        nonce: super::Nonce96,
        counter: super::BlockCounter,
        buf: &'a mut [u8],
    ) -> super::Remainder<'a> => apply;
}

#[inline(always)]
fn qr(isa: Avx512f, v: &mut [__m512i; 16], a: usize, b: usize, c: usize, d: usize) {
    v[a] = isa._mm512_add_epi32(v[a], v[b]);
    v[d] = isa._mm512_rol_epi32::<16>(isa._mm512_xor_si512(v[d], v[a]));
    v[c] = isa._mm512_add_epi32(v[c], v[d]);
    v[b] = isa._mm512_rol_epi32::<12>(isa._mm512_xor_si512(v[b], v[c]));
    v[a] = isa._mm512_add_epi32(v[a], v[b]);
    v[d] = isa._mm512_rol_epi32::<8>(isa._mm512_xor_si512(v[d], v[a]));
    v[c] = isa._mm512_add_epi32(v[c], v[d]);
    v[b] = isa._mm512_rol_epi32::<7>(isa._mm512_xor_si512(v[b], v[c]));
}

/// Sixteen keystream blocks for counters `ctr..ctr + 16` (wrapping per
/// lane; lanes past the caller's range are discarded), returned in block
/// order: element `b` is the 64-byte block for counter `ctr + b`.
/// `between` runs before each double round: ChaCha20-Poly1305 stitches its
/// Poly1305 work in there; everything else passes `()`.
#[inline(always)]
pub(super) fn keystream16<H: Interleave>(
    isa: Avx512f,
    key: &[u32; 8],
    n: &super::NonceWords,
    ctr: super::BlockCounter,
    between: &mut H,
) -> [__m512i; 16] {
    #[rustfmt::skip]
        let lanes = isa._mm512_setr_epi32(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        );
    let set = |w: u32| isa._mm512_set1_epi32(w as i32);
    let ctrv = isa._mm512_add_epi32(set(ctr.0 as u32), lanes);
    let init = [
        set(CONSTANTS[0]),
        set(CONSTANTS[1]),
        set(CONSTANTS[2]),
        set(CONSTANTS[3]),
        set(key[0]),
        set(key[1]),
        set(key[2]),
        set(key[3]),
        set(key[4]),
        set(key[5]),
        set(key[6]),
        set(key[7]),
        ctrv,
        set(n.0[0]),
        set(n.0[1]),
        set(n.0[2]),
    ];
    let mut v = init;
    for i in 0..10 {
        between.step(i);
        qr(isa, &mut v, 0, 4, 8, 12);
        qr(isa, &mut v, 1, 5, 9, 13);
        qr(isa, &mut v, 2, 6, 10, 14);
        qr(isa, &mut v, 3, 7, 11, 15);
        qr(isa, &mut v, 0, 5, 10, 15);
        qr(isa, &mut v, 1, 6, 11, 12);
        qr(isa, &mut v, 2, 7, 8, 13);
        qr(isa, &mut v, 3, 4, 9, 14);
    }
    for (x, i) in v.iter_mut().zip(init.iter()) {
        *x = isa._mm512_add_epi32(*x, *i);
    }

    // Stage 1: per 4-word group `g`, a 4×4 32-bit transpose inside
    // each 128-bit lane. `t[g][j]`'s lane `k` is then words
    // `4g..4g+4` of block `4k + j`.
    let mut t = [[isa._mm512_setzero_si512(); 4]; 4];
    for g in 0..4 {
        let (a, b, c, d) = (v[4 * g], v[4 * g + 1], v[4 * g + 2], v[4 * g + 3]);
        let ab_lo = isa._mm512_unpacklo_epi32(a, b);
        let ab_hi = isa._mm512_unpackhi_epi32(a, b);
        let cd_lo = isa._mm512_unpacklo_epi32(c, d);
        let cd_hi = isa._mm512_unpackhi_epi32(c, d);
        t[g][0] = isa._mm512_unpacklo_epi64(ab_lo, cd_lo);
        t[g][1] = isa._mm512_unpackhi_epi64(ab_lo, cd_lo);
        t[g][2] = isa._mm512_unpacklo_epi64(ab_hi, cd_hi);
        t[g][3] = isa._mm512_unpackhi_epi64(ab_hi, cd_hi);
    }
    // Stage 2: for each `j`, transpose the 4×4 grid of 128-bit lanes
    // (`g` × `k`), giving block `4k + j` as lanes `g = 0..4`.
    let mut out = [isa._mm512_setzero_si512(); 16];
    for j in 0..4 {
        let x0 = isa._mm512_shuffle_i32x4::<0x44>(t[0][j], t[1][j]);
        let x1 = isa._mm512_shuffle_i32x4::<0xee>(t[0][j], t[1][j]);
        let y0 = isa._mm512_shuffle_i32x4::<0x44>(t[2][j], t[3][j]);
        let y1 = isa._mm512_shuffle_i32x4::<0xee>(t[2][j], t[3][j]);
        out[j] = isa._mm512_shuffle_i32x4::<0x88>(x0, y0);
        out[4 + j] = isa._mm512_shuffle_i32x4::<0xdd>(x0, y0);
        out[8 + j] = isa._mm512_shuffle_i32x4::<0x88>(x1, y1);
        out[12 + j] = isa._mm512_shuffle_i32x4::<0xdd>(x1, y1);
    }
    out
}

/// XORs one full 16-block pass of keystream into `pass`.
#[inline(always)]
pub(in crate::cipher) fn xor_pass(
    isa: Avx512f,
    ks: &[__m512i; 16],
    pass: &mut [u8; super::PASS_BYTES],
) {
    for (block, k) in pass.as_chunks_mut::<64>().0.iter_mut().zip(ks) {
        xor_block(isa, *k, block);
    }
}

#[inline(always)]
fn xor_block(isa: Avx512f, k: __m512i, block: &mut [u8; 64]) {
    let data = cpu::from_array(block);
    cpu::to_array(block, isa._mm512_xor_si512(data, k));
}

/// What of this lives in memory: the state (`init`, whose words 4..12 are
/// the key broadcast across lanes, and the pre-feed-forward `v`) and a
/// full pass's keystream stay in registers, so they have no named home to
/// scrub; what the register allocator spills of them goes to slots of its
/// own choosing that no source-level store can address. Giving them a
/// caller-owned home instead was tried and rejected on the generated
/// code: LLVM still copies the hot values out to its own spill slots (so
/// the copies outlive the wipe), and in the ChaCha20-Poly1305 stitched
/// loop the state is then loaded and stored through the home on every
/// double round. The one thing that does live in a named array is the
/// keystream of a partial pass, and that is wiped, once per call.
/// Scrubbing the spills too would take clearing the dead frame after the
/// kernel returns.
#[inline(always)]
fn apply<'a>(
    isa: Avx512f,
    key: &[u32; 8],
    nonce: super::Nonce96,
    counter: super::BlockCounter,
    buf: &'a mut [u8],
) -> super::Remainder<'a> {
    let n = super::nonce_words(nonce);
    let mut ctr = counter;
    let (passes, mut rest) = buf.as_chunks_mut::<{ super::PASS_BYTES }>();
    for pass in passes {
        let ks = keystream16(isa, key, &n, ctr, &mut ());
        xor_pass(isa, &ks, pass);
        ctr = ctr.advance(16);
    }
    let rest_len = rest.len();
    if MIN_LEN.admits(rest_len) {
        // A partial pass: every whole block it covers, plus the
        // final partial block through a scratch block.
        let ks = cpu::Wiped(keystream16(isa, key, &n, ctr, &mut ()));
        let (blocks, tail) = rest.as_chunks_mut::<64>();
        for (block, k) in blocks.iter_mut().zip(ks.iter()) {
            xor_block(isa, *k, block);
        }
        if !tail.is_empty() {
            let mut tmp = [0u8; 64];
            cpu::to_array(&mut tmp, ks[rest_len / 64]);
            for (d, k) in tail.iter_mut().zip(tmp.iter()) {
                *d ^= *k;
            }
            straumr_base::wipe::Zeroize::zeroize(&mut tmp);
        }
        ctr = ctr.advance(rest_len.div_ceil(64) as u32);
        rest = &mut [];
    }
    super::Progress {
        prefix: (),
        tail: rest,
        next: ctr,
    }
}
