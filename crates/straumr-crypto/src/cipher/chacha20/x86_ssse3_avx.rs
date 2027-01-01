//! SSSE3 / AVX 4-way ChaCha20 keystream (x86_64), for CPUs without AVX2 -
//! Sandy Bridge and Ivy Bridge among them. The layout is the NEON kernel's:
//! each of the 16 state words is a `__m128i` holding one block counter per
//! lane, so the quarter-round indices are the scalar ones, and the lanes are
//! transposed back into blocks at the end. One 4-block set per pass, not two:
//! x86 has 16 vector registers, and one set's state already fills them.
//!
//! Rotations: `<<< 16` and `<<< 8` are byte shuffles (`pshufb`), `<<< 12`
//! and `<<< 7` shift/shift/or. One body serves two entry points, compiled
//! with `ssse3` and with `avx` (the same instructions in VEX three-operand
//! form, which saves the register copies of the two-operand encoding).
//! Pinned byte-for-byte to the scalar path by a differential test under
//! each entry point.
/// Minimum input in bytes, including the partial pass.
pub(super) const MIN_LEN: crate::tuning::MinBytes = crate::tuning::x86::CHACHA_XMM;

use super::CONSTANTS;
use crate::cpu::{self, Avx, Ssse3};
use core::arch::x86_64::__m128i;

cpu::entry! { Ssse3 => @CHACHA_XMM_APPLY_SSSE3
    /// Applies the keystream to as much of `buf` as the kernel covers and
    /// returns `(untouched tail, next block counter)`. The remainder is at
    /// most 128 bytes, left for the caller's scalar loop (a 4-wide pass
    /// for a tail that short would mostly compute discarded blocks).
    pub(super) fn apply_ssse3{'a}[](
        key: &[u32; 8],
        nonce: super::Nonce96,
        counter: super::BlockCounter,
        buf: &'a mut [u8],
    ) -> super::Remainder<'a> => body;
}
cpu::entry! { Avx => @CHACHA_XMM_APPLY_AVX
    /// Applies the keystream to as much of `buf` as the kernel covers and
    /// returns `(untouched tail, next block counter)`. The remainder is at
    /// most 128 bytes, left for the caller's scalar loop (a 4-wide pass
    /// for a tail that short would mostly compute discarded blocks).
    pub(super) fn apply_avx{'a}[](
        key: &[u32; 8],
        nonce: super::Nonce96,
        counter: super::BlockCounter,
        buf: &'a mut [u8],
    ) -> super::Remainder<'a> => body_avx;
}

#[inline(always)]
fn body_avx<'a>(
    isa: Avx,
    key: &[u32; 8],
    nonce: super::Nonce96,
    counter: super::BlockCounter,
    buf: &'a mut [u8],
) -> super::Remainder<'a> {
    body(*isa, key, nonce, counter, buf)
}

#[inline(always)]
fn rol<const N: i32, const M: i32>(isa: Ssse3, x: __m128i) -> __m128i {
    isa._mm_or_si128(isa._mm_slli_epi32::<N>(x), isa._mm_srli_epi32::<M>(x))
}

#[inline(always)]
fn qr(
    isa: Ssse3,
    v: &mut [__m128i; 16],
    [r16, r8]: [__m128i; 2],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    v[a] = isa._mm_add_epi32(v[a], v[b]);
    v[d] = isa._mm_shuffle_epi8(isa._mm_xor_si128(v[d], v[a]), r16);
    v[c] = isa._mm_add_epi32(v[c], v[d]);
    v[b] = rol::<12, 20>(isa, isa._mm_xor_si128(v[b], v[c]));
    v[a] = isa._mm_add_epi32(v[a], v[b]);
    v[d] = isa._mm_shuffle_epi8(isa._mm_xor_si128(v[d], v[a]), r8);
    v[c] = isa._mm_add_epi32(v[c], v[d]);
    v[b] = rol::<7, 25>(isa, isa._mm_xor_si128(v[b], v[c]));
}

/// The initial state for blocks `ctr .. ctr + 4`, lane = block.
#[inline(always)]
fn init4(
    isa: Ssse3,
    key: &[u32; 8],
    n: &super::NonceWords,
    ctr: super::BlockCounter,
) -> [__m128i; 16] {
    let set = |w: u32| isa._mm_set1_epi32(w as i32);
    [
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
        isa._mm_add_epi32(set(ctr.0 as u32), isa._mm_setr_epi32(0, 1, 2, 3)),
        set(n.0[0]),
        set(n.0[1]),
        set(n.0[2]),
    ]
}

/// Twenty rounds over a 4-block set.
#[inline(always)]
fn rounds(isa: Ssse3, v: &mut [__m128i; 16]) {
    #[rustfmt::skip]
        let r16 = isa._mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    #[rustfmt::skip]
        let r8 = isa._mm_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    for _ in 0..10 {
        qr(isa, v, [r16, r8], 0, 4, 8, 12);
        qr(isa, v, [r16, r8], 1, 5, 9, 13);
        qr(isa, v, [r16, r8], 2, 6, 10, 14);
        qr(isa, v, [r16, r8], 3, 7, 11, 15);
        qr(isa, v, [r16, r8], 0, 5, 10, 15);
        qr(isa, v, [r16, r8], 1, 6, 11, 12);
        qr(isa, v, [r16, r8], 2, 7, 8, 13);
        qr(isa, v, [r16, r8], 3, 4, 9, 14);
    }
}

/// Feed-forward, transpose lane-major into four 64-byte blocks, and either
/// XOR them into `out` (`XOR`) or store the raw keystream there.
#[inline(always)]
fn emit4<const XOR: bool>(
    isa: Ssse3,
    v: &[__m128i; 16],
    init: &[__m128i; 16],
    out: &mut [u8; 256],
) {
    let out = out.as_chunks_mut::<16>().0;
    for g in 0..4 {
        let w0 = isa._mm_add_epi32(v[4 * g], init[4 * g]);
        let w1 = isa._mm_add_epi32(v[4 * g + 1], init[4 * g + 1]);
        let w2 = isa._mm_add_epi32(v[4 * g + 2], init[4 * g + 2]);
        let w3 = isa._mm_add_epi32(v[4 * g + 3], init[4 * g + 3]);
        // 4×4 transpose of 32-bit lanes: row i = words 4g..4g+4 of
        // block i.
        let lo01 = isa._mm_unpacklo_epi32(w0, w1);
        let hi01 = isa._mm_unpackhi_epi32(w0, w1);
        let lo23 = isa._mm_unpacklo_epi32(w2, w3);
        let hi23 = isa._mm_unpackhi_epi32(w2, w3);
        let rows = [
            isa._mm_unpacklo_epi64(lo01, lo23),
            isa._mm_unpackhi_epi64(lo01, lo23),
            isa._mm_unpacklo_epi64(hi01, hi23),
            isa._mm_unpackhi_epi64(hi01, hi23),
        ];
        for (i, r) in rows.into_iter().enumerate() {
            let q = &mut out[4 * i + g];
            let word = if XOR {
                isa._mm_xor_si128(cpu::from_array(q), r)
            } else {
                r
            };
            cpu::to_array(q, word);
        }
    }
}

/// Inlined into each entry point, so it is compiled with that entry's
/// features.
#[inline(always)]
fn body<'a>(
    isa: Ssse3,
    key: &[u32; 8],
    nonce: super::Nonce96,
    counter: super::BlockCounter,
    buf: &'a mut [u8],
) -> super::Remainder<'a> {
    let n = super::nonce_words(nonce);
    let mut ctr = counter;
    // Outside the loop so that one wipe at the end covers them; every
    // pass overwrites them fully.
    let mut init = cpu::Wiped([isa._mm_setzero_si128(); 16]);
    let mut v = cpu::Wiped(*init);
    let (passes, mut rest) = buf.as_chunks_mut::<256>();
    for pass in passes {
        *init = init4(isa, key, &n, ctr);
        *v = *init;
        rounds(isa, &mut v);
        emit4::<true>(isa, &v, &init, pass);
        ctr = ctr.advance(4);
    }
    // Tail of three or four blocks (129..256 bytes): a 4-block set
    // into scratch, XORed as far as needed. Blocks past the end of
    // `buf` are computed and discarded, so a counter wrap they could
    // incur is harmless.
    if MIN_LEN.admits(rest.len()) {
        *init = init4(isa, key, &n, ctr);
        *v = *init;
        rounds(isa, &mut v);
        let mut ks = straumr_base::wipe::Zeroizing::new([0u8; 256]);
        emit4::<false>(isa, &v, &init, &mut ks);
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
