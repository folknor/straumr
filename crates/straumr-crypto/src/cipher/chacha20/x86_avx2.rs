//! AVX2 8-way ChaCha20 keystream (x86_64). Each of the 16 state words is held in
//! a `__m256i` lane-per-block across eight consecutive block counters; the
//! quarter-round indices are identical to the scalar path (independent blocks =
//! no diagonalization). The 16- and 8-bit rotations are byte shuffles
//! (`vpshufb`), the others shift/shift/or. As in the AVX-512 kernel the blocks
//! are transposed back in registers and XORed straight into the buffer. Pinned
//! byte-for-byte by a differential test.
/// Minimum input in bytes, including the partial pass.
pub(super) const MIN_LEN: crate::tuning::MinBytes = crate::tuning::x86::CHACHA_AVX2;

use super::CONSTANTS;
use crate::cpu::{self, Avx2};
use core::arch::x86_64::__m256i;

cpu::entry! { Avx2 => @CHACHA_SIMD_APPLY_KEYSTREAM
    /// XORs the keystream from block `counter` into `buf`, except for a
    /// tail of at most two blocks, which is left for the caller's scalar
    /// loop. Returns the untouched tail and the counter to resume from.
    pub(super) fn apply_keystream{'a}[](
        key: &[u32; 8],
        nonce: super::Nonce96,
        counter: super::BlockCounter,
        buf: &'a mut [u8],
    ) -> super::Remainder<'a> => apply;
}

/// Rotate-left each 32-bit lane by `N` (with `M = 32 - N`).
#[inline(always)]
fn rol<const N: i32, const M: i32>(isa: Avx2, x: __m256i) -> __m256i {
    isa._mm256_or_si256(isa._mm256_slli_epi32::<N>(x), isa._mm256_srli_epi32::<M>(x))
}

#[inline(always)]
fn qr(
    isa: Avx2,
    v: &mut [__m256i; 16],
    [r16, r8]: [__m256i; 2],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    v[a] = isa._mm256_add_epi32(v[a], v[b]);
    v[d] = isa._mm256_shuffle_epi8(isa._mm256_xor_si256(v[d], v[a]), r16);
    v[c] = isa._mm256_add_epi32(v[c], v[d]);
    v[b] = rol::<12, 20>(isa, isa._mm256_xor_si256(v[b], v[c]));
    v[a] = isa._mm256_add_epi32(v[a], v[b]);
    v[d] = isa._mm256_shuffle_epi8(isa._mm256_xor_si256(v[d], v[a]), r8);
    v[c] = isa._mm256_add_epi32(v[c], v[d]);
    v[b] = rol::<7, 25>(isa, isa._mm256_xor_si256(v[b], v[c]));
}

/// Eight keystream blocks for counters `ctr..ctr + 8`, in block order:
/// elements `2b` and `2b + 1` are the two halves of block `b`.
#[inline(always)]
fn keystream8(
    isa: Avx2,
    key: &[u32; 8],
    n: &super::NonceWords,
    ctr: super::BlockCounter,
) -> [__m256i; 16] {
    #[rustfmt::skip]
        let r16 = isa._mm256_setr_epi8(
            2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
            2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        );
    #[rustfmt::skip]
        let r8 = isa._mm256_setr_epi8(
            3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
            3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        );
    let set = |w: u32| isa._mm256_set1_epi32(w as i32);
    let ctrv = isa._mm256_add_epi32(
        set(ctr.0 as u32),
        isa._mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7),
    );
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
    for _ in 0..10 {
        qr(isa, &mut v, [r16, r8], 0, 4, 8, 12);
        qr(isa, &mut v, [r16, r8], 1, 5, 9, 13);
        qr(isa, &mut v, [r16, r8], 2, 6, 10, 14);
        qr(isa, &mut v, [r16, r8], 3, 7, 11, 15);
        qr(isa, &mut v, [r16, r8], 0, 5, 10, 15);
        qr(isa, &mut v, [r16, r8], 1, 6, 11, 12);
        qr(isa, &mut v, [r16, r8], 2, 7, 8, 13);
        qr(isa, &mut v, [r16, r8], 3, 4, 9, 14);
    }
    for (x, i) in v.iter_mut().zip(init.iter()) {
        *x = isa._mm256_add_epi32(*x, *i);
    }

    // 4×4 32-bit transpose inside each 128-bit lane: `t[g][j]`'s lane
    // `k` is words `4g..4g+4` of block `4k + j`.
    let mut t = [[isa._mm256_setzero_si256(); 4]; 4];
    for g in 0..4 {
        let (a, b, c, d) = (v[4 * g], v[4 * g + 1], v[4 * g + 2], v[4 * g + 3]);
        let ab_lo = isa._mm256_unpacklo_epi32(a, b);
        let ab_hi = isa._mm256_unpackhi_epi32(a, b);
        let cd_lo = isa._mm256_unpacklo_epi32(c, d);
        let cd_hi = isa._mm256_unpackhi_epi32(c, d);
        t[g][0] = isa._mm256_unpacklo_epi64(ab_lo, cd_lo);
        t[g][1] = isa._mm256_unpackhi_epi64(ab_lo, cd_lo);
        t[g][2] = isa._mm256_unpacklo_epi64(ab_hi, cd_hi);
        t[g][3] = isa._mm256_unpackhi_epi64(ab_hi, cd_hi);
    }
    let mut out = [isa._mm256_setzero_si256(); 16];
    for j in 0..4 {
        // Block j: words 0..8 from lane 0 of groups 0/1, 8..16 from
        // lane 0 of groups 2/3; block 4 + j likewise from lane 1.
        out[2 * j] = isa._mm256_permute2x128_si256::<0x20>(t[0][j], t[1][j]);
        out[2 * j + 1] = isa._mm256_permute2x128_si256::<0x20>(t[2][j], t[3][j]);
        out[2 * (4 + j)] = isa._mm256_permute2x128_si256::<0x31>(t[0][j], t[1][j]);
        out[2 * (4 + j) + 1] = isa._mm256_permute2x128_si256::<0x31>(t[2][j], t[3][j]);
    }
    out
}

#[inline(always)]
fn xor_half(isa: Avx2, k: __m256i, half: &mut [u8; 32]) {
    let data = cpu::from_array(half);
    cpu::to_array(half, isa._mm256_xor_si256(data, k));
}

/// With sixteen registers this kernel spills more of its state than the
/// AVX-512 one; see there for what the wipe can and cannot reach.
#[inline(always)]
fn apply<'a>(
    isa: Avx2,
    key: &[u32; 8],
    nonce: super::Nonce96,
    counter: super::BlockCounter,
    buf: &'a mut [u8],
) -> super::Remainder<'a> {
    let n = super::nonce_words(nonce);
    let mut ctr = counter;
    let (passes, mut rest) = buf.as_chunks_mut::<512>();
    for pass in passes {
        let ks = keystream8(isa, key, &n, ctr);
        for (half, k) in pass.as_chunks_mut::<32>().0.iter_mut().zip(ks) {
            xor_half(isa, k, half);
        }
        ctr = ctr.advance(8);
    }
    let rest_len = rest.len();
    if MIN_LEN.admits(rest_len) {
        let ks = cpu::Wiped(keystream8(isa, key, &n, ctr));
        let (halves, tail) = rest.as_chunks_mut::<32>();
        for (half, k) in halves.iter_mut().zip(ks.iter()) {
            xor_half(isa, *k, half);
        }
        if !tail.is_empty() {
            let mut tmp = [0u8; 32];
            cpu::to_array(&mut tmp, ks[rest_len / 32]);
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
