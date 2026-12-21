//! The ChaCha20 stream cipher (RFC 8439 §2.4).
//!
//! ChaCha20 expands a 256-bit key, a 96-bit nonce and a 32-bit block counter
//! into a 64-byte keystream block by running 20 rounds (ten "double rounds") of
//! the quarter-round function over a 4×4 matrix of 32-bit words. The cipher is
//! inherently constant time: it is built from 32-bit add/xor/rotate with no
//! secret-dependent branches or memory indexing.
//!
//! A given (key, nonce) pair must **never** be reused with overlapping counter
//! ranges: as with any stream cipher, keystream reuse destroys confidentiality.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use super::CounterOverflow;

/// The ChaCha20 constants - the ASCII string `"expand 32-byte k"` as four
/// little-endian words (RFC 8439 §2.3).
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

use crate::zeroize::{ZeroizeOnDrop, Zeroizing};

/// Best-effort wipe of the state matrix inside [`ChaCha20::block`].
///
/// Every ChaCha20 state matrix embeds the 256-bit key, and raw keystream is
/// key-equivalent for the bytes it covers - neither should be left behind in a
/// dead stack frame for a later caller to read.
///
/// This is deliberately **not** [`crate::zeroize::Zeroize`]: `block` runs once
/// per 64 bytes on the scalar path, and volatile stores are never merged into
/// the single vector store the plain assignment compiles to - measured at ~7%
/// of that kernel's throughput. `Zeroize`'s word-at-a-time path narrows the
/// gap but cannot close it, since this is per-block rather than per-operation.
/// Per-operation wipes elsewhere in the crate (including this cipher's own
/// one-time key and Poly1305 state) do use `Zeroize`.
#[inline]
fn wipe_words(w: &mut [u32; 16]) {
    *w = [0u32; 16];
    let _ = core::hint::black_box(w);
}

/// The ChaCha20 quarter-round on four words of the state (RFC 8439 §2.1).
#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// A ChaCha20 cipher keyed with a 256-bit key.
///
/// # Variants and counter overflow
///
/// State words 12..=15 hold the block counter and the nonce; the variants
/// differ only in where the boundary between them sits:
///
/// | API | words 12..=15 | counter range | libsodium / OpenSSL |
/// | --- | --- | --- | --- |
/// | [`ChaCha20::apply_keystream`] / [`try_apply_keystream`](ChaCha20::try_apply_keystream) | `ctr32 ‖ nonce96` (RFC 8439) | `2³²` blocks (256 GiB) | `crypto_stream_chacha20_ietf_xor_ic` |
/// | [`ChaCha20::apply_keystream_djb`] / [`block_djb`](ChaCha20::block_djb) | `ctr64 ‖ nonce64` (original) | `2⁶⁴` blocks | `crypto_stream_chacha20_xor_ic` |
/// | [`ChaCha20::apply_keystream_carry`] | `ctr32 ‖ nonce96`, carry into the first nonce word | `2⁶⁴` blocks | OpenSSL `EVP_chacha20` (16-byte IV `ctr32 ‖ nonce96`) |
/// | [`XChaCha20::apply_keystream`] | HChaCha20 subkey, then `ctr64 ‖ nonce[16..24]` | `2⁶⁴` blocks | `crypto_stream_xchacha20_xor_ic` |
///
/// None of them ever wraps silently, because a wrapped counter replays
/// keystream already used for this (key, nonce):
///
/// * RFC 8439 defines no carry, so the IETF form stops at `2³²` blocks.
///   [`apply_keystream`](ChaCha20::apply_keystream) keeps its historical
///   panic there; [`try_apply_keystream`](ChaCha20::try_apply_keystream)
///   returns [`CounterOverflow`] instead (libsodium aborts the process).
/// * [`apply_keystream_carry`](ChaCha20::apply_keystream_carry) is the same
///   state layout, but when word 12 wraps it carries into word 13 - the first
///   word of the nonce - exactly as OpenSSL does. Output is identical to the
///   IETF form up to the `2³²` boundary and continues past it with what
///   OpenSSL produces. (OpenSSL lets word 13 itself wrap without further
///   carry; that is the `2⁶⁴`-block limit of this form, where it returns
///   [`CounterOverflow`].) Use it only where OpenSSL interop is the point:
///   the blocks past the boundary belong to a *different* RFC 8439 nonce.
/// * The 64-bit-counter forms carry between words 12 and 13 naturally and
///   return [`CounterOverflow`] only if the counter would pass `2⁶⁴ − 1`,
///   which needs a starting counter within a buffer's length of the top.
///
/// In every case the check happens before any byte is touched, so on error
/// the buffer is unchanged.
#[derive(Clone)]
pub struct ChaCha20 {
    key: Zeroizing<[u32; 8]>,
}

impl ZeroizeOnDrop for ChaCha20 {}

impl ChaCha20 {
    /// Creates a ChaCha20 cipher from a 32-byte key.
    pub fn new(key: &Zeroizing<[u8; 32]>) -> Self {
        let mut k = Zeroizing::new([0u32; 8]);
        for (word, chunk) in k.iter_mut().zip(key.chunks_exact(4)) {
            *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        ChaCha20 { key: k }
    }

    /// Builds the initial state matrix for a nonce and block counter.
    fn state(&self, nonce: &[u8; 12], counter: u32) -> [u32; 16] {
        let mut s = [0u32; 16];
        s[0..4].copy_from_slice(&CONSTANTS);
        s[4..12].copy_from_slice(&self.key[..]);
        s[12] = counter;
        for (word, chunk) in s[13..16].iter_mut().zip(nonce.chunks_exact(4)) {
            *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        s
    }

    /// Generates the 64-byte keystream block for `(nonce, counter)`.
    pub fn block(&self, nonce: &[u8; 12], counter: u32) -> [u8; 64] {
        let mut initial = self.state(nonce, counter);
        let mut s = initial;
        // 20 rounds = 10 double-rounds (column rounds then diagonal rounds).
        for _ in 0..10 {
            quarter_round(&mut s, 0, 4, 8, 12);
            quarter_round(&mut s, 1, 5, 9, 13);
            quarter_round(&mut s, 2, 6, 10, 14);
            quarter_round(&mut s, 3, 7, 11, 15);
            quarter_round(&mut s, 0, 5, 10, 15);
            quarter_round(&mut s, 1, 6, 11, 12);
            quarter_round(&mut s, 2, 7, 8, 13);
            quarter_round(&mut s, 3, 4, 9, 14);
        }

        let mut out = [0u8; 64];
        for (i, chunk) in out.chunks_exact_mut(4).enumerate() {
            let word = s[i].wrapping_add(initial[i]);
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        // `initial[4..12]` is the key; `s` is the pre-feed-forward state
        // (key-equivalent for this block).
        wipe_words(&mut initial);
        wipe_words(&mut s);
        out
    }

    /// XORs the keystream into `buf` in place, starting at block `counter`
    /// (RFC 8439 §2.4). The counter increments per 64-byte block.
    ///
    /// # Panics
    /// Panics if the requested operation would wrap the 32-bit block counter.
    /// RFC 8439 §2.4 caps a single ChaCha20 invocation at `2^32` blocks
    /// (256 GiB), and the AEAD wrapper at `2^32 − 1` (because counter 0 is
    /// reserved for the Poly1305 OTK). Wrapping would reuse keystream and
    /// catastrophically break confidentiality - fail loud rather than
    /// silently produce a two-time pad. Use
    /// [`try_apply_keystream`](Self::try_apply_keystream) to get an error
    /// instead, or [`apply_keystream_carry`](Self::apply_keystream_carry) for
    /// OpenSSL's carry-into-the-nonce behaviour (see the
    /// [type-level docs](ChaCha20#variants-and-counter-overflow)).
    pub fn apply_keystream(&self, nonce: &[u8; 12], counter: u32, buf: &mut [u8]) {
        self.try_apply_keystream(nonce, counter, buf)
            .expect("ChaCha20 counter overflow");
    }

    /// Fallible [`apply_keystream`](Self::apply_keystream): XORs the RFC 8439
    /// keystream into `buf` starting at block `counter`, or returns
    /// [`CounterOverflow`] - with `buf` untouched - if that would need more
    /// than the `2³² − counter` blocks left before the 32-bit counter wraps.
    /// Matches libsodium's `crypto_stream_chacha20_ietf_xor_ic`, which aborts
    /// the process in the same case.
    pub fn try_apply_keystream(
        &self,
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> Result<(), CounterOverflow> {
        if !ietf_fits(counter, buf.len()) {
            return Err(CounterOverflow);
        }
        self.xor_ctr32(nonce, counter, buf);
        Ok(())
    }

    /// ChaCha20-Poly1305's stitched loop: one 1 KiB AVX-512 pass from block
    /// `counter` over the 1024 bytes at `p`, with `hook` run between double
    /// rounds.
    ///
    /// # Safety
    /// `p` must be valid for 1024 bytes of reads and writes, the counter
    /// must not wrap within the pass, and the caller must be compiled with
    /// AVX-512F.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    #[allow(unsafe_code)]
    pub(super) unsafe fn xor_pass_avx512<H: FnMut(usize)>(
        &self,
        nonce: &[u8; 12],
        counter: u32,
        p: *mut u8,
        hook: &mut H,
    ) {
        unsafe {
            simd512::xor_pass_hooked(&self.key, &nonce_words(nonce), counter, p, hook);
        }
    }

    /// The RFC 8439 keystream XOR without the range check: the caller
    /// guarantees `counter + ⌈len/64⌉ ≤ 2³²`.
    fn xor_ctr32(&self, nonce: &[u8; 12], counter: u32, buf: &mut [u8]) {
        // On x86_64, generate the keystream many blocks at a time - ChaCha20
        // blocks are independent, so the wide layout needs no diagonal
        // shuffles. AVX-512 does sixteen blocks per pass, AVX2 eight; both are
        // byte-identical to the scalar path. A wide pass costs about the same
        // whatever share of its lanes is used (measured on Zen 5: one 16-way
        // pass ≈ 1.8 scalar blocks, one AVX2 8-way pass ≈ 2.4), so each
        // kernel hands back a tail of at most one (AVX-512) or two (AVX2)
        // blocks to the scalar loop below, and buffers that short - such as
        // the single-block Poly1305 OTK derivation - never enter a kernel.
        //
        // On aarch64 the 2×4-way NEON kernel is the normal path wherever
        // the CPU has Advanced SIMD; it is
        // not baseline on every aarch64 target (`*-softfloat` lacks it). It
        // hands back a tail of
        // up to two blocks, where a 4-wide pass would mostly compute
        // discarded blocks (measured: slower than the scalar loop up to 128
        // bytes, faster from three blocks on).
        //
        // The scalar loop is also the whole path in the constant-time
        // harness's forced-portable mode. Every choice here depends only on
        // the public buffer length.
        #[cfg(target_arch = "x86_64")]
        let (done, mut block_counter) = if buf.len() > 64 && simd512::supported() {
            simd512::apply_keystream(&self.key, nonce, counter, buf)
        } else if buf.len() > 128 && simd::supported() {
            simd::apply_keystream(&self.key, nonce, counter, buf)
        } else if buf.len() > 128
            && let Some(encoding) = xmm::supported()
        {
            xmm::apply_keystream(encoding, &self.key, nonce, counter, buf)
        } else {
            (0, counter)
        };
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        let (done, mut block_counter) = if buf.len() > 128 && neon::supported() {
            neon::apply_keystream(&self.key, nonce, counter, buf)
        } else {
            (0, counter)
        };
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_feature = "neon")
        )))]
        let (done, mut block_counter) = (0, counter);
        for block in buf[done..].chunks_mut(64) {
            let mut ks = self.block(nonce, block_counter);
            for (b, k) in block.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
            // Don't leave raw keystream for this key in the stack frame - this
            // runs on every ChaCha20 / ChaCha20-Poly1305 operation. Per-block
            // inner loop, so not `Zeroize` (see `wipe_words`).
            ks = [0u8; 64];
            let _ = core::hint::black_box(&ks);
            block_counter = block_counter.wrapping_add(1);
        }
    }
}

/// The kernel [`ChaCha20::xor_ctr32`] picks for a long buffer under the
/// active CPU profile.
#[cfg(straumr_bench)]
pub(super) fn bench_kernel() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    if simd512::supported() {
        return "avx512-16way";
    } else if simd::supported() {
        return "avx2-8way";
    } else if let Some(encoding) = xmm::supported() {
        return match encoding {
            xmm::Encoding::Avx => "avx-4way",
            xmm::Encoding::Ssse3 => "ssse3-4way",
        };
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if neon::supported() {
        return "neon-4way";
    }
    "scalar"
}

/// Whether `len` bytes starting at block `counter` stay within RFC 8439's
/// 32-bit counter (`counter + ⌈len/64⌉ ≤ 2³²`).
#[inline]
fn ietf_fits(counter: u32, len: usize) -> bool {
    u64::from(counter) + len.div_ceil(64) as u64 <= 1u64 << 32
}

/// AVX-512 16-way ChaCha20 keystream (x86_64). Same shape as the AVX2 kernel
/// below, with each of the 16 state words held in a `__m512i` lane-per-block
/// across sixteen consecutive counters, so one pass emits 1 KiB of keystream.
///
/// `vprold` rotates in one instruction where AVX2 needs a shuffle or a
/// shift/shift/or trio, which matters because ChaCha20 is four rotates per
/// quarter-round and little else. The word-sliced state is turned back into
/// sixteen 64-byte blocks entirely in registers (a 4×4 32-bit transpose
/// inside each 128-bit lane, then a 4×4 transpose of the 128-bit lanes) and
/// XORed straight into the buffer; only the final partial block of a call
/// goes through a stack scratch block. A single trailing block is left to
/// the scalar path; anything longer gets a (partial) 16-way pass, which on
/// Zen 5 costs no more than an 8-way one.
/// Pinned byte-for-byte against the scalar path by a differential test.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod simd512 {
    use super::CONSTANTS;
    use core::arch::x86_64::*;

    pub(super) fn supported() -> bool {
        crate::cpu::avx512f()
    }

    /// Best-effort wipe of vectors that live in memory: volatile stores plus
    /// a compiler fence (the contract of [`crate::zeroize::Zeroize`], which
    /// cannot take a vendor vector type), so the stores are not elided. Used
    /// once per kernel call, never per block.
    ///
    /// What it can and cannot reach: this kernel keeps the state (`init`,
    /// whose words 4..12 are the key broadcast across lanes, and the
    /// pre-feed-forward `v`) and a full pass's keystream in registers, so
    /// they have no named home to scrub; what the register allocator spills
    /// of them goes to slots of its own choosing that no source-level store
    /// can address. Giving them a caller-owned home instead was tried and
    /// rejected on the generated code: LLVM still copies the hot values out
    /// to its own spill slots (so the copies outlive the wipe), and in the
    /// ChaCha20-Poly1305 stitched loop the state is then loaded and stored
    /// through the home on every double round. The one thing that does live
    /// in a named array is the keystream of a partial pass, and that is
    /// wiped. Scrubbing the spills too would take clearing the dead frame
    /// after the kernel returns.
    #[inline(always)]
    fn wipe(v: &mut [__m512i; 16]) {
        for x in v.iter_mut() {
            // SAFETY: `x` is a live exclusive reference, and `__m512i` is
            // plain integer data for which all-zero bytes are a valid value.
            unsafe { core::ptr::write_volatile(x, core::mem::zeroed()) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    #[inline(always)]
    unsafe fn qr(v: &mut [__m512i; 16], a: usize, b: usize, c: usize, d: usize) {
        unsafe {
            v[a] = _mm512_add_epi32(v[a], v[b]);
            v[d] = _mm512_rol_epi32::<16>(_mm512_xor_si512(v[d], v[a]));
            v[c] = _mm512_add_epi32(v[c], v[d]);
            v[b] = _mm512_rol_epi32::<12>(_mm512_xor_si512(v[b], v[c]));
            v[a] = _mm512_add_epi32(v[a], v[b]);
            v[d] = _mm512_rol_epi32::<8>(_mm512_xor_si512(v[d], v[a]));
            v[c] = _mm512_add_epi32(v[c], v[d]);
            v[b] = _mm512_rol_epi32::<7>(_mm512_xor_si512(v[b], v[c]));
        }
    }

    /// Sixteen keystream blocks for counters `ctr..ctr + 16` (wrapping per
    /// lane; lanes past the caller's range are discarded), returned in block
    /// order: element `b` is the 64-byte block for counter `ctr + b`.
    /// `hook(i)` runs before double round `i` (`0..10`): ChaCha20-Poly1305
    /// stitches its Poly1305 work in there, so the two instruction streams
    /// interleave; everything else passes a no-op.
    #[inline(always)]
    unsafe fn keystream16<H: FnMut(usize)>(
        key: &[u32; 8],
        n: &[u32; 3],
        ctr: u32,
        hook: &mut H,
    ) -> [__m512i; 16] {
        unsafe {
            #[rustfmt::skip]
            let lanes = _mm512_setr_epi32(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            );
            let set = |w: u32| _mm512_set1_epi32(w as i32);
            let ctrv = _mm512_add_epi32(set(ctr), lanes);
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
                set(n[0]),
                set(n[1]),
                set(n[2]),
            ];
            let mut v = init;
            for i in 0..10 {
                hook(i);
                qr(&mut v, 0, 4, 8, 12);
                qr(&mut v, 1, 5, 9, 13);
                qr(&mut v, 2, 6, 10, 14);
                qr(&mut v, 3, 7, 11, 15);
                qr(&mut v, 0, 5, 10, 15);
                qr(&mut v, 1, 6, 11, 12);
                qr(&mut v, 2, 7, 8, 13);
                qr(&mut v, 3, 4, 9, 14);
            }
            for (x, i) in v.iter_mut().zip(init.iter()) {
                *x = _mm512_add_epi32(*x, *i);
            }

            // Stage 1: per 4-word group `g`, a 4×4 32-bit transpose inside
            // each 128-bit lane. `t[g][j]`'s lane `k` is then words
            // `4g..4g+4` of block `4k + j`.
            let mut t = [[_mm512_setzero_si512(); 4]; 4];
            for g in 0..4 {
                let (a, b, c, d) = (v[4 * g], v[4 * g + 1], v[4 * g + 2], v[4 * g + 3]);
                let ab_lo = _mm512_unpacklo_epi32(a, b);
                let ab_hi = _mm512_unpackhi_epi32(a, b);
                let cd_lo = _mm512_unpacklo_epi32(c, d);
                let cd_hi = _mm512_unpackhi_epi32(c, d);
                t[g][0] = _mm512_unpacklo_epi64(ab_lo, cd_lo);
                t[g][1] = _mm512_unpackhi_epi64(ab_lo, cd_lo);
                t[g][2] = _mm512_unpacklo_epi64(ab_hi, cd_hi);
                t[g][3] = _mm512_unpackhi_epi64(ab_hi, cd_hi);
            }
            // Stage 2: for each `j`, transpose the 4×4 grid of 128-bit lanes
            // (`g` × `k`), giving block `4k + j` as lanes `g = 0..4`.
            let mut out = [_mm512_setzero_si512(); 16];
            for j in 0..4 {
                let x0 = _mm512_shuffle_i32x4::<0x44>(t[0][j], t[1][j]);
                let x1 = _mm512_shuffle_i32x4::<0xee>(t[0][j], t[1][j]);
                let y0 = _mm512_shuffle_i32x4::<0x44>(t[2][j], t[3][j]);
                let y1 = _mm512_shuffle_i32x4::<0xee>(t[2][j], t[3][j]);
                out[j] = _mm512_shuffle_i32x4::<0x88>(x0, y0);
                out[4 + j] = _mm512_shuffle_i32x4::<0xdd>(x0, y0);
                out[8 + j] = _mm512_shuffle_i32x4::<0x88>(x1, y1);
                out[12 + j] = _mm512_shuffle_i32x4::<0xdd>(x1, y1);
            }
            out
        }
    }

    /// XORs the keystream from block `counter` into `buf`, except for a
    /// tail of at most one block, which is left for the caller's scalar
    /// loop. Returns the bytes done and the counter to resume from.
    /// XORs one full 16-block pass of keystream from block `ctr` into the
    /// 1024 bytes at `p`, calling `hook` between double rounds (see
    /// [`keystream16`]).
    ///
    /// # Safety
    /// `p` must be valid for 1024 bytes of reads and writes; the caller must
    /// be compiled with AVX-512F.
    #[inline(always)]
    pub(super) unsafe fn xor_pass_hooked<H: FnMut(usize)>(
        key: &[u32; 8],
        n: &[u32; 3],
        ctr: u32,
        p: *mut u8,
        hook: &mut H,
    ) {
        unsafe {
            let ks = keystream16(key, n, ctr, hook);
            for (b, k) in ks.iter().enumerate() {
                let q = p.add(64 * b).cast::<__m512i>();
                _mm512_storeu_si512(q, _mm512_xor_si512(_mm512_loadu_si512(q), *k));
            }
        }
    }

    pub(super) fn apply_keystream(
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        // SAFETY: `supported()` (checked by the caller) confirmed AVX-512F.
        assert!(supported());
        unsafe { apply_keystream_avx512(key, nonce, counter, buf) }
    }

    #[target_feature(enable = "avx512f")]
    unsafe fn apply_keystream_avx512(
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        unsafe {
            let n = super::nonce_words(nonce);
            let mut ctr = counter;
            let len = buf.len();
            let mut passes = buf.chunks_exact_mut(1024);
            for pass in &mut passes {
                let ks = keystream16(key, &n, ctr, &mut |_| {});
                let p = pass.as_mut_ptr();
                for (b, k) in ks.iter().enumerate() {
                    let q = p.add(64 * b).cast::<__m512i>();
                    _mm512_storeu_si512(q, _mm512_xor_si512(_mm512_loadu_si512(q), *k));
                }
                ctr = ctr.wrapping_add(16);
            }
            let rest = passes.into_remainder();
            let rest_len = rest.len();
            let mut done = len - rest_len;
            if rest_len > 64 {
                // A partial pass: every whole block it covers, plus the
                // final partial block through a scratch block.
                let mut ks = keystream16(key, &n, ctr, &mut |_| {});
                let mut blocks = rest.chunks_exact_mut(64);
                for (blk, k) in (&mut blocks).zip(ks.iter()) {
                    let q = blk.as_mut_ptr().cast::<__m512i>();
                    _mm512_storeu_si512(q, _mm512_xor_si512(_mm512_loadu_si512(q), *k));
                }
                let used = rest_len / 64;
                let tail = blocks.into_remainder();
                if !tail.is_empty() {
                    let mut tmp = [0u8; 64];
                    _mm512_storeu_si512(tmp.as_mut_ptr().cast(), ks[used]);
                    for (d, k) in tail.iter_mut().zip(tmp.iter()) {
                        *d ^= *k;
                    }
                    // Raw keystream; once per call, so the plain store plus
                    // barrier (see the scalar `block`).
                    tmp = [0u8; 64];
                    let _ = core::hint::black_box(&tmp);
                }
                // Indexed by a run-time block count, so unlike a full pass's
                // (consumed from registers) this pass's 1 KiB of raw
                // keystream is an array in the frame, lanes past the end of
                // the buffer included. Once per call.
                wipe(&mut ks);
                done = len;
                ctr = ctr.wrapping_add(rest_len.div_ceil(64) as u32);
            }
            (done, ctr)
        }
    }
}

/// AVX2 8-way ChaCha20 keystream (x86_64). Each of the 16 state words is held in
/// a `__m256i` lane-per-block across eight consecutive block counters; the
/// quarter-round indices are identical to the scalar path (independent blocks =
/// no diagonalization). The 16- and 8-bit rotations are byte shuffles
/// (`vpshufb`), the others shift/shift/or. As in the AVX-512 kernel the blocks
/// are transposed back in registers and XORed straight into the buffer. Pinned
/// byte-for-byte by a differential test.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod simd {
    use super::CONSTANTS;
    use core::arch::x86_64::*;

    pub(super) fn supported() -> bool {
        crate::cpu::avx2()
    }

    /// Best-effort wipe of vectors that live in memory (volatile stores plus
    /// a compiler fence, so they are not elided). Once per kernel call,
    /// never per block. See the AVX-512 kernel's `wipe` for what this can
    /// and cannot reach; with sixteen registers this kernel spills more of
    /// its state than that one.
    #[inline(always)]
    fn wipe(v: &mut [__m256i; 16]) {
        for x in v.iter_mut() {
            // SAFETY: `x` is a live exclusive reference, and `__m256i` is
            // plain integer data for which all-zero bytes are a valid value.
            unsafe { core::ptr::write_volatile(x, core::mem::zeroed()) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Rotate-left each 32-bit lane by `N` (with `M = 32 - N`).
    #[inline(always)]
    unsafe fn rol<const N: i32, const M: i32>(x: __m256i) -> __m256i {
        unsafe { _mm256_or_si256(_mm256_slli_epi32::<N>(x), _mm256_srli_epi32::<M>(x)) }
    }

    #[inline(always)]
    unsafe fn qr(
        v: &mut [__m256i; 16],
        r16: __m256i,
        r8: __m256i,
        a: usize,
        b: usize,
        c: usize,
        d: usize,
    ) {
        unsafe {
            v[a] = _mm256_add_epi32(v[a], v[b]);
            v[d] = _mm256_shuffle_epi8(_mm256_xor_si256(v[d], v[a]), r16);
            v[c] = _mm256_add_epi32(v[c], v[d]);
            v[b] = rol::<12, 20>(_mm256_xor_si256(v[b], v[c]));
            v[a] = _mm256_add_epi32(v[a], v[b]);
            v[d] = _mm256_shuffle_epi8(_mm256_xor_si256(v[d], v[a]), r8);
            v[c] = _mm256_add_epi32(v[c], v[d]);
            v[b] = rol::<7, 25>(_mm256_xor_si256(v[b], v[c]));
        }
    }

    /// Eight keystream blocks for counters `ctr..ctr + 8`, in block order:
    /// elements `2b` and `2b + 1` are the two halves of block `b`.
    #[inline(always)]
    unsafe fn keystream8(key: &[u32; 8], n: &[u32; 3], ctr: u32) -> [__m256i; 16] {
        unsafe {
            #[rustfmt::skip]
            let r16 = _mm256_setr_epi8(
                2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
                2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
            );
            #[rustfmt::skip]
            let r8 = _mm256_setr_epi8(
                3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
                3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
            );
            let set = |w: u32| _mm256_set1_epi32(w as i32);
            let ctrv = _mm256_add_epi32(set(ctr), _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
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
                set(n[0]),
                set(n[1]),
                set(n[2]),
            ];
            let mut v = init;
            for _ in 0..10 {
                qr(&mut v, r16, r8, 0, 4, 8, 12);
                qr(&mut v, r16, r8, 1, 5, 9, 13);
                qr(&mut v, r16, r8, 2, 6, 10, 14);
                qr(&mut v, r16, r8, 3, 7, 11, 15);
                qr(&mut v, r16, r8, 0, 5, 10, 15);
                qr(&mut v, r16, r8, 1, 6, 11, 12);
                qr(&mut v, r16, r8, 2, 7, 8, 13);
                qr(&mut v, r16, r8, 3, 4, 9, 14);
            }
            for (x, i) in v.iter_mut().zip(init.iter()) {
                *x = _mm256_add_epi32(*x, *i);
            }

            // 4×4 32-bit transpose inside each 128-bit lane: `t[g][j]`'s lane
            // `k` is words `4g..4g+4` of block `4k + j`.
            let mut t = [[_mm256_setzero_si256(); 4]; 4];
            for g in 0..4 {
                let (a, b, c, d) = (v[4 * g], v[4 * g + 1], v[4 * g + 2], v[4 * g + 3]);
                let ab_lo = _mm256_unpacklo_epi32(a, b);
                let ab_hi = _mm256_unpackhi_epi32(a, b);
                let cd_lo = _mm256_unpacklo_epi32(c, d);
                let cd_hi = _mm256_unpackhi_epi32(c, d);
                t[g][0] = _mm256_unpacklo_epi64(ab_lo, cd_lo);
                t[g][1] = _mm256_unpackhi_epi64(ab_lo, cd_lo);
                t[g][2] = _mm256_unpacklo_epi64(ab_hi, cd_hi);
                t[g][3] = _mm256_unpackhi_epi64(ab_hi, cd_hi);
            }
            let mut out = [_mm256_setzero_si256(); 16];
            for j in 0..4 {
                // Block j: words 0..8 from lane 0 of groups 0/1, 8..16 from
                // lane 0 of groups 2/3; block 4 + j likewise from lane 1.
                out[2 * j] = _mm256_permute2x128_si256::<0x20>(t[0][j], t[1][j]);
                out[2 * j + 1] = _mm256_permute2x128_si256::<0x20>(t[2][j], t[3][j]);
                out[2 * (4 + j)] = _mm256_permute2x128_si256::<0x31>(t[0][j], t[1][j]);
                out[2 * (4 + j) + 1] = _mm256_permute2x128_si256::<0x31>(t[2][j], t[3][j]);
            }
            out
        }
    }

    /// XORs the keystream from block `counter` into `buf`, except for a
    /// tail of at most two blocks, which is left for the caller's scalar
    /// loop. Returns the bytes done and the counter to resume from.
    pub(super) fn apply_keystream(
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        // SAFETY: `supported()` (checked by the caller) confirmed AVX2.
        assert!(supported());
        unsafe { apply_keystream_avx2(key, &super::nonce_words(nonce), counter, buf) }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn apply_keystream_avx2(
        key: &[u32; 8],
        n: &[u32; 3],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        unsafe {
            let mut ctr = counter;
            let len = buf.len();
            let mut passes = buf.chunks_exact_mut(512);
            for pass in &mut passes {
                let ks = keystream8(key, n, ctr);
                let p = pass.as_mut_ptr();
                for (i, k) in ks.iter().enumerate() {
                    let q = p.add(32 * i).cast::<__m256i>();
                    _mm256_storeu_si256(q, _mm256_xor_si256(_mm256_loadu_si256(q), *k));
                }
                ctr = ctr.wrapping_add(8);
            }
            let rest = passes.into_remainder();
            let rest_len = rest.len();
            let mut done = len - rest_len;
            if rest_len > 128 {
                let mut ks = keystream8(key, n, ctr);
                let mut halves = rest.chunks_exact_mut(32);
                for (h, k) in (&mut halves).zip(ks.iter()) {
                    let q = h.as_mut_ptr().cast::<__m256i>();
                    _mm256_storeu_si256(q, _mm256_xor_si256(_mm256_loadu_si256(q), *k));
                }
                let used = rest_len / 32;
                let tail = halves.into_remainder();
                if !tail.is_empty() {
                    let mut tmp = [0u8; 32];
                    _mm256_storeu_si256(tmp.as_mut_ptr().cast(), ks[used]);
                    for (d, k) in tail.iter_mut().zip(tmp.iter()) {
                        *d ^= *k;
                    }
                    // Raw keystream; once per call (see the scalar `block`).
                    tmp = [0u8; 32];
                    let _ = core::hint::black_box(&tmp);
                }
                // An array in the frame here (see the AVX-512 kernel): this
                // pass's 512 bytes of raw keystream. Once per call.
                wipe(&mut ks);
                done = len;
                ctr = ctr.wrapping_add(rest_len.div_ceil(64) as u32);
            }
            (done, ctr)
        }
    }
}

/// SSSE3 / AVX 4-way ChaCha20 keystream (x86_64), for CPUs without AVX2 -
/// Sandy Bridge and Ivy Bridge among them. The layout is the NEON kernel's:
/// each of the 16 state words is a `__m128i` holding one block counter per
/// lane, so the quarter-round indices are the scalar ones, and the lanes are
/// transposed back into blocks at the end. One 4-block set per pass, not two:
/// x86 has 16 vector registers, and one set's state already fills them.
///
/// Rotations: `<<< 16` and `<<< 8` are byte shuffles (`pshufb`), `<<< 12`
/// and `<<< 7` shift/shift/or. One body serves two entry points, compiled
/// with `ssse3` and with `avx` (the same instructions in VEX three-operand
/// form, which saves the register copies of the two-operand encoding).
/// Pinned byte-for-byte to the scalar path by a differential test under
/// each entry point.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod xmm {
    use super::CONSTANTS;
    use core::arch::x86_64::*;

    /// Which encoding to run, decided once per call from the CPU.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Encoding {
        Ssse3,
        Avx,
    }

    pub(super) fn supported() -> Option<Encoding> {
        if crate::cpu::avx() {
            Some(Encoding::Avx)
        } else if crate::cpu::ssse3() {
            Some(Encoding::Ssse3)
        } else {
            None
        }
    }

    #[inline(always)]
    unsafe fn rol<const N: i32, const M: i32>(x: __m128i) -> __m128i {
        unsafe { _mm_or_si128(_mm_slli_epi32::<N>(x), _mm_srli_epi32::<M>(x)) }
    }

    #[inline(always)]
    unsafe fn qr(
        v: &mut [__m128i; 16],
        r16: __m128i,
        r8: __m128i,
        a: usize,
        b: usize,
        c: usize,
        d: usize,
    ) {
        unsafe {
            v[a] = _mm_add_epi32(v[a], v[b]);
            v[d] = _mm_shuffle_epi8(_mm_xor_si128(v[d], v[a]), r16);
            v[c] = _mm_add_epi32(v[c], v[d]);
            v[b] = rol::<12, 20>(_mm_xor_si128(v[b], v[c]));
            v[a] = _mm_add_epi32(v[a], v[b]);
            v[d] = _mm_shuffle_epi8(_mm_xor_si128(v[d], v[a]), r8);
            v[c] = _mm_add_epi32(v[c], v[d]);
            v[b] = rol::<7, 25>(_mm_xor_si128(v[b], v[c]));
        }
    }

    /// The initial state for blocks `ctr .. ctr + 4`, lane = block.
    #[inline(always)]
    unsafe fn init4(key: &[u32; 8], n: &[u32; 3], ctr: u32) -> [__m128i; 16] {
        unsafe {
            let set = |w: u32| _mm_set1_epi32(w as i32);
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
                _mm_add_epi32(set(ctr), _mm_setr_epi32(0, 1, 2, 3)),
                set(n[0]),
                set(n[1]),
                set(n[2]),
            ]
        }
    }

    /// Twenty rounds over a 4-block set.
    #[inline(always)]
    unsafe fn rounds(v: &mut [__m128i; 16]) {
        unsafe {
            #[rustfmt::skip]
            let r16 = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
            #[rustfmt::skip]
            let r8 = _mm_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
            for _ in 0..10 {
                qr(v, r16, r8, 0, 4, 8, 12);
                qr(v, r16, r8, 1, 5, 9, 13);
                qr(v, r16, r8, 2, 6, 10, 14);
                qr(v, r16, r8, 3, 7, 11, 15);
                qr(v, r16, r8, 0, 5, 10, 15);
                qr(v, r16, r8, 1, 6, 11, 12);
                qr(v, r16, r8, 2, 7, 8, 13);
                qr(v, r16, r8, 3, 4, 9, 14);
            }
        }
    }

    /// Feed-forward, transpose lane-major into four 64-byte blocks, and either
    /// XOR them into `p` (`XOR`) or store the raw keystream there. `p` must
    /// address 256 writable bytes.
    #[inline(always)]
    unsafe fn emit4<const XOR: bool>(v: &[__m128i; 16], init: &[__m128i; 16], p: *mut u8) {
        unsafe {
            for g in 0..4 {
                let w0 = _mm_add_epi32(v[4 * g], init[4 * g]);
                let w1 = _mm_add_epi32(v[4 * g + 1], init[4 * g + 1]);
                let w2 = _mm_add_epi32(v[4 * g + 2], init[4 * g + 2]);
                let w3 = _mm_add_epi32(v[4 * g + 3], init[4 * g + 3]);
                // 4×4 transpose of 32-bit lanes: row i = words 4g..4g+4 of
                // block i.
                let lo01 = _mm_unpacklo_epi32(w0, w1);
                let hi01 = _mm_unpackhi_epi32(w0, w1);
                let lo23 = _mm_unpacklo_epi32(w2, w3);
                let hi23 = _mm_unpackhi_epi32(w2, w3);
                let rows = [
                    _mm_unpacklo_epi64(lo01, lo23),
                    _mm_unpackhi_epi64(lo01, lo23),
                    _mm_unpacklo_epi64(hi01, hi23),
                    _mm_unpackhi_epi64(hi01, hi23),
                ];
                for (i, r) in rows.iter().enumerate() {
                    let q = p.add(64 * i + 16 * g).cast::<__m128i>();
                    if XOR {
                        _mm_storeu_si128(q, _mm_xor_si128(_mm_loadu_si128(q), *r));
                    } else {
                        _mm_storeu_si128(q, *r);
                    }
                }
            }
        }
    }

    /// Scrubs a key-bearing state set: `init[4..12]` is the key broadcast
    /// across lanes and `v` the pre-feed-forward state (key-equivalent).
    #[inline(always)]
    fn wipe(v: &mut [__m128i; 16], init: &mut [__m128i; 16]) {
        for x in v.iter_mut().chain(init.iter_mut()) {
            // SAFETY: `x` is a live exclusive reference, and `__m128i` is
            // plain integer data for which all-zero bytes are a valid value.
            unsafe { core::ptr::write_volatile(x, core::mem::zeroed()) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Applies the keystream to as much of `buf` as the kernel covers and
    /// returns `(bytes done, next block counter)`. The remainder is at most
    /// 128 bytes, left for the caller's scalar loop (a 4-wide pass for a
    /// tail that short would mostly compute discarded blocks).
    pub(super) fn apply_keystream(
        encoding: Encoding,
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        let n = super::nonce_words(nonce);
        // SAFETY: each arm asserts the entry point's feature first; the
        // body's pointer arithmetic stays inside `buf` and its own scratch.
        match encoding {
            Encoding::Avx => {
                assert!(crate::cpu::avx());
                unsafe { apply_avx(key, &n, counter, buf) }
            }
            Encoding::Ssse3 => {
                assert!(crate::cpu::ssse3());
                unsafe { apply_ssse3(key, &n, counter, buf) }
            }
        }
    }

    #[target_feature(enable = "avx")]
    unsafe fn apply_avx(key: &[u32; 8], n: &[u32; 3], counter: u32, buf: &mut [u8]) -> (usize, u32) {
        unsafe { body(key, n, counter, buf) }
    }

    #[target_feature(enable = "ssse3")]
    unsafe fn apply_ssse3(
        key: &[u32; 8],
        n: &[u32; 3],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        unsafe { body(key, n, counter, buf) }
    }

    /// Inlined into each entry point, so it is compiled with that entry's
    /// features.
    #[inline(always)]
    unsafe fn body(key: &[u32; 8], n: &[u32; 3], counter: u32, buf: &mut [u8]) -> (usize, u32) {
        unsafe {
            let mut ctr = counter;
            let mut off = 0usize;
            let base = buf.as_mut_ptr();
            let len = buf.len();
            // Outside the loop so that one wipe at the end covers them; every
            // pass overwrites them fully.
            let mut init = [_mm_setzero_si128(); 16];
            let mut v = init;
            while off + 256 <= len {
                init = init4(key, n, ctr);
                v = init;
                rounds(&mut v);
                emit4::<true>(&v, &init, base.add(off));
                off += 256;
                ctr = ctr.wrapping_add(4);
            }
            // Tail of three or four blocks (129..256 bytes): a 4-block set
            // into scratch, XORed as far as needed. Blocks past the end of
            // `buf` are computed and discarded, so a counter wrap they could
            // incur is harmless.
            if off + 128 < len {
                init = init4(key, n, ctr);
                v = init;
                rounds(&mut v);
                let mut ks = [0u8; 256];
                emit4::<false>(&v, &init, ks.as_mut_ptr());
                let used = len - off;
                for (dst, k) in buf[off..].iter_mut().zip(ks.iter()) {
                    *dst ^= *k;
                }
                // Raw keystream for this key: the scalar path's barrier
                // (per call, so not `Zeroize` - see `wipe_words`).
                ks = [0u8; 256];
                let _ = core::hint::black_box(&ks);
                off = len;
                ctr = ctr.wrapping_add(used.div_ceil(64) as u32);
            }
            wipe(&mut v, &mut init);
            (off, ctr)
        }
    }
}

/// The three nonce words (state words 13-15).
#[cfg(target_arch = "x86_64")]
#[inline]
fn nonce_words(nonce: &[u8; 12]) -> [u32; 3] {
    core::array::from_fn(|i| {
        u32::from_le_bytes([
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ])
    })
}

/// NEON 4-way ChaCha20 keystream (aarch64), two independent 4-block sets per
/// pass so one set's eight quarter-round dependency chains overlap with the
/// other's. Each of the 16 state words is a `uint32x4_t` holding one
/// consecutive block counter per lane, so the quarter-round indices are the
/// scalar ones and no diagonalisation is needed; the lane-to-block transpose
/// at the end is two `trn1`/`trn2` levels per 4-word group.
///
/// Rotations: `<<< 16` is a `rev32.16` (swap halves), `<<< 8` a byte shuffle
/// (`tbl`), and `<<< 12` / `<<< 7` a shift plus shift-right-insert (`sri`),
/// two instructions instead of the shift/shift/or trio. NEON is gated on
/// [`crate::cpu::neon`] - a runtime probe - because it is not baseline on every aarch64 target
/// (`aarch64-unknown-none-softfloat` has no FP/SIMD unit enabled). The
/// module is also compiled out unless the target enables `neon` at all: on a
/// soft-float ABI, rustc rejects `#[target_feature(enable = "neon")]`. Pinned byte-for-byte to the scalar path by a
/// differential test over every length in `0..=1024` and beyond.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[allow(unsafe_code)]
mod neon {
    use super::CONSTANTS;
    use core::arch::aarch64::*;

    pub(super) fn supported() -> bool {
        crate::cpu::neon()
    }

    #[inline(always)]
    unsafe fn rot16(x: uint32x4_t) -> uint32x4_t {
        unsafe { vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x))) }
    }

    #[inline(always)]
    unsafe fn rot12(x: uint32x4_t) -> uint32x4_t {
        unsafe { vsriq_n_u32::<20>(vshlq_n_u32::<12>(x), x) }
    }

    #[inline(always)]
    unsafe fn rot8(x: uint32x4_t, tbl: uint8x16_t) -> uint32x4_t {
        unsafe { vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(x), tbl)) }
    }

    #[inline(always)]
    unsafe fn rot7(x: uint32x4_t) -> uint32x4_t {
        unsafe { vsriq_n_u32::<25>(vshlq_n_u32::<7>(x), x) }
    }

    #[inline(always)]
    unsafe fn qr(
        v: &mut [uint32x4_t; 16],
        a: usize,
        b: usize,
        c: usize,
        d: usize,
        tbl: uint8x16_t,
    ) {
        unsafe {
            v[a] = vaddq_u32(v[a], v[b]);
            v[d] = rot16(veorq_u32(v[d], v[a]));
            v[c] = vaddq_u32(v[c], v[d]);
            v[b] = rot12(veorq_u32(v[b], v[c]));
            v[a] = vaddq_u32(v[a], v[b]);
            v[d] = rot8(veorq_u32(v[d], v[a]), tbl);
            v[c] = vaddq_u32(v[c], v[d]);
            v[b] = rot7(veorq_u32(v[b], v[c]));
        }
    }

    /// One double round (column round, then diagonal round) on a 4-block set.
    #[inline(always)]
    unsafe fn double_round(v: &mut [uint32x4_t; 16], tbl: uint8x16_t) {
        unsafe {
            qr(v, 0, 4, 8, 12, tbl);
            qr(v, 1, 5, 9, 13, tbl);
            qr(v, 2, 6, 10, 14, tbl);
            qr(v, 3, 7, 11, 15, tbl);
            qr(v, 0, 5, 10, 15, tbl);
            qr(v, 1, 6, 11, 12, tbl);
            qr(v, 2, 7, 8, 13, tbl);
            qr(v, 3, 4, 9, 14, tbl);
        }
    }

    /// The initial state for blocks `ctr .. ctr + 4`, lane = block.
    #[inline(always)]
    unsafe fn init4(key: &[u32; 8], n: &[u32; 3], ctr: u32) -> [uint32x4_t; 16] {
        unsafe {
            let lanes = vld1q_u32([0u32, 1, 2, 3].as_ptr());
            [
                vdupq_n_u32(CONSTANTS[0]),
                vdupq_n_u32(CONSTANTS[1]),
                vdupq_n_u32(CONSTANTS[2]),
                vdupq_n_u32(CONSTANTS[3]),
                vdupq_n_u32(key[0]),
                vdupq_n_u32(key[1]),
                vdupq_n_u32(key[2]),
                vdupq_n_u32(key[3]),
                vdupq_n_u32(key[4]),
                vdupq_n_u32(key[5]),
                vdupq_n_u32(key[6]),
                vdupq_n_u32(key[7]),
                vaddq_u32(vdupq_n_u32(ctr), lanes),
                vdupq_n_u32(n[0]),
                vdupq_n_u32(n[1]),
                vdupq_n_u32(n[2]),
            ]
        }
    }

    /// Feed-forward, transpose lane-major into four 64-byte blocks, and either
    /// XOR them into `p` (`XOR`) or store the raw keystream there. `p` must
    /// address 256 writable bytes.
    #[inline(always)]
    unsafe fn emit4<const XOR: bool>(v: &[uint32x4_t; 16], init: &[uint32x4_t; 16], p: *mut u8) {
        unsafe {
            for g in 0..4 {
                let w0 = vaddq_u32(v[4 * g], init[4 * g]);
                let w1 = vaddq_u32(v[4 * g + 1], init[4 * g + 1]);
                let w2 = vaddq_u32(v[4 * g + 2], init[4 * g + 2]);
                let w3 = vaddq_u32(v[4 * g + 3], init[4 * g + 3]);
                // 4×4 transpose of 32-bit lanes: row i = words 4g..4g+4 of
                // block i.
                let t0 = vreinterpretq_u64_u32(vtrn1q_u32(w0, w1));
                let t1 = vreinterpretq_u64_u32(vtrn2q_u32(w0, w1));
                let t2 = vreinterpretq_u64_u32(vtrn1q_u32(w2, w3));
                let t3 = vreinterpretq_u64_u32(vtrn2q_u32(w2, w3));
                let rows = [
                    vreinterpretq_u8_u64(vtrn1q_u64(t0, t2)),
                    vreinterpretq_u8_u64(vtrn1q_u64(t1, t3)),
                    vreinterpretq_u8_u64(vtrn2q_u64(t0, t2)),
                    vreinterpretq_u8_u64(vtrn2q_u64(t1, t3)),
                ];
                for (i, r) in rows.iter().enumerate() {
                    let q = p.add(64 * i + 16 * g);
                    if XOR {
                        vst1q_u8(q, veorq_u8(vld1q_u8(q), *r));
                    } else {
                        vst1q_u8(q, *r);
                    }
                }
            }
        }
    }

    /// Scrubs a key-bearing state set: `init[4..12]` is the key broadcast
    /// across lanes and `v` the pre-feed-forward state (key-equivalent).
    #[inline(always)]
    unsafe fn wipe(v: &mut [uint32x4_t; 16], init: &mut [uint32x4_t; 16]) {
        unsafe {
            for (a, b) in v.iter_mut().zip(init.iter_mut()) {
                *a = vdupq_n_u32(0);
                *b = vdupq_n_u32(0);
            }
            let _ = core::hint::black_box(&*v);
            let _ = core::hint::black_box(&*init);
        }
    }

    /// Applies the keystream to as much of `buf` as the wide kernels cover
    /// and returns `(bytes done, next block counter)`. The remainder is at
    /// most 128 bytes, left for the caller's scalar loop (for a tail that
    /// short, a 4-wide pass would mostly compute discarded blocks).
    pub(super) fn apply_keystream(
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        // SAFETY: the only caller checks `supported()`, which established
        // NEON via `crate::cpu::neon()`, and the kernel's pointer arithmetic
        // stays inside `buf` and its own scratch.
        assert!(supported());
        unsafe { apply_keystream_neon(key, nonce, counter, buf) }
    }

    #[target_feature(enable = "neon")]
    unsafe fn apply_keystream_neon(
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        unsafe {
            let n =
                |o: usize| u32::from_le_bytes([nonce[o], nonce[o + 1], nonce[o + 2], nonce[o + 3]]);
            let n = [n(0), n(4), n(8)];
            #[rustfmt::skip]
            let tbl = vld1q_u8([3u8, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14].as_ptr());

            let mut ctr = counter;
            let mut off = 0usize;
            let base = buf.as_mut_ptr();
            let len = buf.len();

            // The two state sets live outside the loops so that one wipe at
            // the end covers them; every pass fully overwrites them.
            let mut ia = [vdupq_n_u32(0); 16];
            let mut ib = [vdupq_n_u32(0); 16];
            let mut a = ia;
            let mut b = ib;

            // Eight blocks per pass: two independent 4-block sets whose round
            // computations interleave.
            while off + 512 <= len {
                ia = init4(key, &n, ctr);
                ib = init4(key, &n, ctr.wrapping_add(4));
                a = ia;
                b = ib;
                for _ in 0..10 {
                    double_round(&mut a, tbl);
                    double_round(&mut b, tbl);
                }
                emit4::<true>(&a, &ia, base.add(off));
                emit4::<true>(&b, &ib, base.add(off + 256));
                off += 512;
                ctr = ctr.wrapping_add(8);
            }
            // One more full 4-block set, if it fits.
            if off + 256 <= len {
                ia = init4(key, &n, ctr);
                a = ia;
                for _ in 0..10 {
                    double_round(&mut a, tbl);
                }
                emit4::<true>(&a, &ia, base.add(off));
                off += 256;
                ctr = ctr.wrapping_add(4);
            }
            // Tail of three or four blocks (129..256 bytes): generate a
            // 4-block set into scratch and XOR what is needed. Blocks past the
            // end of `buf` are computed and discarded, so the counter wrap
            // they could incur is harmless.
            if off + 128 < len {
                ia = init4(key, &n, ctr);
                a = ia;
                for _ in 0..10 {
                    double_round(&mut a, tbl);
                }
                let mut ks = [0u8; 256];
                emit4::<false>(&a, &ia, ks.as_mut_ptr());
                let used = len - off;
                for (dst, k) in buf[off..].iter_mut().zip(ks.iter()) {
                    *dst ^= *k;
                }
                // Raw keystream for this key: same `black_box` barrier as the
                // scalar path (per-call, so not `Zeroize` - see `wipe_words`).
                ks = [0u8; 256];
                let _ = core::hint::black_box(&ks);
                off = len;
                ctr = ctr.wrapping_add(used.div_ceil(64) as u32);
            }
            wipe(&mut a, &mut ia);
            // The second set is only written by the 8-way loop (a public
            // length condition).
            if len >= 512 {
                wipe(&mut b, &mut ib);
            }
            (off, ctr)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::from_hex;

    /// The NEON 2×4-way keystream must equal the scalar block path for every
    /// length in `0..=1024` (partial blocks, partial 4- and 8-block groups)
    /// plus larger buffers, across counter values near the 32-bit boundary.
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    #[test]
    fn neon_matches_scalar() {
        use alloc::vec::Vec;
        if !super::neon::supported() {
            return;
        }
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(3));
        let c = ChaCha20::new(&crate::Zeroizing::new(key));
        for len in (0usize..=1024).chain([1500, 4096 + 7, 65536 + 33]) {
            for &ctr in &[0u32, 1, 100, u32::MAX - 20] {
                if (ctr as u64) + (len.div_ceil(64) as u64) > u64::from(u32::MAX) + 1 {
                    continue;
                }
                let base: Vec<u8> = (0..len).map(|i| (i * 31 + 9) as u8).collect();
                let mut scalar = base.clone();
                let mut bc = ctr;
                for block in scalar.chunks_mut(64) {
                    let ks = c.block(&nonce, bc);
                    for (b, k) in block.iter_mut().zip(ks.iter()) {
                        *b ^= *k;
                    }
                    bc = bc.wrapping_add(1);
                }
                // The kernel directly, with its scalar-finished tail: it must
                // report the right resume point and leave under 128 bytes.
                let mut w = base.clone();
                let (done, mut next) = super::neon::apply_keystream(&c.key, &nonce, ctr, &mut w);
                assert!(len - done <= 128, "neon tail len={len} done={done}");
                assert_eq!(next, ctr.wrapping_add(done.div_ceil(64) as u32));
                for block in w[done..].chunks_mut(64) {
                    let ks = c.block(&nonce, next);
                    for (b, k) in block.iter_mut().zip(ks.iter()) {
                        *b ^= *k;
                    }
                    next = next.wrapping_add(1);
                }
                assert_eq!(w, scalar, "neon len={len} ctr={ctr}");
                let mut d = base.clone();
                c.apply_keystream(&nonce, ctr, &mut d);
                assert_eq!(d, scalar, "dispatch len={len} ctr={ctr}");
            }
        }
    }

    #[test]
    fn rfc8439_block_function() {
        // RFC 8439 §2.3.2.
        let key =
            from_hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = from_hex::<12>("000000090000004a00000000");
        let c = ChaCha20::new(&crate::Zeroizing::new(key));
        let block = c.block(&nonce, 1);
        assert_eq!(
            block,
            from_hex::<64>(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
                 d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
            )
        );
    }

    #[test]
    fn rfc8439_encryption() {
        // RFC 8439 §2.4.2: encrypt the sunscreen plaintext at initial counter 1.
        let key =
            from_hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = from_hex::<12>("000000000000004a00000000");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it.";
        let mut buf = plaintext.to_vec();
        ChaCha20::new(&crate::Zeroizing::new(key)).apply_keystream(&nonce, 1, &mut buf);
        let expected = from_hex::<114>(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42874d",
        );
        assert_eq!(buf, expected);

        // Keystream is its own inverse: re-applying recovers the plaintext.
        ChaCha20::new(&crate::Zeroizing::new(key)).apply_keystream(&nonce, 1, &mut buf);
        assert_eq!(buf, plaintext);
    }

    /// Key `00..1f`, 24-byte nonce `40..57` (prefixes used for the shorter
    /// nonces) and the message `00 01 .. c7`: the inputs of the libsodium
    /// 1.0.20 / OpenSSL 3.5 cross-check vectors below.
    fn xcheck_inputs() -> ([u8; 32], [u8; 24], [u8; 200]) {
        (
            core::array::from_fn(|i| i as u8),
            core::array::from_fn(|i| 0x40 + i as u8),
            core::array::from_fn(|i| i as u8),
        )
    }

    /// `crypto_stream_chacha20_ietf_xor_ic` from libsodium.
    #[test]
    fn ietf_matches_libsodium() {
        let (key, nonce, msg) = xcheck_inputs();
        let n12: [u8; 12] = nonce[..12].try_into().unwrap();
        let mut buf = msg;
        ChaCha20::new(&crate::Zeroizing::new(key))
            .try_apply_keystream(&n12, 7, &mut buf)
            .unwrap();
        assert_eq!(
            buf,
            from_hex::<200>(
                "92a0a025fa40cbf99f10c1feac62539159a1a44e2b12eb2abe953cc1a80c23fb\
                 445d85e8adc5d6297243ac0e790af863731b8d4fe146d58d3564228a40c8c214\
                 a35b056c6f2e046319d636e931f5c2f334695b990a3e66f1d432b59ecd92733d\
                 9b48b6ef40a4ec3979ecc7997398beb1cb2e1bb636d9789c9bb821c9d95c5010\
                 8def3f7d8324304ab42e80e55ce36d4b5331ee6a5cbccab86ae2cb8764692c70\
                 8946cd0b7e926a0f8527c9e0b452391d91fbeecf4023443d9ae4c522250cb23c\
                 c87d9a723f53f1d3"
            )
        );
    }

    #[test]
    fn ietf_overflow() {
        let (key, nonce, msg) = xcheck_inputs();
        let n12: [u8; 12] = nonce[..12].try_into().unwrap();
        let c = ChaCha20::new(&crate::Zeroizing::new(key));

        // The last block of the 32-bit range is fine ...
        let mut buf = [0u8; 64];
        c.try_apply_keystream(&n12, u32::MAX, &mut buf).unwrap();
        assert_eq!(buf, c.block(&n12, u32::MAX));
        // ... one byte more is not, and leaves the buffer alone.
        let mut buf = msg;
        assert_eq!(
            c.try_apply_keystream(&n12, 0xffff_fffe, &mut buf),
            Err(CounterOverflow)
        );
        assert_eq!(buf, msg);
        let mut short = [0u8; 65];
        assert_eq!(
            c.try_apply_keystream(&n12, u32::MAX, &mut short),
            Err(CounterOverflow)
        );
    }

    /// The AVX2 8-way and AVX-512 16-way keystreams must each equal the
    /// scalar block path for every length in `0..=1100` and for multi-pass
    /// buffers, including partial blocks and partial 8-/16-block passes, and
    /// across counter values near the 32-bit boundary.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn simd_matches_scalar() {
        use alloc::vec::Vec;
        // Exercise *each* wide kernel against the scalar path, rather than
        // whichever one `apply_keystream` happens to select: on an AVX-512 host
        // the dispatcher never reaches the AVX2 kernel, so going through it
        // would leave the 8-wide path untested there (and vice versa).
        let avx2 = crate::cpu::report_kernel(
            "chacha20",
            &"avx2 8-wide kernel vs scalar",
            super::simd::supported(),
        );
        let avx512 = crate::cpu::report_kernel(
            "chacha20",
            &"avx512 16-wide kernel vs scalar",
            super::simd512::supported(),
        );
        // Both XMM entry points wherever the CPU has their feature, not only
        // the one the dispatcher would pick.
        let avx = crate::cpu::report_kernel(
            "chacha20",
            &"avx 4-wide kernel vs scalar",
            crate::cpu::avx(),
        );
        let ssse3 = crate::cpu::report_kernel(
            "chacha20",
            &"ssse3 4-wide kernel vs scalar",
            crate::cpu::ssse3(),
        );
        if !(avx2 || avx512 || avx || ssse3) {
            return;
        }
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(3));
        let c = ChaCha20::new(&crate::Zeroizing::new(key));
        // Every length up to 1100 bytes (partial blocks, partial 8- and
        // 16-block passes, and the AVX-512 kernel's hand-off of tails of at
        // most 512 bytes to the AVX2 kernel), then multi-pass buffers.
        for len in (0usize..=1100).chain([1500, 2047, 4096 + 7, 16384 + 5, 65536 + 33]) {
            for &ctr in &[0u32, 1, 100, u32::MAX - 20, u32::MAX - 16] {
                // Skip combinations that would legitimately overflow the counter.
                if (ctr as u64) + (len.div_ceil(64) as u64) > u64::from(u32::MAX) + 1 {
                    continue;
                }
                let base: Vec<u8> = (0..len).map(|i| (i * 31 + 9) as u8).collect();
                // Scalar reference, block by block.
                let mut scalar = base.clone();
                let mut bc = ctr;
                for block in scalar.chunks_mut(64) {
                    let ks = c.block(&nonce, bc);
                    for (b, k) in block.iter_mut().zip(ks.iter()) {
                        *b ^= *k;
                    }
                    bc = bc.wrapping_add(1);
                }
                // Each wide kernel, called directly, with its scalar-finished
                // tail: it must report the right resume point and leave at
                // most `max_tail` bytes.
                let check = |name: &str, max_tail: usize, f: &dyn Fn(&mut [u8]) -> (usize, u32)| {
                    let mut w = base.clone();
                    let (done, mut next) = f(&mut w);
                    assert!(len - done <= max_tail, "{name} tail len={len} done={done}");
                    assert_eq!(
                        next,
                        ctr.wrapping_add(done.div_ceil(64) as u32),
                        "{name} ctr"
                    );
                    for block in w[done..].chunks_mut(64) {
                        let ks = c.block(&nonce, next);
                        for (b, k) in block.iter_mut().zip(ks.iter()) {
                            *b ^= *k;
                        }
                        next = next.wrapping_add(1);
                    }
                    assert_eq!(w, scalar, "{name} len={len} ctr={ctr}");
                };
                if super::simd::supported() {
                    check("avx2", 128, &|w| {
                        super::simd::apply_keystream(&c.key, &nonce, ctr, w)
                    });
                }
                if super::simd512::supported() {
                    check("avx512", 64, &|w| {
                        super::simd512::apply_keystream(&c.key, &nonce, ctr, w)
                    });
                }
                for (name, encoding, has) in [
                    ("avx", super::xmm::Encoding::Avx, avx),
                    ("ssse3", super::xmm::Encoding::Ssse3, ssse3),
                ] {
                    if has {
                        check(name, 128, &|w| {
                            super::xmm::apply_keystream(encoding, &c.key, &nonce, ctr, w)
                        });
                    }
                }
                // ...and the dispatcher, which must agree with both.
                let mut simd = base.clone();
                c.apply_keystream(&nonce, ctr, &mut simd);
                assert_eq!(simd, scalar, "dispatch len={len} ctr={ctr}");
            }
        }
    }
}
