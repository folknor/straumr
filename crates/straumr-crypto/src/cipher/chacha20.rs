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
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use crate::cpu::Neon;
#[cfg(target_arch = "x86_64")]
use crate::cpu::{Avx, Avx2, Avx512f, Ssse3};

/// The ChaCha20 constants - the ASCII string `"expand 32-byte k"` as four
/// little-endian words (RFC 8439 §2.3).
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

use crate::zeroize::{ZeroizeOnDrop, Zeroizing};

/// Best-effort wipe of what the scalar path leaves behind for each block: the
/// state matrices of [`ChaCha20::block`] and the keystream made from them.
///
/// Every ChaCha20 state matrix embeds the 256-bit key, and raw keystream is
/// key-equivalent for the bytes it covers - neither should be left behind in a
/// dead stack frame for a later caller to read.
///
/// This is deliberately **not** [`crate::zeroize::Zeroize`]: it runs once
/// per 64 bytes on the scalar path, and volatile stores are never merged into
/// the vector stores the plain assignment compiles to - measured for the
/// matrices at ~7% of that kernel's throughput. `Zeroize`'s word-at-a-time path
/// narrows the gap but cannot close it, since this is per-block rather than
/// per-operation.
///
/// That is the whole of the exception, and `brokkr.toml` holds the crate's
/// symmetric code to it. A plain store and `black_box` promise nothing, so
/// what is wiped once per call uses `Zeroize` or `cpu::wipe`: the tails of the
/// wide kernels here, and the powers and stripes of Poly1305, whose cost is a
/// few words per message and not per block.
#[inline]
fn wipe_block<T: Copy + Default, const N: usize>(block: &mut [T; N]) {
    *block = [T::default(); N];
    let _ = core::hint::black_box(block); // measured: per-block wipe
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
/// # Counter overflow
///
/// State word 12 holds the block counter and words 13..=15 the nonce (RFC
/// 8439), so one (key, nonce) pair covers `2³²` blocks, 256 GiB. The counter
/// never wraps silently, because a wrapped counter replays keystream already
/// used for this (key, nonce): [`apply_keystream`](ChaCha20::apply_keystream)
/// panics there and [`try_apply_keystream`](ChaCha20::try_apply_keystream)
/// returns [`CounterOverflow`]. The check happens before any byte is touched,
/// so on error the buffer is unchanged.
#[derive(Clone)]
pub struct ChaCha20 {
    backend: Backend,
    key: Zeroizing<[u32; 8]>,
}

impl ZeroizeOnDrop for ChaCha20 {}

impl ChaCha20 {
    /// Creates a ChaCha20 cipher from a 32-byte key.
    pub fn new(key: &Zeroizing<[u8; 32]>) -> Self {
        let mut k = Zeroizing::new([0u32; 8]);
        for (word, chunk) in k.iter_mut().zip(key.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        ChaCha20 {
            key: k,
            backend: Backend::detect(),
        }
    }

    /// Builds the initial state matrix for a nonce and block counter.
    fn state(&self, nonce: &[u8; 12], counter: u32) -> [u32; 16] {
        let mut s = [0u32; 16];
        s[0..4].copy_from_slice(&CONSTANTS);
        s[4..12].copy_from_slice(&self.key[..]);
        s[12] = counter;
        for (word, chunk) in s[13..16].iter_mut().zip(nonce.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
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
        for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let word = s[i].wrapping_add(initial[i]);
            *chunk = word.to_le_bytes();
        }
        // `initial[4..12]` is the key; `s` is the pre-feed-forward state
        // (key-equivalent for this block).
        wipe_block(&mut initial);
        wipe_block(&mut s);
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
    /// instead.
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

    /// ChaCha20-Poly1305's stitched loop: sixteen keystream blocks from
    /// `counter`, with `between` run between double rounds.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(super) fn keystream16<H: Interleave>(
        &self,
        isa: crate::cpu::Avx512f,
        nonce: &[u8; 12],
        counter: u32,
        between: &mut H,
    ) -> [core::arch::x86_64::__m512i; 16] {
        simd512::keystream16(isa, &self.key, &nonce_words(nonce), counter, between)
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
        // The scalar loop is the whole path on every other CPU. Every choice
        // here depends only on the CPU and the public buffer length.
        let (done, mut block_counter) = match self.backend.kernel(buf.len()) {
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx512f(isa) => simd512::apply_keystream(isa, &self.key, nonce, counter, buf),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2(isa) => simd::apply_keystream(isa, &self.key, nonce, counter, buf),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx(isa) => xmm::apply_avx(isa, &self.key, nonce, counter, buf),
            #[cfg(target_arch = "x86_64")]
            Kernel::Ssse3(isa) => xmm::apply_ssse3(isa, &self.key, nonce, counter, buf),
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Kernel::Neon(isa) => neon::apply_keystream(isa, &self.key, nonce, counter, buf),
            Kernel::Scalar => (0, counter),
        };
        for block in buf[done..].chunks_mut(64) {
            let mut ks = self.block(nonce, block_counter);
            for (b, k) in block.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
            wipe_block(&mut ks);
            block_counter = block_counter.wrapping_add(1);
        }
    }
}

/// The kernel [`ChaCha20::xor_ctr32`] picks for a long buffer under the
/// active CPU profile.
#[cfg(straumr_bench)]
pub(super) fn bench_kernel() -> &'static str {
    match Backend::detect().kernel(usize::MAX) {
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx512f(_) => "avx512-16way",
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx2(_) => "avx2-8way",
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx(_) => "avx-4way",
        #[cfg(target_arch = "x86_64")]
        Kernel::Ssse3(_) => "ssse3-4way",
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        Kernel::Neon(_) => "neon-4way",
        Kernel::Scalar => "scalar",
    }
}

#[derive(Clone)]
struct Backend {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    neon: Option<Neon>,
    #[cfg(target_arch = "x86_64")]
    ssse3: Option<Ssse3>,
    #[cfg(target_arch = "x86_64")]
    avx: Option<Avx>,
    #[cfg(target_arch = "x86_64")]
    avx2: Option<Avx2>,
    #[cfg(target_arch = "x86_64")]
    avx512f: Option<Avx512f>,
}

enum Kernel {
    #[cfg(target_arch = "x86_64")]
    Avx512f(Avx512f),
    #[cfg(target_arch = "x86_64")]
    Avx2(Avx2),
    #[cfg(target_arch = "x86_64")]
    Avx(Avx),
    #[cfg(target_arch = "x86_64")]
    Ssse3(Ssse3),
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    Neon(Neon),
    Scalar,
}

impl Backend {
    fn detect() -> Self {
        Self {
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            neon: Neon::get(),
            #[cfg(target_arch = "x86_64")]
            ssse3: Ssse3::get(),
            #[cfg(target_arch = "x86_64")]
            avx: Avx::get(),
            #[cfg(target_arch = "x86_64")]
            avx2: Avx2::get(),
            #[cfg(target_arch = "x86_64")]
            avx512f: Avx512f::get(),
        }
    }

    #[inline]
    fn kernel(&self, len: usize) -> Kernel {
        #[cfg(target_arch = "x86_64")]
        if len > simd512::MAX_TAIL
            && let Some(isa) = self.avx512f
        {
            return Kernel::Avx512f(isa);
        }
        #[cfg(target_arch = "x86_64")]
        if len > simd::MAX_TAIL
            && let Some(isa) = self.avx2
        {
            return Kernel::Avx2(isa);
        }
        #[cfg(target_arch = "x86_64")]
        if len > xmm::MAX_TAIL
            && let Some(isa) = self.avx
        {
            return Kernel::Avx(isa);
        }
        #[cfg(target_arch = "x86_64")]
        if len > xmm::MAX_TAIL
            && let Some(isa) = self.ssse3
        {
            return Kernel::Ssse3(isa);
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        if len > neon::MAX_TAIL
            && let Some(isa) = self.neon
        {
            return Kernel::Neon(isa);
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_feature = "neon")
        )))]
        let _ = len;
        Kernel::Scalar
    }
}

/// Whether `len` bytes starting at block `counter` stay within RFC 8439's
/// 32-bit counter (`counter + ⌈len/64⌉ ≤ 2³²`).
#[inline]
fn ietf_fits(counter: u32, len: usize) -> bool {
    u64::from(counter) + len.div_ceil(64) as u64 <= 1u64 << 32
}

/// Work run between the double rounds of a 16-block pass, so that its
/// instructions fill the slots the rounds leave idle. A trait and not a
/// closure because its step must be inlined into the rounds: an outlined call
/// there spills the whole cipher state.
#[cfg(target_arch = "x86_64")]
pub(super) trait Interleave {
    /// Runs before double round `round`, `0..10`.
    fn step(&mut self, round: usize);
}

/// Nothing to interleave.
#[cfg(target_arch = "x86_64")]
impl Interleave for () {
    #[inline(always)]
    fn step(&mut self, _: usize) {}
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
pub(super) mod simd512 {
    /// Maximum scalar tail in bytes. The first longer input enters this kernel.
    pub(super) const MAX_TAIL: usize = 64;

    use super::CONSTANTS;
    use super::Interleave;
    use crate::cpu::{self, Avx512f};
    use core::arch::x86_64::__m512i;

    cpu::entry! { Avx512f =>
        /// XORs the keystream from block `counter` into `buf`, except for a
        /// tail of at most one block, which is left for the caller's scalar
        /// loop. Returns the bytes done and the counter to resume from.
        pub(super) fn apply_keystream(
            key: &[u32; 8],
            nonce: &[u8; 12],
            counter: u32,
            buf: &mut [u8],
        ) -> (usize, u32) => apply;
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
        n: &[u32; 3],
        ctr: u32,
        between: &mut H,
    ) -> [__m512i; 16] {
        #[rustfmt::skip]
            let lanes = isa._mm512_setr_epi32(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            );
        let set = |w: u32| isa._mm512_set1_epi32(w as i32);
        let ctrv = isa._mm512_add_epi32(set(ctr), lanes);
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
    pub(in crate::cipher) fn xor_pass(isa: Avx512f, ks: &[__m512i; 16], pass: &mut [u8; 1024]) {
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
    fn apply(
        isa: Avx512f,
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        let n = super::nonce_words(nonce);
        let mut ctr = counter;
        let len = buf.len();
        let (passes, rest) = buf.as_chunks_mut::<1024>();
        for pass in passes {
            let ks = keystream16(isa, key, &n, ctr, &mut ());
            xor_pass(isa, &ks, pass);
            ctr = ctr.wrapping_add(16);
        }
        let rest_len = rest.len();
        let mut done = len - rest_len;
        if rest_len > MAX_TAIL {
            // A partial pass: every whole block it covers, plus the
            // final partial block through a scratch block.
            let mut ks = keystream16(isa, key, &n, ctr, &mut ());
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
                crate::zeroize::Zeroize::zeroize(&mut tmp);
            }
            // Indexed by a run-time block count, so unlike a full pass's
            // (consumed from registers) this pass's 1 KiB of raw
            // keystream is an array in the frame, lanes past the end of
            // the buffer included.
            cpu::wipe(&mut ks);
            done = len;
            ctr = ctr.wrapping_add(rest_len.div_ceil(64) as u32);
        }
        (done, ctr)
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
mod simd {
    /// Maximum scalar tail in bytes. The first longer input enters this kernel.
    pub(super) const MAX_TAIL: usize = 128;

    use super::CONSTANTS;
    use crate::cpu::{self, Avx2};
    use core::arch::x86_64::__m256i;

    cpu::entry! { Avx2 =>
        /// XORs the keystream from block `counter` into `buf`, except for a
        /// tail of at most two blocks, which is left for the caller's scalar
        /// loop. Returns the bytes done and the counter to resume from.
        pub(super) fn apply_keystream(
            key: &[u32; 8],
            nonce: &[u8; 12],
            counter: u32,
            buf: &mut [u8],
        ) -> (usize, u32) => apply;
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
    fn keystream8(isa: Avx2, key: &[u32; 8], n: &[u32; 3], ctr: u32) -> [__m256i; 16] {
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
        let ctrv = isa._mm256_add_epi32(set(ctr), isa._mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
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
    fn apply(
        isa: Avx2,
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        let n = super::nonce_words(nonce);
        let mut ctr = counter;
        let len = buf.len();
        let (passes, rest) = buf.as_chunks_mut::<512>();
        for pass in passes {
            let ks = keystream8(isa, key, &n, ctr);
            for (half, k) in pass.as_chunks_mut::<32>().0.iter_mut().zip(ks) {
                xor_half(isa, k, half);
            }
            ctr = ctr.wrapping_add(8);
        }
        let rest_len = rest.len();
        let mut done = len - rest_len;
        if rest_len > MAX_TAIL {
            let mut ks = keystream8(isa, key, &n, ctr);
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
                crate::zeroize::Zeroize::zeroize(&mut tmp);
            }
            // An array in the frame here (see the AVX-512 kernel): this
            // pass's 512 bytes of raw keystream. Once per call.
            cpu::wipe(&mut ks);
            done = len;
            ctr = ctr.wrapping_add(rest_len.div_ceil(64) as u32);
        }
        (done, ctr)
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
mod xmm {
    /// Maximum scalar tail in bytes. The first longer input enters this kernel.
    pub(super) const MAX_TAIL: usize = 128;

    use super::CONSTANTS;
    use crate::cpu::{self, Avx, Ssse3};
    use core::arch::x86_64::__m128i;

    cpu::entry! { Ssse3 =>
        /// Applies the keystream to as much of `buf` as the kernel covers and
        /// returns `(bytes done, next block counter)`. The remainder is at
        /// most 128 bytes, left for the caller's scalar loop (a 4-wide pass
        /// for a tail that short would mostly compute discarded blocks).
        pub(super) fn apply_ssse3(
            key: &[u32; 8],
            nonce: &[u8; 12],
            counter: u32,
            buf: &mut [u8],
        ) -> (usize, u32) => body;
    }
    cpu::entry! { Avx =>
        /// Applies the keystream to as much of `buf` as the kernel covers and
        /// returns `(bytes done, next block counter)`. The remainder is at
        /// most 128 bytes, left for the caller's scalar loop (a 4-wide pass
        /// for a tail that short would mostly compute discarded blocks).
        pub(super) fn apply_avx(
            key: &[u32; 8],
            nonce: &[u8; 12],
            counter: u32,
            buf: &mut [u8],
        ) -> (usize, u32) => body_avx;
    }

    #[inline(always)]
    fn body_avx(
        isa: Avx,
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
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
    fn init4(isa: Ssse3, key: &[u32; 8], n: &[u32; 3], ctr: u32) -> [__m128i; 16] {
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
            isa._mm_add_epi32(set(ctr), isa._mm_setr_epi32(0, 1, 2, 3)),
            set(n[0]),
            set(n[1]),
            set(n[2]),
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
    fn body(
        isa: Ssse3,
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        let n = super::nonce_words(nonce);
        let mut ctr = counter;
        // Outside the loop so that one wipe at the end covers them; every
        // pass overwrites them fully.
        let mut init = [isa._mm_setzero_si128(); 16];
        let mut v = init;
        let len = buf.len();
        let (passes, rest) = buf.as_chunks_mut::<256>();
        let mut done = len - rest.len();
        for pass in passes {
            init = init4(isa, key, &n, ctr);
            v = init;
            rounds(isa, &mut v);
            emit4::<true>(isa, &v, &init, pass);
            ctr = ctr.wrapping_add(4);
        }
        // Tail of three or four blocks (129..256 bytes): a 4-block set
        // into scratch, XORed as far as needed. Blocks past the end of
        // `buf` are computed and discarded, so a counter wrap they could
        // incur is harmless.
        if rest.len() > MAX_TAIL {
            init = init4(isa, key, &n, ctr);
            v = init;
            rounds(isa, &mut v);
            let mut ks = [0u8; 256];
            emit4::<false>(isa, &v, &init, &mut ks);
            for (dst, k) in rest.iter_mut().zip(ks.iter()) {
                *dst ^= *k;
            }
            crate::zeroize::Zeroize::zeroize(&mut ks);
            done = len;
            ctr = ctr.wrapping_add(rest.len().div_ceil(64) as u32);
        }
        // `init[4..12]` is the key broadcast across lanes and `v` the
        // pre-feed-forward state (key-equivalent).
        cpu::wipe(&mut v);
        cpu::wipe(&mut init);
        (done, ctr)
    }
}

/// The three nonce words (state words 13-15).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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
/// two instructions instead of the shift/shift/or trio. NEON is probed at run
/// time because it is not baseline on every aarch64 target
/// (`aarch64-unknown-none-softfloat` has no FP/SIMD unit enabled). The
/// module is also compiled out unless the target enables `neon` at all: on a
/// soft-float ABI, rustc rejects `#[target_feature(enable = "neon")]`. Pinned
/// byte-for-byte to the scalar path by a differential test over every length
/// in `0..=1024` and beyond.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    /// Maximum scalar tail in bytes. The first longer input enters this kernel.
    pub(super) const MAX_TAIL: usize = 128;

    use super::CONSTANTS;
    use crate::cpu::{self, Neon};
    use core::arch::aarch64::{uint8x16_t, uint32x4_t};

    cpu::entry! { Neon =>
        /// Applies the keystream to as much of `buf` as the wide kernels cover
        /// and returns `(bytes done, next block counter)`. The remainder is at
        /// most 128 bytes, left for the caller's scalar loop (for a tail that
        /// short, a 4-wide pass would mostly compute discarded blocks).
        pub(super) fn apply_keystream(
            key: &[u32; 8],
            nonce: &[u8; 12],
            counter: u32,
            buf: &mut [u8],
        ) -> (usize, u32) => apply;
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
    fn init4(isa: Neon, key: &[u32; 8], n: &[u32; 3], ctr: u32) -> [uint32x4_t; 16] {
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
            isa.vaddq_u32(isa.vdupq_n_u32(ctr), lanes),
            isa.vdupq_n_u32(n[0]),
            isa.vdupq_n_u32(n[1]),
            isa.vdupq_n_u32(n[2]),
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
    fn apply(
        isa: Neon,
        key: &[u32; 8],
        nonce: &[u8; 12],
        counter: u32,
        buf: &mut [u8],
    ) -> (usize, u32) {
        let n = super::nonce_words(nonce);
        let tbl = cpu::from_array(&[3u8, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14]);

        let mut ctr = counter;
        let len = buf.len();
        // The two state sets live outside the loops so that one wipe at
        // the end covers them; every pass fully overwrites them.
        let mut ia = [isa.vdupq_n_u32(0); 16];
        let mut ib = ia;
        let mut a = ia;
        let mut b = ib;

        // Eight blocks per pass: two independent 4-block sets whose round
        // computations interleave.
        let (sets, rest) = buf.as_chunks_mut::<256>();
        let mut done = len - rest.len();
        let (pairs, odd) = sets.as_chunks_mut::<2>();
        for [first, second] in pairs {
            ia = init4(isa, key, &n, ctr);
            ib = init4(isa, key, &n, ctr.wrapping_add(4));
            a = ia;
            b = ib;
            for _ in 0..10 {
                double_round(isa, &mut a, tbl);
                double_round(isa, &mut b, tbl);
            }
            emit4::<true>(isa, &a, &ia, first);
            emit4::<true>(isa, &b, &ib, second);
            ctr = ctr.wrapping_add(8);
        }
        // At most one more full 4-block set.
        for set in odd {
            ia = init4(isa, key, &n, ctr);
            a = ia;
            for _ in 0..10 {
                double_round(isa, &mut a, tbl);
            }
            emit4::<true>(isa, &a, &ia, set);
            ctr = ctr.wrapping_add(4);
        }
        // Tail of three or four blocks (129..256 bytes): generate a
        // 4-block set into scratch and XOR what is needed. Blocks past the
        // end of `buf` are computed and discarded, so the counter wrap
        // they could incur is harmless.
        if rest.len() > MAX_TAIL {
            ia = init4(isa, key, &n, ctr);
            a = ia;
            for _ in 0..10 {
                double_round(isa, &mut a, tbl);
            }
            let mut ks = [0u8; 256];
            emit4::<false>(isa, &a, &ia, &mut ks);
            for (dst, k) in rest.iter_mut().zip(ks.iter()) {
                *dst ^= *k;
            }
            crate::zeroize::Zeroize::zeroize(&mut ks);
            done = len;
            ctr = ctr.wrapping_add(rest.len().div_ceil(64) as u32);
        }
        // The key broadcast across lanes, and key-equivalent state.
        cpu::wipe(&mut a);
        cpu::wipe(&mut ia);
        // The second set is only written by the 8-way loop (a public
        // length condition).
        if len >= 512 {
            cpu::wipe(&mut b);
            cpu::wipe(&mut ib);
        }
        (done, ctr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_test_support::from_hex;

    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ))]
    #[test]
    fn vector_state_is_wiped() {
        crate::cpu::levels::at_every_level("chacha20 wipes", || {
            let cipher = ChaCha20::new(&crate::Zeroizing::new([0; 32]));
            let minimum = match cipher.backend.kernel(192) {
                #[cfg(target_arch = "x86_64")]
                Kernel::Avx512f(_) | Kernel::Avx2(_) => 16,
                #[cfg(target_arch = "x86_64")]
                Kernel::Avx(_) | Kernel::Ssse3(_) => 32,
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                Kernel::Neon(_) => 32,
                Kernel::Scalar => return,
            };
            // Three blocks force a partial pass on both wide kernels.
            let mut buf = [0; 192];
            let wiped = crate::cpu::count_wiped(|| cipher.apply_keystream(&[0; 12], 0, &mut buf));
            assert!(wiped >= minimum);
        });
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

    /// Every wide keystream this CPU has, called directly and not only the
    /// one the dispatcher would pick, must equal the scalar block path for
    /// every length in `0..=1100` and for multi-pass buffers, including
    /// partial blocks and partial passes, and across counter values near the
    /// 32-bit boundary.
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ))]
    #[test]
    fn every_kernel_matches_scalar() {
        use alloc::vec::Vec;
        type Kernel<'a> = &'a dyn Fn(&[u32; 8], &[u8; 12], u32, &mut [u8]) -> (usize, u32);
        // Name, the longest tail it may leave to the scalar loop, the kernel.
        let mut kernels: Vec<(&str, usize, Kernel<'_>)> = Vec::new();
        macro_rules! kernel {
            ($token:ident, $tail:expr, $name:literal, $entry:path) => {
                let token = crate::cpu::$token::get();
                let run = |key: &[u32; 8], nonce: &[u8; 12], ctr: u32, buf: &mut [u8]| {
                    $entry(token.unwrap(), key, nonce, ctr, buf)
                };
                if crate::cpu::report_kernel(
                    "chacha20",
                    &concat!($name, " kernel vs scalar"),
                    token.is_some(),
                ) {
                    kernels.push(($name, $tail, &run));
                }
            };
        }
        #[cfg(target_arch = "x86_64")]
        kernel!(
            Ssse3,
            super::xmm::MAX_TAIL,
            "ssse3 4-wide",
            super::xmm::apply_ssse3
        );
        #[cfg(target_arch = "x86_64")]
        kernel!(
            Avx,
            super::xmm::MAX_TAIL,
            "avx 4-wide",
            super::xmm::apply_avx
        );
        #[cfg(target_arch = "x86_64")]
        kernel!(
            Avx2,
            super::simd::MAX_TAIL,
            "avx2 8-wide",
            super::simd::apply_keystream
        );
        #[cfg(target_arch = "x86_64")]
        kernel!(
            Avx512f,
            super::simd512::MAX_TAIL,
            "avx512 16-wide",
            super::simd512::apply_keystream
        );
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        kernel!(
            Neon,
            super::neon::MAX_TAIL,
            "neon 2x4-wide",
            super::neon::apply_keystream
        );

        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(3));
        let c = ChaCha20::new(&crate::Zeroizing::new(key));
        // Finishes `w[done..]` block by block from counter `ctr`.
        let scalar = |w: &mut [u8], done: usize, mut ctr: u32| {
            for block in w[done..].chunks_mut(64) {
                for (b, k) in block.iter_mut().zip(c.block(&nonce, ctr)) {
                    *b ^= k;
                }
                ctr = ctr.wrapping_add(1);
            }
        };
        for len in (0usize..=1100).chain([1500, 2047, 4096 + 7, 16384 + 5, 65536 + 33]) {
            for &ctr in &[0u32, 1, 100, u32::MAX - 20, u32::MAX - 16] {
                // Skip combinations that would legitimately overflow the counter.
                if !ietf_fits(ctr, len) {
                    continue;
                }
                let base: Vec<u8> = (0..len).map(|i| (i * 31 + 9) as u8).collect();
                let mut want = base.clone();
                scalar(&mut want, 0, ctr);
                for (name, max_tail, kernel) in &kernels {
                    let mut w = base.clone();
                    let (done, next) = kernel(&c.key, &nonce, ctr, &mut w);
                    if len <= *max_tail {
                        assert_eq!(done, 0, "{name} entered below threshold");
                    }
                    assert!(len - done <= *max_tail, "{name} tail len={len} done={done}");
                    assert_eq!(
                        next,
                        ctr.wrapping_add(done.div_ceil(64) as u32),
                        "{name} ctr"
                    );
                    scalar(&mut w, done, next);
                    assert_eq!(w, want, "{name} len={len} ctr={ctr}");
                }
            }
        }
    }

    /// The dispatched cipher against the scalar blocks at every capability
    /// level, over lengths either side of every kernel's threshold and pass.
    #[test]
    fn dispatch_matches_scalar_at_every_level() {
        let ran = crate::cpu::levels::at_every_level("chacha20", || {
            rfc8439_encryption();
            ietf_matches_libsodium();
            let c = ChaCha20::new(&crate::Zeroizing::new([7; 32]));
            let nonce = [9; 12];
            for len in [
                0, 63, 64, 65, 128, 129, 192, 256, 257, 511, 512, 513, 640, 1023, 1024, 1089, 4133,
            ] {
                let mut want = std::vec![0x5a_u8; len];
                let mut got = want.clone();
                for (i, block) in want.chunks_mut(64).enumerate() {
                    for (b, k) in block.iter_mut().zip(c.block(&nonce, 3 + i as u32)) {
                        *b ^= k;
                    }
                }
                c.apply_keystream(&nonce, 3, &mut got);
                assert_eq!(got, want, "len={len}");
            }
        });
        #[cfg(target_arch = "x86_64")]
        ran.expect("westmere", "xmm::apply_ssse3")
            .expect("sandybridge", "xmm::apply_avx")
            .expect("haswell", "simd::apply_keystream")
            .expect("avx512f-only", "simd512::apply_keystream");
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        ran.expect("neon-only", "neon::apply_keystream");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = ran;
    }
}
