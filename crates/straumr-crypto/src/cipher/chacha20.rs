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

use super::{CounterOverflow, Nonce96, aead::Progress, chacha20poly1305::OneTimeKey};

/// A payload cursor. The extra bit represents exhaustion after block u32::MAX.
/// Only one_time_key constructs the reserved zero position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BlockCounter(u64);
impl BlockCounter {
    pub(super) const PAYLOAD: Self = Self(1);
    pub(super) fn advance(self, blocks: u32) -> Self {
        Self(self.0.saturating_add(u64::from(blocks)))
    }
}

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
type Remainder<'a> = Progress<'a, (), BlockCounter>;
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use crate::cpu::Neon;
#[cfg(target_arch = "x86_64")]
use crate::cpu::{Avx, Avx2, Avx512f, Ssse3};

/// The ChaCha20 constants - the ASCII string `"expand 32-byte k"` as four
/// little-endian words (RFC 8439 §2.3).
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

use crate::zeroize::{ZeroizeOnDrop, Zeroizing};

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
/// 8439), leaving `2³² − 1` payload blocks after the one-time key. The counter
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
    fn state(&self, nonce: Nonce96, counter: BlockCounter) -> [u32; 16] {
        let mut s = [0u32; 16];
        s[0..4].copy_from_slice(&CONSTANTS);
        s[4..12].copy_from_slice(&self.key[..]);
        s[12] = counter.0 as u32;
        for (word, chunk) in s[13..16].iter_mut().zip(nonce.0.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        s
    }

    /// RFC 8439 section 2.6. Discard and wipe the unused half of block zero.
    pub(super) fn one_time_key(&self, nonce: Nonce96) -> OneTimeKey {
        let block = Zeroizing::new(self.block(nonce, BlockCounter(0)));
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&block[..32]);
        OneTimeKey(key)
    }

    /// Generates the 64-byte keystream block for `(nonce, counter)`.
    ///
    /// Both matrices are wiped, since the key is in the one and can be computed from the
    /// other. The block is as good as the key for the bytes it covers, and the caller's to wipe.
    fn block(&self, nonce: Nonce96, counter: BlockCounter) -> [u8; 64] {
        let initial = Zeroizing::new(self.state(nonce, counter));
        let mut s = Zeroizing::new(*initial);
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
    pub fn apply_keystream(&self, nonce: Nonce96, counter: BlockCounter, buf: &mut [u8]) {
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
        nonce: Nonce96,
        counter: BlockCounter,
        buf: &mut [u8],
    ) -> Result<(), CounterOverflow> {
        if buf.len() as u64 > capacity(counter) {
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
        nonce: Nonce96,
        counter: BlockCounter,
        between: &mut H,
    ) -> [core::arch::x86_64::__m512i; 16] {
        simd512::keystream16(isa, &self.key, &nonce_words(nonce), counter, between)
    }

    /// The RFC 8439 keystream XOR without the range check: the caller
    /// guarantees `counter + ⌈len/64⌉ ≤ 2³²`.
    fn xor_ctr32(&self, nonce: Nonce96, counter: BlockCounter, buf: &mut [u8]) {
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
        let Progress {
            tail,
            next: mut block_counter,
            ..
        } = match self.backend.kernel(buf.len()) {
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
            Kernel::Scalar => Progress {
                prefix: (),
                tail: buf,
                next: counter,
            },
        };
        for block in tail.chunks_mut(64) {
            let ks = Zeroizing::new(self.block(nonce, block_counter));
            for (b, k) in block.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
            block_counter = block_counter.advance(1);
        }
    }
}

/// The kernel [`ChaCha20::xor_ctr32`] picks for a buffer of `len` bytes under the
/// active CPU profile.
pub(super) fn selected_kernel(len: usize) -> &'static str {
    match Backend::detect().kernel(len) {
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
        if simd512::MIN_LEN.admits(len)
            && let Some(isa) = self.avx512f
        {
            return Kernel::Avx512f(isa);
        }
        #[cfg(target_arch = "x86_64")]
        if simd::MIN_LEN.admits(len)
            && let Some(isa) = self.avx2
        {
            return Kernel::Avx2(isa);
        }
        #[cfg(target_arch = "x86_64")]
        if xmm::MIN_LEN.admits(len)
            && let Some(isa) = self.avx
        {
            return Kernel::Avx(isa);
        }
        #[cfg(target_arch = "x86_64")]
        if xmm::MIN_LEN.admits(len)
            && let Some(isa) = self.ssse3
        {
            return Kernel::Ssse3(isa);
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        if neon::MIN_LEN.admits(len)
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

pub(super) const BLOCK_BYTES: usize = 64;
#[cfg(target_arch = "x86_64")]
pub(super) const PASS_BLOCKS: u32 = 16;
#[cfg(target_arch = "x86_64")]
pub(super) const PASS_BYTES: usize = PASS_BLOCKS as usize * BLOCK_BYTES;

/// Bytes addressable by the remaining RFC 8439 counter values, inclusive.
pub(super) const fn capacity(counter: BlockCounter) -> u64 {
    (1u64 << 32).saturating_sub(counter.0) * BLOCK_BYTES as u64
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
pub(super) mod simd512;

/// AVX2 8-way ChaCha20 keystream (x86_64). Each of the 16 state words is held in
/// a `__m256i` lane-per-block across eight consecutive block counters; the
/// quarter-round indices are identical to the scalar path (independent blocks =
/// no diagonalization). The 16- and 8-bit rotations are byte shuffles
/// (`vpshufb`), the others shift/shift/or. As in the AVX-512 kernel the blocks
/// are transposed back in registers and XORed straight into the buffer. Pinned
/// byte-for-byte by a differential test.
#[cfg(target_arch = "x86_64")]
mod simd;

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
mod xmm;

/// The three nonce words (state words 13-15).
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
struct NonceWords([u32; 3]);

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
#[inline]
fn nonce_words(nonce: Nonce96) -> NonceWords {
    NonceWords(core::array::from_fn(|i| {
        u32::from_le_bytes(nonce.0.as_chunks::<4>().0[i])
    }))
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
mod neon;

#[cfg(test)]
mod tests;
