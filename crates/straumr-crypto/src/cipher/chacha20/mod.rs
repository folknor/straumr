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

use super::{Nonce96, open_guard::Progress, poly1305::OneTimeKey};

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

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
type Remainder<'a> = Progress<'a, (), BlockCounter>;
#[cfg(target_arch = "aarch64")]
use crate::cpu::Neon;
#[cfg(target_arch = "x86_64")]
use crate::cpu::{Avx, Avx2, Avx512f, Ssse3};

/// The ChaCha20 constants - the ASCII string `"expand 32-byte k"` as four
/// little-endian words (RFC 8439 §2.3).
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

use crate::kernels::Selection;
use straumr_base::wipe::Zeroizing;

mod portable;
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

crate::secret_type!(ChaCha20, key);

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
        x86_avx512f::keystream16(isa, &self.key, &nonce_words(nonce), counter, between)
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
        // On aarch64 the 2×4-way NEON kernel is the normal path. It hands
        // back a tail of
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
        } = match self.backend.for_len(buf.len()) {
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx512f(isa) => {
                x86_avx512f::apply_keystream(isa, &self.key, nonce, counter, buf)
            }
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2(isa) => x86_avx2::apply_keystream(isa, &self.key, nonce, counter, buf),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx(isa) => x86_ssse3_avx::apply_avx(isa, &self.key, nonce, counter, buf),
            #[cfg(target_arch = "x86_64")]
            Kernel::Ssse3(isa) => x86_ssse3_avx::apply_ssse3(isa, &self.key, nonce, counter, buf),
            #[cfg(target_arch = "aarch64")]
            Kernel::Neon(isa) => arm_neon::apply_keystream(isa, &self.key, nonce, counter, buf),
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

/// What a message of `len` bytes runs on, under a key made now.
pub(crate) fn selected(len: usize) -> Selection {
    match Backend::detect().for_len(len) {
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx512f(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx2(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Ssse3(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "aarch64")]
        Kernel::Neon(isa) => Selection::of(Some(isa)),
        Kernel::Scalar => Selection::Portable,
    }
}

/// The best kernel that the CPU has. Each proves the weaker ones, which the messages
/// take that are too short for it.
#[derive(Clone, Copy)]
struct Backend(Kernel);

/// The kernels, best first, each with the proof that it can run.
#[derive(Clone, Copy)]
enum Kernel {
    #[cfg(target_arch = "x86_64")]
    Avx512f(Avx512f),
    #[cfg(target_arch = "x86_64")]
    Avx2(Avx2),
    #[cfg(target_arch = "x86_64")]
    Avx(Avx),
    #[cfg(target_arch = "x86_64")]
    Ssse3(Ssse3),
    #[cfg(target_arch = "aarch64")]
    Neon(Neon),
    Scalar,
}

impl Backend {
    fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        if let Some(isa) = Avx512f::get() {
            return Self(Kernel::Avx512f(isa));
        } else if let Some(isa) = Avx2::get() {
            return Self(Kernel::Avx2(isa));
        } else if let Some(isa) = Avx::get() {
            return Self(Kernel::Avx(isa));
        } else if let Some(isa) = Ssse3::get() {
            return Self(Kernel::Ssse3(isa));
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(isa) = Neon::get() {
            return Self(Kernel::Neon(isa));
        }
        Self(Kernel::Scalar)
    }

    /// The kernel for `len` bytes: the best whose threshold they reach.
    #[inline]
    fn for_len(self, len: usize) -> Kernel {
        let _ = len; // Not every target has a threshold.
        let kernel = self.0;
        #[cfg(target_arch = "x86_64")]
        let kernel = match kernel {
            Kernel::Avx512f(isa) if !x86_avx512f::MIN_LEN.admits(len) => Kernel::Avx2(*isa),
            kernel => kernel,
        };
        #[cfg(target_arch = "x86_64")]
        let kernel = match kernel {
            Kernel::Avx2(isa) if !x86_avx2::MIN_LEN.admits(len) => Kernel::Avx(*isa),
            kernel => kernel,
        };
        #[cfg(target_arch = "x86_64")]
        let kernel = match kernel {
            Kernel::Avx(_) | Kernel::Ssse3(_) if !x86_ssse3_avx::MIN_LEN.admits(len) => {
                Kernel::Scalar
            }
            kernel => kernel,
        };
        #[cfg(target_arch = "aarch64")]
        let kernel = match kernel {
            Kernel::Neon(_) if !arm_neon::MIN_LEN.admits(len) => Kernel::Scalar,
            kernel => kernel,
        };
        kernel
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

#[cfg(target_arch = "x86_64")]
pub(super) mod x86_avx512f;

#[cfg(target_arch = "x86_64")]
mod x86_avx2;

#[cfg(target_arch = "x86_64")]
mod x86_ssse3_avx;

/// The three nonce words (state words 13-15).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
struct NonceWords([u32; 3]);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
fn nonce_words(nonce: Nonce96) -> NonceWords {
    NonceWords(core::array::from_fn(|i| {
        u32::from_le_bytes(nonce.0.as_chunks::<4>().0[i])
    }))
}

#[cfg(target_arch = "aarch64")]
mod arm_neon;

#[cfg(test)]
mod tests;

/// Error returned by [`ChaCha20::try_apply_keystream`] when the request would
/// run the block counter past the end of its range.
///
/// Wrapping the counter would repeat keystream already used under the same
/// (key, nonce) - a two-time pad - so these functions refuse instead and leave
/// the buffer untouched: the check happens before any byte is processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CounterOverflow;
