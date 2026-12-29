//! The Poly1305 one-time authenticator (RFC 8439 §2.5).
//!
//! Poly1305 evaluates a polynomial in the secret evaluation point `r` modulo
//! the prime `2¹³⁰ − 5`, then adds the secret pad `s` modulo `2¹²⁸`. The
//! 130-bit arithmetic is carried in two limb layouts: three 44-bit
//! limbs with `u128` products on 64-bit targets (including x86-64 with
//! 32-bit pointers), five 26-bit limbs with `u64` products elsewhere.
//! Both use a branchless final reduction without table lookups.
//! On x86_64, long runs of blocks go through a vector kernel instead: AVX-512
//! IFMA (32 blocks per step, in the same radix 2⁴⁴) or AVX2 (eight blocks per
//! step, radix 2²⁶), each evaluating the polynomial with precomputed powers
//! of `r`.
//!
//! The (`r`, `s`) key is **single-use**: authenticating two messages under the
//! same Poly1305 key reveals `r` and breaks the MAC. In ChaCha20-Poly1305 a
//! fresh key is derived per record from the cipher keystream.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use super::chacha20poly1305::OneTimeKey;
#[cfg(target_arch = "x86_64")]
use crate::cpu::{Avx2, Avx512Ifma};
use crate::zeroize::Zeroize;

/// A Poly1305 authenticator state.
///
/// Implements [`Drop`] to wipe the clamped `r` and its precomputed multiples,
/// the accumulator `h`, the additive pad `s`, and the input-side buffer when
/// the state goes out of scope - these are all derived from the secret
/// one-time key.
pub(super) struct Poly1305 {
    #[cfg(target_arch = "x86_64")]
    backend: Backend,
    /// The polynomial state: `r`, its reduction multiples and `h`.
    st: imp::State,
    /// The final additive pad `s`.
    pad: u128,
    /// Bytes held back until a full 16-byte block (or finalization).
    buffer: [u8; 16],
    leftover: usize,
}

/// Capability proofs shared by stitching and streaming across records.
#[derive(Clone, Copy)]
pub(super) struct Backend {
    #[cfg(target_arch = "x86_64")]
    ifma: Option<Avx512Ifma>,
    #[cfg(target_arch = "x86_64")]
    avx2: Option<Avx2>,
}

#[cfg(target_arch = "x86_64")]
enum Kernel {
    Ifma(Avx512Ifma),
    Avx2(Avx2),
}

impl Backend {
    #[cfg(target_arch = "x86_64")]
    fn kernel(self, len: usize) -> Option<Kernel> {
        if len >= ifma::MIN_LEN
            && let Some(isa) = self.ifma
        {
            return Some(Kernel::Ifma(isa));
        }
        if len >= simd::MIN_LEN {
            return self.avx2.map(Kernel::Avx2);
        }
        None
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn stitching(self) -> Option<Avx512Ifma> {
        self.ifma
    }

    pub(super) fn detect() -> Self {
        Self {
            #[cfg(target_arch = "x86_64")]
            ifma: Avx512Ifma::get(),
            #[cfg(target_arch = "x86_64")]
            avx2: Avx2::get(),
        }
    }
}

struct Block<'a> {
    bytes: &'a [u8; 16],
    full: bool,
}
impl<'a> Block<'a> {
    fn complete(bytes: &'a [u8; 16]) -> Self {
        Self { bytes, full: true }
    }
    fn final_fragment(bytes: &'a mut [u8; 16], len: usize) -> Self {
        assert!((1..16).contains(&len));
        bytes[len] = 1;
        bytes[len + 1..].fill(0);
        Self { bytes, full: false }
    }
}

impl Poly1305 {
    /// Creates a Poly1305 state from a 32-byte one-time key (`r ‖ s`).
    #[cfg(test)]
    pub(super) fn new(key: OneTimeKey) -> Self {
        Self::with_backend(key, Backend::detect())
    }

    pub(super) fn with_backend(key: OneTimeKey, backend: Backend) -> Self {
        #[cfg(not(target_arch = "x86_64"))]
        let _ = backend;
        let (r, s) = key.bytes().split_at(16);
        let mac = Poly1305 {
            #[cfg(target_arch = "x86_64")]
            backend,
            st: imp::State::new(r.try_into().expect("16-byte r")),
            pad: u128::from_le_bytes(s.try_into().expect("16-byte s")),
            buffer: [0; 16],
            leftover: 0,
        };
        // The key is single-use: consuming it here wipes it on drop.
        drop(key);
        mac
    }

    /// Absorbs `data` into the authenticator.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.leftover > 0 {
            let want = 16 - self.leftover;
            let take = want.min(data.len());
            self.buffer[self.leftover..self.leftover + take].copy_from_slice(&data[..take]);
            self.leftover += take;
            data = &data[take..];
            if self.leftover < 16 {
                return;
            }
            let block = self.buffer;
            self.st.block(Block::complete(&block));
            self.leftover = 0;
        }

        // On x86_64, evaluate many blocks per step with precomputed powers
        // of r (parallel Horner): 32 per step with AVX-512 IFMA, eight with
        // AVX2. Only worth it once the message is long enough to amortize
        // the vector setup; the tail (< 128 bytes of full blocks plus any
        // partial block) falls through to the scalar paths. Control flow
        // depends only on the public message length.
        #[cfg(target_arch = "x86_64")]
        if let Some(kernel) = self.backend.kernel(data.len()) {
            let (groups, rest) = data.as_chunks::<128>();
            match kernel {
                Kernel::Ifma(isa) => ifma::blocks(isa, &mut self.st, groups),
                Kernel::Avx2(isa) => simd::blocks(isa, &mut self.st, groups),
            }
            data = rest;
        }

        // 64-bit targets: interleaved Horner stripes - four (`h = (h + m)·r⁴`)
        // over runs of at least 512 bytes, where the `r³`/`r⁴` setup and
        // the fold amortise, two (`r²`) over runs of at least four blocks;
        // the odd blocks, if any, and anything shorter go through the
        // single-stripe step.
        #[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
        {
            let quad_len = data.len() & !63;
            // Amortize power setup over eight quads or two pairs.
            use crate::tuning::stripes::{FOUR, TWO};
            if quad_len >= FOUR {
                self.st.blocks4(&data[..quad_len]);
                data = &data[quad_len..];
            }
            let pair_len = data.len() & !31;
            if pair_len >= TWO {
                self.st.blocks2(&data[..pair_len]);
                data = &data[pair_len..];
            }
        }

        let (blocks, rem) = data.as_chunks::<16>();
        for block in blocks {
            self.st.block(Block::complete(block));
        }
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.leftover = rem.len();
        }
    }

    /// The bulk kernel [`update`](Self::update) picks for a message of `len` bytes
    /// under the active CPU profile.
    pub(super) fn selected_kernel(len: usize) -> &'static str {
        #[cfg(not(target_arch = "x86_64"))]
        let _ = len;
        #[cfg(target_arch = "x86_64")]
        match Backend::detect().kernel(len) {
            Some(Kernel::Ifma(_)) => return "avx512ifma",
            Some(Kernel::Avx2(_)) => return "avx2",
            None => {}
        }
        "scalar"
    }

    /// Starts ChaCha20-Poly1305's stitched loop (see [`ifma::Stitch`]).
    ///
    /// # Panics
    /// Panics unless the state [is block-aligned](Self::is_block_aligned).
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub(super) fn stitch(&mut self, isa: Avx512Ifma) -> ifma::Stitch<'_> {
        assert!(self.is_block_aligned(), "bytes wait for a full block");
        ifma::Stitch::new(isa, &mut self.st)
    }

    /// Whether no byte waits for a full block. A public fact.
    #[cfg(target_arch = "x86_64")]
    pub(super) fn is_block_aligned(&self) -> bool {
        self.leftover == 0
    }

    /// Finalizes and returns the 16-byte authentication tag.
    pub fn finish(mut self) -> [u8; 16] {
        if self.leftover > 0 {
            self.st
                .block(Block::final_fragment(&mut self.buffer, self.leftover));
        }
        // tag = (h mod p + pad) mod 2¹²⁸.
        let h = self.st.reduce();
        h.wrapping_add(self.pad).to_le_bytes()
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        // Wipe every field derived from the one-time key. ChaCha20-Poly1305
        // builds and drops a fresh `Poly1305` per record, so this is on the
        // per-record path, where a volatile store and a fence for each limb cost
        // ~7% on a 1 KiB record. So each field is wiped as one range.
        self.st.wipe();
        self.pad.zeroize();
        self.buffer.zeroize();
        self.leftover.zeroize();
    }
}

/// Radix-2⁴⁴ polynomial state: `r` and `h` in three
/// limbs of 44, 44 and 42 bits, partial products as `u128`. Limbs are kept
/// lazily reduced - a multiplication leaves `h0 < 2⁴⁴`, `h1 < 2⁴⁴ + 2⁹`,
/// `h2 < 2⁴²`, and the sum of four stripes and a message block stays under
/// 2⁴⁷ - which every product sum (`< 3 · 2⁴⁷ · 2⁴⁹`) fits comfortably.
/// Both x86-64 vector kernels use this state's conversion methods, even
/// on the x32 ABI where pointers are only 32 bits wide.
#[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
mod imp;

#[cfg(not(any(target_arch = "x86_64", target_pointer_width = "64")))]
use radix26 as imp;

// Scalar blocks precompute the wrapped limbs once per key. AVX2 setup
// multiplies different powers each time and supplies their multiples here.
#[cfg(any(test, target_arch = "x86_64", not(target_pointer_width = "64")))]
mod limbs26;

/// Radix-2²⁶ polynomial state: `r` and `h` in five
/// 26-bit limbs, partial products as `u64`, for targets without a fast
/// 64×64→128 multiply.
#[cfg(any(test, not(any(target_arch = "x86_64", target_pointer_width = "64"))))]
mod radix26;

/// AVX-512 IFMA multi-block Poly1305 (x86_64), in the scalar path's own
/// radix 2⁴⁴: eight consecutive 16-byte blocks sit one per 64-bit lane of a
/// `__m512i` per limb, and `vpmadd52luq`/`vpmadd52huq` produce the low and
/// high 52 bits of each 44×49-bit partial product directly - three limbs
/// instead of AVX2's five, so a block costs far fewer multiplies. Four such
/// 8-lane accumulators take the 128-byte groups round-robin and each
/// advances by `r³²` (`h = h·r³² + m`, parallel Horner), so four carry
/// chains overlap (measured on Zen 5: 0.131 → 0.117 cycles/byte going from
/// two chains to four); a final lane-wise multiply by the matching powers
/// and a horizontal sum fold them back into the scalar accumulator, with no
/// limb conversion.
///
/// Bounds: inputs to the multiplier stay below 2⁴⁶ (`h`) and 2⁴⁹ (`20·r`),
/// inside IFMA's 52-bit operand width; each column's low halves sum below
/// 2⁵⁵ and the carry chain is the scalar one. Multiply/add/shift/mask only -
/// no secret-dependent branches or lookups. The lane power vectors are built
/// per call from `r, r², r⁴, r⁸, r¹⁶, r³²` with six vector multiplies (no
/// table to store, copy or wipe in the state).
///
/// Pinned to the scalar path by a differential test over every length in
/// `0..=1100`, large messages, extreme limbs and odd-sized streaming chunks.
#[cfg(target_arch = "x86_64")]
pub(super) mod ifma;

/// AVX2 multi-block Poly1305 polynomial evaluation (x86_64),
/// Goll-Gueron style. Four consecutive 16-byte blocks
/// are held limb-sliced in `__m256i` vectors (one 26-bit limb per 64-bit
/// lane, so `vpmuludq` produces the full 64-bit partial products); two such
/// stripes advance in lockstep by the parallel-Horner identity
/// `h = (h + m) · r⁸` - the second, independent accumulator hides the latency
/// of the serial carry chain - with a final lane-wise multiply by
/// `[r⁸ ... r¹]` and a horizontal fold. Carries stay lazy exactly as in the
/// scalar path. All arithmetic is multiply/add/shift/mask - no
/// secret-dependent branches or lookups - and the result is pinned to the
/// scalar path by a differential test over every length in `0..=1024` plus
/// large and chunked-streaming cases. The scalar state is radix 2⁴⁴ on this
/// target; `r` and `h` are converted to and from 26-bit limbs at the
/// kernel boundary.
#[cfg(target_arch = "x86_64")]
mod simd;

#[cfg(test)]
mod tests;
