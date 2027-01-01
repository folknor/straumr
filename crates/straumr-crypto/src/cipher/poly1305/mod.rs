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

use straumr_base::wipe::Zeroizing;
/// Per-message Poly1305 key. In production only the AEAD key derivation
/// constructs it. A bench build has `ChaChaPoly1305Parts` beside that.
pub(super) struct OneTimeKey(pub(super) Zeroizing<[u8; 32]>);

crate::secret_type!(OneTimeKey, 0);
impl OneTimeKey {
    pub(super) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(test)]
    pub(super) fn from_test_vector(key: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*key))
    }
}

#[cfg(target_arch = "x86_64")]
use crate::cpu::{Avx2, Avx512Ifma};
use crate::kernels::Selection;
use straumr_base::wipe::Zeroize;

/// A Poly1305 authenticator state.
///
/// Implements [`Drop`] to wipe the clamped `r` and its precomputed multiples,
/// the accumulator `h`, the additive pad `s`, and the input-side buffer when
/// the state goes out of scope - these are all derived from the secret
/// one-time key.
pub(super) struct Poly1305 {
    backend: Backend,
    /// The polynomial state: `r`, its reduction multiples and `h`.
    st: scalar::State,
    /// The final additive pad `s`.
    pad: u128,
    /// Bytes held back until a full 16-byte block (or finalization).
    buffer: [u8; 16],
    leftover: usize,
}

/// The best kernel that the CPU has, for stitching and for streaming, across records.
/// It proves the weaker one, which the messages take that are too short for it.
#[derive(Clone, Copy)]
pub(super) struct Backend(Kernel);

/// The kernels, best first, each with the proof that it can run.
#[derive(Clone, Copy)]
enum Kernel {
    #[cfg(target_arch = "x86_64")]
    Ifma(Avx512Ifma),
    #[cfg(target_arch = "x86_64")]
    Avx2(Avx2),
    Scalar,
}

impl Backend {
    pub(super) fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        if let Some(isa) = Avx512Ifma::get() {
            return Self(Kernel::Ifma(isa));
        } else if let Some(isa) = Avx2::get() {
            return Self(Kernel::Avx2(isa));
        }
        Self(Kernel::Scalar)
    }

    /// The kernel for `len` bytes in one piece: the best whose threshold they reach.
    fn for_len(self, len: usize) -> Kernel {
        let _ = len; // Not every target has a threshold.
        let kernel = self.0;
        #[cfg(target_arch = "x86_64")]
        let kernel = match kernel {
            Kernel::Ifma(isa) if !x86_avx512_ifma::MIN_LEN.admits(len) => Kernel::Avx2(**isa),
            kernel => kernel,
        };
        #[cfg(target_arch = "x86_64")]
        let kernel = match kernel {
            Kernel::Avx2(_) if !x86_avx2::MIN_LEN.admits(len) => Kernel::Scalar,
            kernel => kernel,
        };
        kernel
    }

    /// The proof for ChaCha20-Poly1305's stitched loop, which is made of the steps of
    /// the IFMA kernel.
    #[cfg(target_arch = "x86_64")]
    pub(super) fn stitching(self) -> Option<Avx512Ifma> {
        match self.0 {
            Kernel::Ifma(isa) => Some(isa),
            Kernel::Avx2(_) | Kernel::Scalar => None,
        }
    }
}

/// What `len` bytes in one piece run on, in a state made now.
pub(crate) fn selected(len: usize) -> Selection {
    match Backend::detect().for_len(len) {
        #[cfg(target_arch = "x86_64")]
        Kernel::Ifma(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx2(isa) => Selection::of(Some(isa)),
        Kernel::Scalar => Selection::Portable,
    }
}

/// A state at the boundary of a block, with nothing held back.
#[cfg_attr(
    not(target_arch = "x86_64"),
    expect(dead_code, reason = "only x86-64 has a stitched loop")
)]
pub(super) struct Aligned<'a>(&'a mut Poly1305);

#[cfg(target_arch = "x86_64")]
impl<'a> Aligned<'a> {
    /// Starts ChaCha20-Poly1305's stitched loop (see [`x86_avx512_ifma::Stitch`]), which goes past
    /// the buffer of the state.
    #[inline(always)]
    pub(super) fn stitch(self, isa: Avx512Ifma) -> x86_avx512_ifma::Stitch<'a> {
        x86_avx512_ifma::Stitch::new(isa, &mut self.0.st)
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
        let halves = key.bytes().as_chunks::<16>().0;
        let mac = Poly1305 {
            backend,
            st: scalar::State::new(&halves[0]),
            pad: u128::from_le_bytes(halves[1]),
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
        match self.backend.for_len(data.len()) {
            #[cfg(target_arch = "x86_64")]
            Kernel::Ifma(isa) => {
                let (groups, rest) = data.as_chunks::<128>();
                x86_avx512_ifma::blocks(isa, &mut self.st, groups);
                data = rest;
            }
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2(isa) => {
                let (groups, rest) = data.as_chunks::<128>();
                x86_avx2::blocks(isa, &mut self.st, groups);
                data = rest;
            }
            Kernel::Scalar => {}
        }

        let (blocks, rem) = data.as_chunks::<16>();
        // 64-bit targets: interleaved Horner stripes - four (`h = (h + m)·r⁴`)
        // over runs of at least 512 bytes, where the `r³`/`r⁴` setup and
        // the fold amortise, two (`r²`) over runs of at least four blocks;
        // the odd blocks, if any, and anything shorter go through the
        // single-stripe step.
        #[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
        let blocks = {
            use crate::tuning::stripes::{FOUR, TWO};
            let mut rest = blocks;
            if FOUR.admits(data.len()) {
                let (quads, tail) = rest.as_chunks::<4>();
                self.st.blocks4(quads);
                rest = tail;
            }
            if TWO.admits(core::mem::size_of_val(rest)) {
                let (pairs, tail) = rest.as_chunks::<2>();
                self.st.blocks2(pairs);
                rest = tail;
            }
            rest
        };

        for block in blocks {
            self.st.block(Block::complete(block));
        }
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.leftover = rem.len();
        }
    }

    /// Ends a field: fills the block that it has begun with zeros, and none if it has
    /// not. Doing it twice is doing it once.
    pub(super) fn align(&mut self) -> Aligned<'_> {
        if self.leftover > 0 {
            self.update(&[0; 16][self.leftover..]);
        }
        Aligned(self)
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

crate::secret_type!(drop Poly1305, |self| {
        // Wipe every field derived from the one-time key. ChaCha20-Poly1305
        // builds and drops a fresh `Poly1305` per record, so this is on the
        // per-record path, where a volatile store and a fence for each limb cost
        // ~7% on a 1 KiB record. So each field is wiped as one range.
        self.st.wipe();
        self.pad.zeroize();
        self.buffer.zeroize();
        self.leftover.zeroize();
});

#[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
mod radix44;
#[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
use radix44 as scalar;

#[cfg(not(any(target_arch = "x86_64", target_pointer_width = "64")))]
use radix26 as scalar;

// Scalar blocks precompute the wrapped limbs once per key. AVX2 setup
// multiplies different powers each time and supplies their multiples here.
#[cfg(any(test, target_arch = "x86_64", not(target_pointer_width = "64")))]
mod limbs26;

#[cfg(any(test, not(any(target_arch = "x86_64", target_pointer_width = "64"))))]
mod radix26;

#[cfg(target_arch = "x86_64")]
pub(super) mod x86_avx512_ifma;

#[cfg(target_arch = "x86_64")]
mod x86_avx2;

#[cfg(test)]
mod tests;
