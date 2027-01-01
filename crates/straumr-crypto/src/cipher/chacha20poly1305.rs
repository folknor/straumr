//! ChaCha20-Poly1305 AEAD (RFC 8439 §2.8).
//!
//! Confidentiality comes from ChaCha20 and authenticity from Poly1305 over the
//! associated data and ciphertext. The one-time Poly1305 key is the first 32
//! bytes of the ChaCha20 keystream at block counter 0; the payload itself is
//! encrypted starting at block counter 1. The API mirrors [`Gcm`](super::Gcm):
//! 12-byte nonce, in-place buffer, 16-byte tag, constant-time tag check on open.
//!
//! As with any (key, nonce)-based AEAD, a nonce must never repeat under one key.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::chacha20::{self, BlockCounter, ChaCha20};
#[cfg(target_arch = "x86_64")]
use super::chacha20::{Interleave, PASS_BLOCKS, PASS_BYTES, simd512::xor_pass};
use super::open_guard::{Direction, Open, Progress, Seal};
#[cfg(target_arch = "x86_64")]
use super::poly1305::ifma::Stitch;
use super::poly1305::{Aligned, Backend, Poly1305};
use super::{AeadError, AeadLengthError, AeadTag, Nonce96, TagMismatch};
#[cfg(target_arch = "x86_64")]
use crate::cpu::{self, Avx512Ifma};
use crate::kernels::Selection;
use straumr_base::wipe::Zeroizing;

/// Per-message Poly1305 key. In production only the AEAD key derivation
/// constructs it. A bench build has [`ChaChaPoly1305Parts`] beside that.
pub(super) struct OneTimeKey(pub(super) Zeroizing<[u8; 32]>);

crate::secret_type!(OneTimeKey, 0);
crate::secret_type!(ChaCha20Poly1305, cipher);
#[cfg(straumr_bench)]
crate::secret_type!(ChaChaPoly1305Parts, 0);
impl OneTimeKey {
    pub(super) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(test)]
    pub(super) fn from_test_vector(key: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*key))
    }
}

/// A ChaCha20-Poly1305 AEAD context keyed with a 256-bit key.
///
/// The 256-bit key is wiped on drop: the only key material this type holds is
/// the inner [`ChaCha20`], whose own `Drop` zeroizes it (the per-message
/// Poly1305 one-time key is derived and dropped inside each call, and
/// [`Poly1305`] wipes itself too).
#[derive(Clone)]
pub struct ChaCha20Poly1305 {
    cipher: ChaCha20,
    backend: Backend,
}

/// The cipher and the authenticator of [`ChaCha20Poly1305`] by themselves, for the
/// bench instruments alone: a record shows only the cost of both. Neither is a safe way
/// to protect anything.
#[cfg(straumr_bench)]
pub struct ChaChaPoly1305Parts(ChaCha20Poly1305);

#[cfg(straumr_bench)]
impl ChaChaPoly1305Parts {
    /// Looks at the CPU once, as the cipher of a connection does.
    pub fn new(key: &Zeroizing<[u8; 32]>) -> Self {
        Self(ChaCha20Poly1305::new(key))
    }

    /// Encrypts `buffer` as the payload of a record: from block 1.
    pub fn chacha20(&self, nonce: Nonce96, buffer: &mut [u8]) {
        self.0
            .cipher
            .apply_keystream(nonce, BlockCounter::PAYLOAD, buffer);
    }

    /// The Poly1305 tag of `message`, from the key to the wiping of the state.
    pub fn poly1305(&self, key: &[u8; 32], message: &[u8]) -> [u8; 16] {
        let key = OneTimeKey(Zeroizing::new(*key));
        let mut mac = Poly1305::with_backend(key, self.0.backend);
        mac.update(message);
        mac.finish()
    }

    /// The kernels that `len` bytes in one piece get, of ChaCha20 and of Poly1305. What
    /// a kernel leaves of them goes through the scalar code.
    pub fn kernels(len: usize) -> [Selection; 2] {
        crate::cpu::observed::uncounted(|| {
            [
                super::chacha20::selected(len),
                super::poly1305::selected(len),
            ]
        })
    }
}

/// What a message of one pass or more runs on, under a key made now.
pub(crate) fn selected() -> Selection {
    #[cfg(target_arch = "x86_64")]
    if let Some(isa) = Backend::detect().stitching() {
        return Selection::of(Some(isa));
    }
    Selection::TwoPass
}

impl ChaCha20Poly1305 {
    /// Creates an AEAD context from a 32-byte key.
    pub fn new(key: &Zeroizing<[u8; 32]>) -> Self {
        ChaCha20Poly1305 {
            cipher: ChaCha20::new(key),
            backend: Backend::detect(),
        }
    }

    /// A Poly1305 state for `otk` that has absorbed the padded `aad`.
    fn mac_with_aad(&self, otk: OneTimeKey, aad: &[u8]) -> Poly1305 {
        let mut mac = Poly1305::with_backend(otk, self.backend);
        mac.update(aad);
        mac.align();
        mac
    }

    /// Pads the ciphertext, absorbs the length block and returns the tag.
    fn finish_tag(mut mac: Poly1305, aad_len: usize, ct_len: usize) -> [u8; 16] {
        mac.align();
        let mut lens = [0u8; 16];
        lens[0..8].copy_from_slice(&(aad_len as u64).to_le_bytes());
        lens[8..16].copy_from_slice(&(ct_len as u64).to_le_bytes());
        mac.update(&lens);
        mac.finish()
    }

    /// The one place that chooses the stitched loop: for whole passes, where the
    /// authenticator has a proof for it. A message under [`PASS_BYTES`] has no
    /// pass to stitch. Gives back what is left to the two halves.
    ///
    /// Partition before writing. The length check and pass alignment guarantee
    /// a representable next counter even at the largest legal message size.
    fn stitched<'a, D: Direction<'a>>(
        &self,
        mac: Aligned<'_>,
        nonce: Nonce96,
        buf: &'a mut [u8],
        direction: D,
    ) -> Progress<'a, D::Prefix, BlockCounter> {
        #[cfg(target_arch = "x86_64")]
        if let Some(isa) = self.backend.stitching()
            && buf.len() >= PASS_BYTES
        {
            let mut stitch = mac.stitch(isa);
            let (passes, tail) = buf.as_chunks_mut::<PASS_BYTES>();
            let next = BlockCounter::PAYLOAD.advance(passes.len() as u32 * PASS_BLOCKS);
            stitched_loop::<D>(isa, &self.cipher, &mut stitch, nonce, passes);
            let prefix = direction.completed(passes.as_flattened_mut());
            return Progress { prefix, tail, next };
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = (mac, nonce, D::OPEN);
        Progress {
            prefix: direction.completed(&mut []),
            tail: buf,
            next: BlockCounter::PAYLOAD,
        }
    }

    /// RFC 8439 §2.8 caps a single ChaCha20-Poly1305 message at
    /// `(2^32 − 1) × 64` bytes (≈ 256 GiB minus 64) because counter 0 is the
    /// Poly1305 OTK and counters 1..=2^32-1 are the keystream. Above this,
    /// the counter wraps to 0 and reuses the OTK block as keystream -
    /// catastrophic.
    pub const MAX_PLAINTEXT_LEN: u64 = chacha20::capacity(BlockCounter::PAYLOAD);

    /// [`AeadLengthError`] past [`Self::MAX_PLAINTEXT_LEN`].
    fn check_len(len: u64) -> Result<(), AeadLengthError> {
        if len > Self::MAX_PLAINTEXT_LEN {
            return Err(AeadLengthError::Payload(Self::MAX_PLAINTEXT_LEN));
        }
        Ok(())
    }

    /// Encrypts `buffer` in place and returns the 16-byte tag, binding `aad`.
    /// [`AeadLengthError`] if `buffer.len()` exceeds
    /// [`Self::MAX_PLAINTEXT_LEN`], with `buffer` untouched.
    pub fn try_encrypt(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadLengthError> {
        Self::check_len(buffer.len() as u64)?;
        Ok(AeadTag(self.encrypt_inner(nonce, aad, buffer)))
    }

    fn encrypt_inner(&self, nonce: Nonce96, aad: &[u8], buffer: &mut [u8]) -> [u8; 16] {
        let mut mac = self.mac_with_aad(self.cipher.one_time_key(nonce), aad);
        let Progress {
            tail: rest, next, ..
        } = self.stitched(mac.align(), nonce, buffer, Seal);
        self.cipher.apply_keystream(nonce, next, rest);
        mac.update(rest);
        Self::finish_tag(mac, aad.len(), buffer.len())
    }

    /// Verifies `tag` and, only if it matches, decrypts `buffer` in place.
    ///
    /// The tag is checked in constant time; on mismatch the buffer is left as
    /// ciphertext and [`AeadError::TagMismatch`] is returned.
    ///
    /// Oversized inputs return [`AeadLengthError`] before any
    /// bytes are modified.
    pub fn try_decrypt(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), AeadError> {
        Self::check_len(buffer.len() as u64)?;
        Ok(self.decrypt_inner(nonce, aad, buffer, tag)?)
    }

    fn decrypt_inner(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), TagMismatch> {
        let mut mac = self.mac_with_aad(self.cipher.one_time_key(nonce), aad);
        // The stitched loop decrypts its prefix while authenticating it. A
        // rollback armed on exactly that prefix as soon as the loop returns
        // re-encrypts it on a mismatch or an unwind, so the caller only ever
        // sees ciphertext or verified plaintext. The rest stays ciphertext
        // until the tag matched.
        let total_len = buffer.len();
        let restore = |p: &mut [u8]| self.cipher.apply_keystream(nonce, BlockCounter::PAYLOAD, p);
        let Progress {
            prefix: rollback,
            tail: rest,
            next,
        } = self.stitched(mac.align(), nonce, buffer, Open(restore));
        mac.update(rest);
        let expected = Self::finish_tag(mac, aad.len(), total_len);
        rollback.verify(tag, &expected)?;
        self.cipher.apply_keystream(nonce, next, rest);
        Ok(())
    }
}

/// Absorbs one 128-byte group of `source` before each of double rounds 1-8.
#[cfg(target_arch = "x86_64")]
struct AbsorbBetweenRounds<'a, 'st> {
    stitch: &'a mut Stitch<'st>,
    source: &'a [u8; PASS_BYTES],
}

#[cfg(target_arch = "x86_64")]
impl Interleave for AbsorbBetweenRounds<'_, '_> {
    #[inline(always)]
    fn step(&mut self, round: usize) {
        if (1..9).contains(&round) {
            self.stitch
                .absorb(&self.source.as_chunks::<128>().0[round - 1]);
        }
    }
}

#[cfg(target_arch = "x86_64")]
cpu::entry! { Avx512Ifma => @CHACHA20POLY1305_STITCHED_LOOP
    /// The stitched loop: each 1 KiB ChaCha20 pass runs Poly1305's IFMA steps
    /// for its eight 128-byte groups before double rounds 1-8 (one each), so
    /// the multiplies fill issue slots the rounds leave idle rather than running
    /// as a second pass. Sealing absorbs the previous pass's ciphertext during
    /// each pass (the last one after the loop); opening absorbs each pass's own
    /// input, which the keystream XOR at the end of the pass then overwrites.
    /// Measured on Zen 5 (cycles/byte, seal): two passes 0.684 (16 KiB) / 0.643
    /// (1 MiB), stitched at rounds 0-7 0.638 / 0.587, at rounds 1-8 0.621 /
    /// 0.569; ChaCha20 alone is 0.525. (Calling the plain 1 KiB kernel and the
    /// IFMA steps one after the other in one loop, relying on out-of-order
    /// overlap, measured slower than two passes: 0.710 / 0.660.)
    ///
    /// Invariant the open's [`Rollback`](super::open_guard::Rollback) rests on: nothing here
    /// can unwind after the first store. The aligned state already has its
    /// powers, and the validated message cap bounds all counters.
    fn stitched_loop{D: super::open_guard::Operation}[D](
        cipher: &ChaCha20,
        stitch: &mut Stitch<'_>,
        nonce: Nonce96,
        passes: &mut [[u8; PASS_BYTES]],
    ) => stitched_body::<D>;
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn stitched_body<D: super::open_guard::Operation>(
    isa: Avx512Ifma,
    cipher: &ChaCha20,
    stitch: &mut Stitch<'_>,
    nonce: Nonce96,
    passes: &mut [[u8; PASS_BYTES]],
) {
    let mut ctr = BlockCounter::PAYLOAD;
    if D::OPEN {
        for pass in passes {
            let mut absorb = AbsorbBetweenRounds {
                stitch,
                source: pass,
            };
            let ks = cipher.keystream16(*isa, nonce, ctr, &mut absorb);
            xor_pass(*isa, &ks, pass);
            ctr = ctr.advance(PASS_BLOCKS);
        }
    } else {
        let Some((first, rest)) = passes.split_first_mut() else {
            return;
        };
        // Seal the first pass separately with the empty hook. Every later
        // pass then has ciphertext to absorb, so the inlined round hook
        // needs no test for a missing predecessor.
        let ks = cipher.keystream16(*isa, nonce, ctr, &mut ());
        xor_pass(*isa, &ks, first);
        let mut previous = &*first;
        for pass in rest {
            ctr = ctr.advance(PASS_BLOCKS);
            let mut absorb = AbsorbBetweenRounds {
                stitch,
                source: previous,
            };
            let ks = cipher.keystream16(*isa, nonce, ctr, &mut absorb);
            xor_pass(*isa, &ks, pass);
            previous = pass;
        }
        for group in previous.as_chunks::<128>().0 {
            stitch.absorb(group);
        }
    }
    stitch.finish();
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_test_support::from_hex;

    // RFC 8439 §2.8.2.
    fn vector() -> ([u8; 32], [u8; 12], [u8; 12], [u8; 114]) {
        let key =
            from_hex::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = from_hex::<12>("070000004041424344454647");
        let aad = from_hex::<12>("50515253c0c1c2c3c4c5c6c7");
        let mut plaintext = [0u8; 114];
        plaintext.copy_from_slice(
            b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it.",
        );
        (key, nonce, aad, plaintext)
    }

    #[test]
    fn rfc8439_seal() {
        let (key, nonce, aad, plaintext) = vector();
        let mut buf = plaintext;
        let tag = ChaCha20Poly1305::new(&straumr_base::wipe::Zeroizing::new(key))
            .try_encrypt(Nonce96(nonce), &aad, &mut buf)
            .unwrap();
        let expected_ct = from_hex::<114>(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );
        assert_eq!(buf, expected_ct);
        assert_eq!(tag.0, from_hex::<16>("1ae10b594f09e26a7e902ecbd0600691"));
    }

    /// The AEAD (stitched loop where available, two passes otherwise) must
    /// match an independent composition of the ChaCha20 and Poly1305
    /// primitives - keystream from counter 1, MAC over the padded AAD,
    /// ciphertext and lengths fed in small (always scalar) pieces - for
    /// every length in `0..=1100`, across the 1 KiB stitch boundary and for
    /// large buffers, with and without AAD. Opening must round-trip, and a
    /// rejected open must leave the ciphertext exactly as it was (the
    /// stitched open decrypts before it knows, then re-encrypts).
    ///
    /// Runs at every capability level, so each pair of ChaCha20 and Poly1305
    /// kernels a CPU can have is composed at least once.
    #[test]
    fn matches_two_pass_reference() {
        let ran = crate::cpu::observed::at_every_level("chacha20poly1305", || {
            rfc8439_seal();
            compare_with_two_pass_reference();
        });
        #[cfg(target_arch = "x86_64")]
        ran.expect(
            crate::cpu::levels::Level::IFMA_WITHOUT_VL,
            crate::cpu::observed::Kernel::CHACHA20POLY1305_STITCHED_LOOP,
        );
        #[cfg(not(target_arch = "x86_64"))]
        let _ = ran;
    }

    fn compare_with_two_pass_reference() {
        use alloc::vec::Vec;
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(3));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
        let aead = ChaCha20Poly1305::new(&straumr_base::wipe::Zeroizing::new(key));
        let cipher = ChaCha20::new(&straumr_base::wipe::Zeroizing::new(key));
        let reference = |aad: &[u8], pt: &[u8]| -> (Vec<u8>, [u8; 16]) {
            let mut ct = pt.to_vec();
            cipher.apply_keystream(Nonce96(nonce), BlockCounter::PAYLOAD, &mut ct);
            let mut mac = Poly1305::new(cipher.one_time_key(Nonce96(nonce)));
            let mut feed = |data: &[u8]| {
                for chunk in data.chunks(48) {
                    mac.update(chunk);
                }
            };
            feed(aad);
            feed(&[0u8; 16][..(16 - aad.len() % 16) % 16]);
            feed(&ct);
            feed(&[0u8; 16][..(16 - ct.len() % 16) % 16]);
            feed(&(aad.len() as u64).to_le_bytes());
            feed(&(ct.len() as u64).to_le_bytes());
            (ct, mac.finish())
        };
        for len in (0usize..=1100).chain([2047, 2048, 2049, 3072 + 1, 16384, 65536 + 5]) {
            let pt: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
            // The associated data ends within a block, at the end of one or after it.
            for aad in [
                &b""[..],
                b"thirteen byte",
                b"just sixteen now",
                b"one over a block.",
            ] {
                let (want_ct, want_tag) = reference(aad, &pt);
                #[cfg(target_arch = "x86_64")]
                if [0, 1023, 1024, 1025, 2047, 2048, 2049].contains(&len) {
                    let mut partial = pt.clone();
                    let mut mac = aead.mac_with_aad(aead.cipher.one_time_key(Nonce96(nonce)), aad);
                    let done = len
                        - aead
                            .stitched(mac.align(), Nonce96(nonce), &mut partial, Seal)
                            .tail
                            .len();
                    let expected = if aead.backend.stitching().is_some() {
                        len / PASS_BYTES * PASS_BYTES
                    } else {
                        0
                    };
                    assert_eq!(done, expected);
                    assert_eq!(partial[..done], want_ct[..done]);
                    assert_eq!(partial[done..], pt[done..]);
                }
                let mut buf = pt.clone();
                let tag = aead.try_encrypt(Nonce96(nonce), aad, &mut buf).unwrap();
                assert_eq!(buf, want_ct, "ciphertext len={len} aad={}", aad.len());
                assert_eq!(tag.0, want_tag, "tag len={len} aad={}", aad.len());

                let mut bad = tag;
                bad.0[15] ^= 0x80;
                assert_eq!(
                    aead.try_decrypt(Nonce96(nonce), aad, &mut buf, &bad),
                    Err(AeadError::TagMismatch)
                );
                assert_eq!(
                    buf, want_ct,
                    "rejected open must keep the ciphertext, len={len}"
                );

                aead.try_decrypt(Nonce96(nonce), aad, &mut buf, &tag)
                    .unwrap();
                assert_eq!(buf, pt, "round trip len={len}");
            }
        }
    }

    /// A panic while the stitched prefix of an open is plaintext that nothing
    /// vouches for puts the ciphertext back.
    #[test]
    fn an_unwinding_open_restores_its_prefix() {
        let ran = crate::cpu::observed::at_every_level("chacha20poly1305 unwinding", || {
            let aead = ChaCha20Poly1305::new(&Zeroizing::new([7; 32]));
            let nonce = Nonce96([5; 12]);
            #[cfg(target_arch = "x86_64")]
            let passes = usize::from(aead.backend.stitching().is_some());
            #[cfg(not(target_arch = "x86_64"))]
            let passes = 0;
            let ciphertext: [u8; 1025] = core::array::from_fn(|i| i as u8);
            let mut buffer = ciphertext;
            let reached = core::cell::Cell::new(false);
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut mac = aead.mac_with_aad(aead.cipher.one_time_key(nonce), b"");
                let restore = |prefix: &mut [u8]| {
                    aead.cipher
                        .apply_keystream(nonce, BlockCounter::PAYLOAD, prefix);
                };
                let progress = aead.stitched(mac.align(), nonce, &mut buffer, Open(restore));
                assert_eq!(progress.tail.len(), 1025 - 1024 * passes);
                reached.set(true);
                panic!("between the kernel and the verdict");
            }));
            assert!(unwound.is_err() && reached.get());
            assert!(buffer == ciphertext);
        });
        #[cfg(target_arch = "x86_64")]
        ran.expect(
            crate::cpu::levels::Level::IFMA_WITHOUT_VL,
            crate::cpu::observed::Kernel::CHACHA20POLY1305_STITCHED_LOOP,
        );
        #[cfg(not(target_arch = "x86_64"))]
        let _ = ran;
    }

    /// The shared length guard accepts exactly `MAX_PLAINTEXT_LEN`. One
    /// byte more gives `AeadLengthError::Payload` (a buffer that size cannot be
    /// allocated in a test, so the comparison is driven directly).
    #[test]
    fn try_length_guard_reports_input_too_long() {
        let cap = core::hint::black_box(ChaCha20Poly1305::MAX_PLAINTEXT_LEN);
        assert_eq!(ChaCha20Poly1305::check_len(cap), Ok(()));
        assert_eq!(
            ChaCha20Poly1305::check_len(cap + 1),
            Err(AeadLengthError::Payload(cap))
        );
    }

    /// A failed open preserves the ciphertext for a retry with the correct tag.
    #[test]
    fn try_encrypt_decrypt_roundtrip() {
        let aead = ChaCha20Poly1305::new(&straumr_base::wipe::Zeroizing::new([3u8; 32]));
        let nonce = [4u8; 12];
        let pt = [0x6Bu8; 300];
        let mut buf = pt;
        let tag = aead.try_encrypt(Nonce96(nonce), b"ad", &mut buf).unwrap();
        let ciphertext = buf;
        let mut bad = tag;
        bad.0[0] ^= 1;
        assert_eq!(
            aead.try_decrypt(Nonce96(nonce), b"ad", &mut buf, &bad),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(buf, ciphertext);
        aead.try_decrypt(Nonce96(nonce), b"ad", &mut buf, &tag)
            .unwrap();
        assert_eq!(buf, pt);
    }

    #[test]
    fn roundtrip_and_reject() {
        let (key, nonce, aad, plaintext) = vector();
        let aead = ChaCha20Poly1305::new(&straumr_base::wipe::Zeroizing::new(key));

        let mut buf = plaintext;
        let tag = aead.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
        let ciphertext = buf;
        aead.try_decrypt(Nonce96(nonce), &aad, &mut buf, &tag)
            .unwrap();
        assert_eq!(buf, plaintext);

        // Corrupted tag is rejected; buffer left as ciphertext.
        let mut buf = ciphertext;
        let mut bad = tag;
        bad.0[0] ^= 1;
        assert_eq!(
            aead.try_decrypt(Nonce96(nonce), &aad, &mut buf, &bad),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(buf, ciphertext);

        // Tampered AAD is rejected.
        let mut buf = ciphertext;
        let mut bad_aad = aad;
        bad_aad[0] ^= 1;
        assert_eq!(
            aead.try_decrypt(Nonce96(nonce), &bad_aad, &mut buf, &tag),
            Err(AeadError::TagMismatch)
        );
    }
}
