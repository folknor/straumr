//! AES (FIPS-197) block cipher, constant-time.
//!
//! Supports 128- and 256-bit keys. The state is held as 16 bytes in
//! column-major order (`state[4*col + row]`), matching FIPS-197. All
//! transforms are branchless and table-free, so encryption time does not
//! depend on key or data values.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

#[cfg(target_arch = "aarch64")]
pub(super) mod arm;
mod gf;
mod soft;
#[cfg(target_arch = "x86_64")]
mod x86;
#[cfg(target_arch = "x86_64")]
pub(super) mod x86_wide;
#[cfg(target_arch = "x86_64")]
use super::wide_x86::Tier;
#[cfg(target_arch = "x86_64")]
use crate::cpu::AesNi as AesIsa;
#[cfg(target_arch = "aarch64")]
use crate::cpu::ArmAes as AesIsa;
#[cfg(target_arch = "aarch64")]
use arm as hardware;
#[cfg(target_arch = "x86_64")]
use x86 as hardware;

/// Where a key's rounds run, with the proof that they can.
#[derive(Clone, Copy)]
enum Backend {
    Software,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    Hardware {
        isa: AesIsa,
        #[cfg(target_arch = "x86_64")]
        wide: Option<Tier>,
    },
}

// Pins the wide tier here for GHASH and fused GCM.
fn detect_backend() -> Backend {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if let Some(isa) = AesIsa::get() {
        return Backend::Hardware {
            isa,
            #[cfg(target_arch = "x86_64")]
            wide: Tier::get(),
        };
    }
    Backend::Software
}

/// Whether a key expanded now would run AES-GCM on the CPU's AES and
/// carry-less multiply instructions. AES instructions alone are not enough:
/// without the rest of the x86 baseline GHASH stays in software. On Arm the
/// hardware backend always brings PMULL.
pub(super) fn gcm_accelerated() -> bool {
    match detect_backend() {
        Backend::Software => false,
        #[cfg(target_arch = "x86_64")]
        Backend::Hardware { wide, .. } => wide.is_some(),
        #[cfg(target_arch = "aarch64")]
        Backend::Hardware { .. } => true,
    }
}

/// The standalone AES, GHASH and GCM kernels a key expanded now would get, as
/// (primitive, kernel) pairs. GHASH and the fused GCM loop take their tier
/// from the AES key's backend, so all three follow from `detect_backend`.
pub(super) fn selected_kernels() -> [(&'static str, &'static str); 3] {
    let (aes, ghash, gcm) = match detect_backend() {
        Backend::Software => ("soft", "soft", "two-pass"),
        #[cfg(target_arch = "x86_64")]
        Backend::Hardware { wide: None, .. } => ("aesni", "soft", "two-pass"),
        #[cfg(target_arch = "x86_64")]
        Backend::Hardware {
            wide: Some(Tier::Xmm(_)),
            ..
        } => ("aesni", "clmul-xmm", "fused-xmm"),
        #[cfg(target_arch = "x86_64")]
        Backend::Hardware {
            wide: Some(Tier::Ymm(_)),
            ..
        } => ("aesni", "vpclmul-ymm", "fused-ymm"),
        #[cfg(target_arch = "x86_64")]
        Backend::Hardware {
            wide: Some(Tier::Zmm(_)),
            ..
        } => ("aesni", "vpclmul-zmm", "fused-zmm"),
        #[cfg(target_arch = "aarch64")]
        Backend::Hardware { .. } => ("armv8-aes", "pmull", "fused-pmull"),
    };
    [("aes", aes), ("ghash", ghash), ("gcm", gcm)]
}

mod sealed {
    pub trait Sealed {}
}

/// Only the two fixed arrays below implement this. Each key is a whole
/// block and the same constant sets the array length and the round count.
pub(super) trait Schedule: sealed::Sealed {
    const NR: usize;
    fn keys(&self) -> &[[u8; 16]];
}

#[derive(Clone)]
pub(crate) enum AesKey {
    K128(Aes128),
    K256(Aes256),
}

macro_rules! schedule {
    ($name:ident, $variant:ident, $bytes:literal, $nr:literal) => {
        #[derive(Clone)]
        pub(crate) struct $name {
            keys: crate::Zeroizing<[[u8; 16]; $nr + 1]>,
            backend: Backend,
        }

        impl $name {
            pub(crate) fn new(key: &crate::Zeroizing<[u8; $bytes]>) -> Self {
                Self::expand(key, detect_backend())
            }

            #[cfg(test)]
            pub(crate) fn new_software(key: &crate::Zeroizing<[u8; $bytes]>) -> Self {
                Self::expand(key, Backend::Software)
            }

            fn expand(key: &crate::Zeroizing<[u8; $bytes]>, backend: Backend) -> Self {
                let mut keys = crate::Zeroizing::new([[0; 16]; $nr + 1]);
                key_expansion(backend, &key[..], keys.as_flattened_mut());
                Self { keys, backend }
            }
        }

        impl sealed::Sealed for $name {}
        impl Schedule for $name {
            const NR: usize = $nr;
            fn keys(&self) -> &[[u8; 16]] {
                &self.keys[..]
            }
        }

        impl From<$name> for AesKey {
            fn from(schedule: $name) -> Self {
                Self::$variant(schedule)
            }
        }

        impl crate::zeroize::ZeroizeOnDrop for $name {}
    };
}
schedule!(Aes128, K128, 16, 10);
schedule!(Aes256, K256, 32, 14);
impl crate::zeroize::ZeroizeOnDrop for AesKey {}

// Match once at a kernel boundary. The body is monomorphised separately
// for each schedule, including inside target-feature entry points.
macro_rules! with_schedule {
    ($key:expr, |$s:ident| $body:expr) => {
        match $key {
            $crate::cipher::aes::AesKey::K128($s) => $body,
            $crate::cipher::aes::AesKey::K256($s) => $body,
        }
    };
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) use with_schedule;

impl AesKey {
    #[cfg(target_arch = "x86_64")]
    pub(super) fn wide_tier(&self) -> Option<Tier> {
        match with_schedule!(self, |s| s.backend) {
            Backend::Software => None,
            Backend::Hardware { wide, .. } => wide,
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub(super) fn hardware(&self) -> Option<AesIsa> {
        match with_schedule!(self, |s| s.backend) {
            Backend::Software => None,
            Backend::Hardware { isa } => Some(isa),
        }
    }

    #[inline]
    pub(crate) fn encrypt_block(&self, block: &mut [u8; 16]) {
        with_schedule!(self, |s| crypt_block::<_, false>(s.backend, s, block));
    }

    #[cfg(test)]
    fn decrypt_block(&self, block: &mut [u8; 16]) {
        with_schedule!(self, |s| crypt_block::<_, true>(s.backend, s, block));
    }

    #[inline]
    pub(super) fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        with_schedule!(self, |s| crypt_blocks::<_, false>(s.backend, s, blocks));
    }

    #[inline]
    pub(super) fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        with_schedule!(self, |s| crypt_blocks::<_, true>(s.backend, s, blocks));
    }
}

pub(super) fn whole_blocks(bytes: &mut [u8]) -> Result<&mut [[u8; 16]], super::InvalidLength> {
    let (blocks, tail) = bytes.as_chunks_mut();
    if tail.is_empty() {
        Ok(blocks)
    } else {
        Err(super::InvalidLength)
    }
}

#[inline]
fn crypt_block<S: Schedule, const DEC: bool>(backend: Backend, s: &S, block: &mut [u8; 16]) {
    match backend {
        Backend::Software => {
            if DEC {
                soft::decrypt(s, block);
            } else {
                soft::encrypt(s, block);
            }
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        Backend::Hardware { isa, .. } => {
            if DEC {
                hardware::decrypt_block(isa, s, block);
            } else {
                hardware::encrypt_block(isa, s, block);
            }
        }
    }
}

#[inline]
fn crypt_blocks<S: Schedule, const DEC: bool>(backend: Backend, s: &S, blocks: &mut [[u8; 16]]) {
    let blocks = blocks.as_flattened_mut();
    match backend {
        Backend::Software => soft::crypt_blocks::<S, DEC>(s, blocks),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        Backend::Hardware { isa, .. } => {
            if DEC {
                hardware::decrypt_blocks(isa, s, blocks);
            } else {
                hardware::encrypt_blocks(isa, s, blocks);
            }
        }
    }
}

/// SubWord: the S-box on the four bytes of a key-schedule word, on the
/// backend's S-box (the AES instruction when present, else the bitsliced
/// circuit with the spare lanes zero).
#[inline]
fn sub_word(backend: Backend, w: [u8; 4]) -> [u8; 4] {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if let Backend::Hardware { isa, .. } = backend {
        return hardware::sub_word(isa, w);
    }
    let _ = backend;
    let mut s = [u32::from_le_bytes(w) as u128];
    soft::sub_layer(&mut s, false);
    let out = (s[0] as u32).to_le_bytes();
    crate::zeroize::Zeroize::zeroize(&mut s);
    out
}

/// Expand the key into one 16-byte block per round plus the initial key.
///
/// Word-oriented (FIPS-197 §5.2 as written): the schedule is built as
/// little-endian `u32` words - RotWord is a rotate, the XORs are one word
/// each - and serialised once at the end, instead of byte loops per word.
fn key_expansion(backend: Backend, key: &[u8], out: &mut [u8]) {
    let nk = key.len() / 4;
    let total_words = out.len() / 4;
    // At most 60 words (AES-256: 4 × 15).
    let mut w = [0u32; 60];
    for (wi, k) in w.iter_mut().zip(key.as_chunks::<4>().0) {
        *wi = u32::from_le_bytes(*k);
    }

    let mut rcon = 1u8;
    for i in nk..total_words {
        let mut t = w[i - 1];
        if i % nk == 0 {
            // RotWord (bytes `t1 t2 t3 t0`; byte 0 is the low byte of the
            // little-endian word, so this is a rotate right by 8), then
            // SubWord, then XOR the round constant into byte 0.
            t = u32::from_le_bytes(sub_word(backend, t.rotate_right(8).to_le_bytes()))
                ^ rcon as u32;
            // rcon = xtime(rcon); public, so the branch is fine.
            rcon = (rcon << 1) ^ if rcon & 0x80 != 0 { 0x1b } else { 0 };
        } else if nk > 6 && i % nk == 4 {
            // AES-256 applies an extra SubWord a quarter of the way in.
            t = u32::from_le_bytes(sub_word(backend, t.to_le_bytes()));
        }
        w[i] = w[i - nk] ^ t;
    }
    for (o, wi) in out.as_chunks_mut::<4>().0.iter_mut().zip(w.iter()) {
        *o = wi.to_le_bytes();
    }
    // The word array is a second copy of the whole schedule.
    crate::zeroize::Zeroize::zeroize(&mut w);
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct AesRounds {
    backend: Backend,
}

#[cfg(test)]
impl AesRounds {
    /// Probes the CPU (cached) and picks the backend.
    #[inline]
    pub(crate) fn detect() -> Self {
        AesRounds {
            backend: detect_backend(),
        }
    }

    /// One bare AES round (AESENC: `MixColumns(ShiftRows(SubBytes(state))) ⊕ rk`) on the cached backend.
    #[inline]
    pub(crate) fn round(self, state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
        match self.backend {
            Backend::Software => soft::aes_round_soft(state, round_key),
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Backend::Hardware { isa, .. } => hardware::aes_round(isa, state, round_key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soft::{aes_round_soft, inv_mix_columns, inv_shift_rows, sub_layer};
    use straumr_test_support::from_hex;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn hardware_wipes_round_keys() {
        crate::cpu::levels::at_every_level("aes wipes", || {
            if matches!(detect_backend(), Backend::Software) {
                return;
            }
            let cipher = AesKey::from(Aes256::new(&crate::Zeroizing::new([0u8; 32])));
            let mut buf = [0u8; 128];
            let encrypted = crate::cpu::count_wiped(|| {
                cipher.encrypt_blocks(
                    crate::cipher::aes::whole_blocks(&mut buf)
                        .expect("encrypt_blocks needs whole blocks"),
                )
            });
            let decrypted = crate::cpu::count_wiped(|| {
                cipher.decrypt_blocks(
                    crate::cipher::aes::whole_blocks(&mut buf)
                        .expect("decrypt_blocks needs whole blocks"),
                )
            });
            assert!(encrypted >= 15);
            assert!(decrypted >= 15);
        });
    }

    /// A buffer that is not a whole number of blocks is rejected outright
    /// (in release builds too) instead of having its tail skipped.
    #[test]
    #[should_panic(expected = "encrypt_blocks needs whole blocks")]
    fn encrypt_blocks_rejects_partial_block() {
        let cipher = AesKey::from(Aes128::new(&crate::Zeroizing::new([0u8; 16])));
        let mut buf = [0u8; 24];
        cipher.encrypt_blocks(
            crate::cipher::aes::whole_blocks(&mut buf).expect("encrypt_blocks needs whole blocks"),
        );
    }

    #[test]
    #[should_panic(expected = "decrypt_blocks needs whole blocks")]
    fn decrypt_blocks_rejects_partial_block() {
        let cipher = AesKey::from(Aes256::new(&crate::Zeroizing::new([0u8; 32])));
        let mut buf = [0u8; 40];
        cipher.decrypt_blocks(
            crate::cipher::aes::whole_blocks(&mut buf).expect("decrypt_blocks needs whole blocks"),
        );
    }

    #[test]
    fn fips197_aes128() {
        let key = from_hex::<16>("000102030405060708090a0b0c0d0e0f");
        let cipher = AesKey::from(Aes128::new(&crate::Zeroizing::new(key)));
        let mut block = from_hex::<16>("00112233445566778899aabbccddeeff");
        cipher.encrypt_block(&mut block);
        assert_eq!(block, from_hex::<16>("69c4e0d86a7b0430d8cdb78070b4c55a"));
        cipher.decrypt_block(&mut block);
        assert_eq!(block, from_hex::<16>("00112233445566778899aabbccddeeff"));
    }

    #[test]
    fn fips197_aes256() {
        let key =
            from_hex::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let cipher = AesKey::from(Aes256::new(&crate::Zeroizing::new(key)));
        let mut block = from_hex::<16>("00112233445566778899aabbccddeeff");
        cipher.encrypt_block(&mut block);
        assert_eq!(block, from_hex::<16>("8ea2b7ca516745bfeafc49904b496089"));
        cipher.decrypt_block(&mut block);
        assert_eq!(block, from_hex::<16>("00112233445566778899aabbccddeeff"));
    }

    use straumr_test_support::random::fill;

    /// The published answers and the backend comparison at every capability
    /// level, AES instructions without the wide baseline included.
    #[test]
    fn known_answers_at_every_level() {
        let ran = crate::cpu::levels::at_every_level("aes", || {
            fips197_aes128();
            fips197_aes256();
            hardware_matches_software();
            sub_word_backends_agree();
            aes_round_hardware_matches_software();
        });
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        use crate::cpu::levels::{Kernel, Level};
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        for kernel in [
            Kernel::AES_ENCRYPT_BLOCK,
            Kernel::AES_DECRYPT_BLOCK,
            Kernel::AES_ENCRYPT_BLOCKS,
            Kernel::AES_DECRYPT_BLOCKS,
            Kernel::AES_SUB_WORD,
            Kernel::AES_AES_ROUND,
        ] {
            #[cfg(target_arch = "x86_64")]
            ran.expect(Level::AES_ONLY, kernel);
            #[cfg(target_arch = "aarch64")]
            ran.expect(Level::ARMV8_CRYPTO, kernel);
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = ran;
    }

    /// The default suite order hangs on this answer: hardware AES-GCM needs
    /// the carry-less multiply beside the AES instructions, and neither alone
    /// counts.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn gcm_acceleration_needs_aes_and_carryless_multiply() {
        use crate::cpu::levels::with_level;
        for level in ["portable", "aes-only", "clmul-only"] {
            assert!(!with_level(level, gcm_accelerated), "{level}");
        }
        for level in ["westmere", "sandybridge", "haswell", "host"] {
            assert_eq!(
                with_level(level, gcm_accelerated),
                crate::cpu::WideXmm::get().is_some(),
                "{level}"
            );
        }
    }

    /// On a host with a hardware AES extension, the default backend must agree
    /// byte-for-byte with the constant-time software path - for single blocks
    /// and for the batched `encrypt_blocks`/`decrypt_blocks` (which exercise the
    /// hardware pipeline and its remainder), across all key
    /// sizes. On a host without the extension both sides are software and this
    /// still holds trivially. CI's aarch64 runner exercises the ARM path here.
    #[test]
    fn hardware_matches_software() {
        macro_rules! check {
            ($ty:ident, $kb:literal) => {{
                let mut key = [0u8; $kb];
                fill(0xA5A5_0000 + $kb, &mut key);
                let hw = AesKey::from($ty::new(&crate::Zeroizing::new(key)));
                let sw = AesKey::from($ty::new_software(&crate::Zeroizing::new(key)));

                // Single block.
                let mut a = [0u8; 16];
                fill(1, &mut a);
                let (mut h1, mut s1) = (a, a);
                hw.encrypt_block(&mut h1);
                sw.encrypt_block(&mut s1);
                assert_eq!(h1, s1, "{} enc_block", stringify!($ty));
                hw.decrypt_block(&mut h1);
                assert_eq!(h1, a, "{} dec_block roundtrip", stringify!($ty));

                // Batched: 23 blocks, two groups of eight and seven left over.
                let mut data = [0u8; 16 * 23];
                fill(0xDEAD_BEEF, &mut data);
                let (mut hb, mut sb) = (data, data);
                hw.encrypt_blocks(
                    crate::cipher::aes::whole_blocks(&mut hb)
                        .expect("encrypt_blocks needs whole blocks"),
                );
                sw.encrypt_blocks(
                    crate::cipher::aes::whole_blocks(&mut sb)
                        .expect("encrypt_blocks needs whole blocks"),
                );
                assert_eq!(hb, sb, "{} encrypt_blocks", stringify!($ty));
                hw.decrypt_blocks(
                    crate::cipher::aes::whole_blocks(&mut hb)
                        .expect("decrypt_blocks needs whole blocks"),
                );
                assert_eq!(hb, data, "{} decrypt_blocks roundtrip", stringify!($ty));
            }};
        }
        check!(Aes128, 16);

        check!(Aes256, 32);
    }

    /// Byte-wise FIPS-197 rounds over the scalar `gf_inv` S-box and `gf_mul`
    /// (the implementation the word-level software path replaced), as an
    /// oracle for the forward and inverse round transforms.
    fn reference_round(s: [u8; 16], rk: [u8; 16]) -> [u8; 16] {
        use gf::{gf_mul, sub_byte};
        let mut t = [0u8; 16];
        for c in 0..4 {
            for r in 0..4 {
                t[4 * c + r] = sub_byte(s[4 * ((c + r) % 4) + r]);
            }
        }
        let mut out = [0u8; 16];
        for c in 0..4 {
            let a = &t[4 * c..4 * c + 4];
            for r in 0..4 {
                out[4 * c + r] = gf_mul(a[r], 2)
                    ^ gf_mul(a[(r + 1) % 4], 3)
                    ^ a[(r + 2) % 4]
                    ^ a[(r + 3) % 4]
                    ^ rk[4 * c + r];
            }
        }
        out
    }

    fn reference_inv_round(s: [u8; 16]) -> [u8; 16] {
        use gf::{gf_mul, inv_sub_byte};
        let mut m = [0u8; 16];
        for c in 0..4 {
            let a = &s[4 * c..4 * c + 4];
            for r in 0..4 {
                m[4 * c + r] = gf_mul(a[r], 0x0e)
                    ^ gf_mul(a[(r + 1) % 4], 0x0b)
                    ^ gf_mul(a[(r + 2) % 4], 0x0d)
                    ^ gf_mul(a[(r + 3) % 4], 0x09);
            }
        }
        let mut out = [0u8; 16];
        for c in 0..4 {
            for r in 0..4 {
                out[4 * ((c + r) % 4) + r] = inv_sub_byte(m[4 * c + r]);
            }
        }
        out
    }

    #[test]
    fn software_round_matches_bytewise_reference() {
        let mut st = [0u8; 16];
        let mut rk = [0u8; 16];
        for seed in 0..512u64 {
            fill(seed, &mut st);
            fill(seed ^ 0xA5A5, &mut rk);
            if seed < 256 {
                st = [seed as u8; 16]; // every byte value in every lane
            }
            let fwd = aes_round_soft(st, rk);
            assert_eq!(fwd, reference_round(st, rk), "fwd seed {seed}");
            // inv_mix_columns ∘ inv_shift_rows ∘ inv_sub undoes the round.
            let mut s = [u128::from_le_bytes(fwd) ^ u128::from_le_bytes(rk)];
            s[0] = inv_mix_columns(s[0]);
            assert_eq!(reference_inv_round(fwd_xor(fwd, rk)), st, "ref inv {seed}");
            s[0] = inv_shift_rows(s[0]);
            sub_layer(&mut s, true);
            assert_eq!(s[0].to_le_bytes(), st, "inv seed {seed}");
        }
    }

    fn fwd_xor(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
        core::array::from_fn(|i| a[i] ^ b[i])
    }

    /// The key-schedule SubWord on the detected backend (the AES instruction
    /// on a host that has one) must match the bitsliced software S-box for
    /// every byte value in every lane.
    #[test]
    fn sub_word_backends_agree() {
        let hw = detect_backend();
        for x in 0u32..256 {
            for lane in 0..4 {
                let w = (0x9e37_79b9u32.rotate_left(x) & !(0xff << (8 * lane)) | x << (8 * lane))
                    .to_le_bytes();
                let expect: [u8; 4] = core::array::from_fn(|i| gf::sub_byte(w[i]));
                assert_eq!(sub_word(Backend::Software, w), expect, "sw {w:02x?}");
                assert_eq!(sub_word(hw, w), expect, "hw {w:02x?}");
            }
        }
    }

    /// The hardware bare AES round must equal the software round for all inputs.
    #[test]
    fn aes_round_hardware_matches_software() {
        let mut st = [0u8; 16];
        let mut rk = [0u8; 16];
        for seed in 0..256u64 {
            fill(seed, &mut st);
            fill(seed ^ 0x5555, &mut rk);
            assert_eq!(
                AesRounds::detect().round(st, rk),
                aes_round_soft(st, rk),
                "seed {seed}"
            );
        }
    }

    #[test]
    fn roundtrip_all_byte_values() {
        let key = from_hex::<16>("2b7e151628aed2a6abf7158809cf4f3c");
        let cipher = AesKey::from(Aes128::new(&crate::Zeroizing::new(key)));
        for v in 0u16..=255 {
            let original = [v as u8; 16];
            let mut block = original;
            cipher.encrypt_block(&mut block);
            assert_ne!(block, original, "ciphertext should differ from plaintext");
            cipher.decrypt_block(&mut block);
            assert_eq!(block, original);
        }
    }
}
