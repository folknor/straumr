//! ARMv8 AES hardware backend (aarch64).
//!
//! Uses the `aes` (FEAT_AES) Crypto Extension via `core::arch::aarch64`
//! intrinsics. The AESE/AESD instructions are data-independent (constant-time)
//! in hardware, preserving the crate's constant-time guarantee.
//!
//! The round keys are
//! read straight from the software-expanded FIPS-197 `rk` byte array, one
//! `vld1q` per round key per group of blocks - never copied into a stack
//! array, so there is no schedule spill to wipe and no memcpy prologue.
//!
//! The round count is a schedule constant (`NR` ∈ {10, 14}): each `Aes*`
//! variant monomorphises its own kernels, so the round loops unroll fully and
//! the key offsets are immediates. The batch kernels are *round-major* over
//! eight independent blocks (all eight through round `r`, then round `r+1`):
//! the AESE→AESMC chains of the eight blocks interleave in the pipeline, hiding
//! the ~3-cycle latency of each pair.
//!
//! `vaeseq_u8(x, k)` computes `ShiftRows(SubBytes(x XOR k))` and `vaesmcq_u8`
//! the MixColumns, so each AESE folds one AddRoundKey with the *next* round's
//! byte/row transform - hence the off-by-one key indexing below, which matches
//! the canonical OpenSSL `aesv8` sequences. Decryption uses AESD/AESIMC over the
//! forward schedule taken in reverse (equivalent inverse cipher); the
//! InvMixColumns of the middle round keys is applied on the fly, once per key
//! per group, so no transformed schedule ever exists in memory.
use super::Schedule;
use crate::cpu;
use core::arch::aarch64::*;

cpu::entry! { ArmAes => @AES_SUB_WORD
    /// SubWord for the key schedule.
    pub(super) fn sub_word(w: [u8; 4]) -> [u8; 4] = sub_word_kernel;
}
cpu::entry! { ArmAes => @AES_ENCRYPT_BLOCK
    /// Single forward block.
    pub(super) fn encrypt_block{S: Schedule}[S](round_keys: &S, block: &mut [u8; 16]) = encrypt_one;
}
cpu::entry! { ArmAes => @AES_DECRYPT_BLOCK
    /// Single inverse block.
    pub(super) fn decrypt_block{S: Schedule}[S](round_keys: &S, block: &mut [u8; 16]) = decrypt_one;
}
cpu::entry! { ArmAes => @AES_ENCRYPT_BLOCKS
    /// Forward permutation over the independent blocks of `blocks`.
    pub(super) fn encrypt_blocks{S: Schedule}[S](round_keys: &S, blocks: &mut [u8]) = encrypt_many;
}
cpu::entry! { ArmAes => @AES_DECRYPT_BLOCKS
    /// Inverse permutation over the independent blocks of `blocks`.
    pub(super) fn decrypt_blocks{S: Schedule}[S](round_keys: &S, blocks: &mut [u8]) = decrypt_many;
}
#[cfg(test)]
cpu::entry! { ArmAes => @AES_AES_ROUND
    /// One bare AES round.
    pub(super) fn aes_round(state: [u8; 16], rk: [u8; 16]) -> [u8; 16] = aes_round_kernel;
}

/// Loads round key `i` as a complete block.
#[inline]
#[target_feature(enable = "aes")]
pub(in crate::cipher) fn rk(rk: &impl Schedule, i: usize) -> uint8x16_t {
    cpu::from_array(&rk.keys()[i])
}

/// Forward cipher over `N` independent blocks held in registers, round-major:
/// every block goes through round `r` before any goes through `r + 1`, so
/// the `N` AESE→AESMC chains overlap. `NR` is the round count; the schedule
/// holds `NR + 1` keys.
#[inline]
#[target_feature(enable = "aes")]
fn enc_n<S: Schedule, const N: usize>(round_keys: &S, b: &mut [uint8x16_t; N]) {
    for r in 0..S::NR - 1 {
        let k = rk(round_keys, r);
        for bj in b.iter_mut() {
            *bj = vaesmcq_u8(vaeseq_u8(*bj, k));
        }
    }
    let k = rk(round_keys, S::NR - 1);
    let last = rk(round_keys, S::NR);
    for bj in b.iter_mut() {
        *bj = veorq_u8(vaeseq_u8(*bj, k), last);
    }
}

/// Inverse cipher over `N` independent blocks (equivalent inverse cipher with
/// the forward schedule, the canonical OpenSSL aesv8 decrypt): the first AESD
/// uses the raw last round key, each middle key is InvMixColumns-transformed
/// (`vaesimcq`, once per key per group of `N` blocks, off the blocks'
/// dependency chain) before its AESD, and the state is InvMixColumns'd between
/// rounds. `AESD(x,k) = InvSubBytes(InvShiftRows(x XOR k))`.
#[inline]
#[target_feature(enable = "aes")]
fn dec_n<S: Schedule, const N: usize>(round_keys: &S, b: &mut [uint8x16_t; N]) {
    let k = rk(round_keys, S::NR);
    for bj in b.iter_mut() {
        *bj = vaesdq_u8(*bj, k);
    }
    for r in (1..S::NR).rev() {
        let k = vaesimcq_u8(rk(round_keys, r));
        for bj in b.iter_mut() {
            *bj = vaesdq_u8(vaesimcq_u8(*bj), k);
        }
    }
    let k = rk(round_keys, 0);
    for bj in b.iter_mut() {
        *bj = veorq_u8(*bj, k);
    }
}

/// Loads `N` blocks.
#[inline]
#[target_feature(enable = "aes")]
fn load_n<const N: usize>(blocks: &[[u8; 16]; N]) -> [uint8x16_t; N] {
    let mut b = [vdupq_n_u8(0); N];
    for (bj, block) in b.iter_mut().zip(blocks) {
        *bj = cpu::from_array(block);
    }
    b
}

/// Stores `N` blocks.
#[inline]
#[target_feature(enable = "aes")]
fn store_n<const N: usize>(blocks: &mut [[u8; 16]; N], b: &[uint8x16_t; N]) {
    for (bj, block) in b.iter().zip(blocks) {
        cpu::to_array(block, *bj);
    }
}

/// One bare AES round (AESENC semantics): `MixColumns(ShiftRows(SubBytes(state)))
/// ⊕ rk`. `vaeseq_u8(x, 0)` gives `ShiftRows(SubBytes(x))` (AddRoundKey with a
/// zero key is a no-op), `vaesmcq_u8` the MixColumns, then XOR the round key.
#[target_feature(enable = "aes")]
#[cfg(test)]
fn aes_round_kernel(state: [u8; 16], rk: [u8; 16]) -> [u8; 16] {
    let s = cpu::from_array(&state);
    let k = cpu::from_array(&rk);
    let r = veorq_u8(vaesmcq_u8(vaeseq_u8(s, vdupq_n_u8(0))), k);
    let mut out = [0u8; 16];
    cpu::to_array(&mut out, r);
    out
}

/// SubWord for the key schedule. With the word broadcast to all four columns,
/// ShiftRows only moves bytes between identical columns, so lane 0 of
/// `AESE(dup(w), 0)` is exactly `SubBytes(w)`.
#[target_feature(enable = "aes")]
fn sub_word_kernel(w: [u8; 4]) -> [u8; 4] {
    let v = vreinterpretq_u8_u32(vdupq_n_u32(u32::from_le_bytes(w)));
    let s = vaeseq_u8(v, vdupq_n_u8(0));
    vgetq_lane_u32::<0>(vreinterpretq_u32_u8(s)).to_le_bytes()
}

/// Single forward block. The state stays in registers and the round keys are
/// read from the schedule, so nothing secret touches this frame.
#[target_feature(enable = "aes")]
fn encrypt_one<S: Schedule>(round_keys: &S, block: &mut [u8; 16]) {
    let mut b = [cpu::from_array(block)];
    enc_n::<S, 1>(round_keys, &mut b);
    cpu::to_array(block, b[0]);
}

/// Single inverse block.
#[target_feature(enable = "aes")]
fn decrypt_one<S: Schedule>(round_keys: &S, block: &mut [u8; 16]) {
    let mut b = [cpu::from_array(block)];
    dec_n::<S, 1>(round_keys, &mut b);
    cpu::to_array(block, b[0]);
}

/// Forward permutation over independent 16-byte blocks, eight at a time
/// round-major, then a four-block group and single blocks for the remainder.
/// `blocks.len()` must be a multiple of 16.
#[target_feature(enable = "aes")]
fn encrypt_many<S: Schedule>(round_keys: &S, blocks: &mut [u8]) {
    let (groups, rest) = blocks.as_chunks_mut::<16>().0.as_chunks_mut::<8>();
    // Hoisted so the wipe below covers the last group's outputs (raw
    // keystream when the caller is a CTR mode).
    let mut b = [vdupq_n_u8(0); 8];
    for c in groups {
        b = load_n::<8>(c);
        enc_n::<S, 8>(round_keys, &mut b);
        store_n::<8>(c, &b);
    }
    let (fours, rest) = rest.as_chunks_mut::<4>();
    for c in fours {
        let mut q = load_n::<4>(c);
        enc_n::<S, 4>(round_keys, &mut q);
        store_n::<4>(c, &q);
        b[..4].copy_from_slice(&q);
    }
    for block in rest {
        let mut s = [cpu::from_array(block)];
        enc_n::<S, 1>(round_keys, &mut s);
        cpu::to_array(block, s[0]);
        b[0] = s[0];
    }
    cpu::wipe(&mut b);
}

/// Inverse permutation over independent 16-byte blocks, eight at a time
/// round-major. `blocks.len()` must be a multiple of 16.
#[target_feature(enable = "aes")]
fn decrypt_many<S: Schedule>(round_keys: &S, blocks: &mut [u8]) {
    let (groups, rest) = blocks.as_chunks_mut::<16>().0.as_chunks_mut::<8>();
    let mut b = [vdupq_n_u8(0); 8];
    for c in groups {
        b = load_n::<8>(c);
        dec_n::<S, 8>(round_keys, &mut b);
        store_n::<8>(c, &b);
    }
    let (fours, rest) = rest.as_chunks_mut::<4>();
    for c in fours {
        let mut q = load_n::<4>(c);
        dec_n::<S, 4>(round_keys, &mut q);
        store_n::<4>(c, &q);
        b[..4].copy_from_slice(&q);
    }
    for block in rest {
        let mut s = [cpu::from_array(block)];
        dec_n::<S, 1>(round_keys, &mut s);
        cpu::to_array(block, s[0]);
        b[0] = s[0];
    }
    cpu::wipe(&mut b);
}
