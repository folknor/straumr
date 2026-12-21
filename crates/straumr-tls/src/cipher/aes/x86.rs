//! AES-NI hardware backend (x86_64): single blocks and narrow batches, which
//! need AES-NI and SSE2 only. [`super::x86_wide`] holds the wide paths. Both
//! read the forward schedule directly and derive inverse round keys with
//! AESIMC as needed.

use super::Schedule;
use crate::cpu;
use core::arch::x86_64::*;

cpu::entry! { AesNi =>
    /// SubWord for the key schedule.
    pub(super) fn sub_word(w: [u8; 4]) -> [u8; 4] = sub_word_kernel;
}
cpu::entry! { AesNi =>
    /// Single forward block.
    pub(super) fn encrypt_block{S: Schedule}[S](round_keys: &S, block: &mut [u8; 16]) = encrypt_one;
}
cpu::entry! { AesNi =>
    /// Single inverse block.
    pub(super) fn decrypt_block{S: Schedule}[S](round_keys: &S, block: &mut [u8; 16]) = decrypt_one;
}
cpu::entry! { AesNi =>
    /// Forward permutation over the independent blocks of `blocks`.
    pub(super) fn encrypt_blocks{S: Schedule}[S](round_keys: &S, blocks: &mut [u8]) = encrypt_many;
}
cpu::entry! { AesNi =>
    /// Inverse permutation over the independent blocks of `blocks`.
    pub(super) fn decrypt_blocks{S: Schedule}[S](round_keys: &S, blocks: &mut [u8]) = decrypt_many;
}
#[cfg(test)]
cpu::entry! { AesNi =>
    /// One bare AES round.
    pub(super) fn aes_round(state: [u8; 16], rk: [u8; 16]) -> [u8; 16] = aes_round_kernel;
}

/// Loads round key `i` (one complete block) into a 128-bit register.
#[inline]
#[target_feature(enable = "sse2")]
fn rk(rk: &impl Schedule, i: usize) -> __m128i {
    cpu::from_array(&rk.keys()[i])
}

/// One bare AES round (AESENC): `MixColumns(ShiftRows(SubBytes(state))) ⊕ rk`.
/// The AEGIS/AEZ round primitive.
#[target_feature(enable = "aes,sse2")]
#[cfg(test)]
fn aes_round_kernel(state: [u8; 16], rk: [u8; 16]) -> [u8; 16] {
    let s = cpu::from_array(&state);
    let k = cpu::from_array(&rk);
    let r = _mm_aesenc_si128(s, k);
    let mut out = [0u8; 16];
    cpu::to_array(&mut out, r);
    out
}

/// SubWord for the key schedule: `AESKEYGENASSIST` with a zero round constant
/// puts `SubWord(X[1])` in lane 0 (RotWord and Rcon stay in the shared
/// software schedule, which keeps the round-constant immediate out of a
/// per-round match).
#[target_feature(enable = "aes,sse2")]
fn sub_word_kernel(w: [u8; 4]) -> [u8; 4] {
    let v = _mm_set1_epi32(i32::from_le_bytes(w));
    let s = _mm_aeskeygenassist_si128::<0>(v);
    _mm_cvtsi128_si32(s).to_le_bytes()
}

/// Single forward block via AES-NI.
#[target_feature(enable = "aes,sse2")]
fn encrypt_one<S: Schedule>(round_keys: &S, block: &mut [u8; 16]) {
    let mut s = cpu::from_array(block);
    s = _mm_xor_si128(s, rk(round_keys, 0));
    for r in 1..S::NR {
        s = _mm_aesenc_si128(s, rk(round_keys, r));
    }
    s = _mm_aesenclast_si128(s, rk(round_keys, S::NR));
    cpu::to_array(block, s);
}

/// Single inverse block via AES-NI (equivalent inverse cipher).
#[target_feature(enable = "aes,sse2")]
fn decrypt_one<S: Schedule>(round_keys: &S, block: &mut [u8; 16]) {
    let mut s = cpu::from_array(block);
    s = _mm_xor_si128(s, rk(round_keys, S::NR));
    for r in (1..S::NR).rev() {
        s = _mm_aesdec_si128(s, _mm_aesimc_si128(rk(round_keys, r)));
    }
    s = _mm_aesdeclast_si128(s, rk(round_keys, 0));
    cpu::to_array(block, s);
}

/// Forward permutation over independent 16-byte blocks, pipelining 8 at a time
/// so the AESENC latency is hidden. `blocks.len()` must be a multiple of 16.
#[target_feature(enable = "aes,sse2")]
fn encrypt_many<S: Schedule>(round_keys: &S, blocks: &mut [u8]) {
    // Preload the schedule once (≤ 15 round keys for AES-256).
    let mut ks = [_mm_setzero_si128(); 15];
    for (i, k) in ks.iter_mut().enumerate().take(S::NR + 1) {
        *k = rk(round_keys, i);
    }

    let (groups, rest) = blocks.as_chunks_mut::<16>().0.as_chunks_mut::<8>();
    // Hoisted so the wipe below covers the last group's outputs (raw
    // keystream when the caller is a CTR mode).
    let mut b = [_mm_setzero_si128(); 8];
    for c in groups {
        for (bj, block) in b.iter_mut().zip(c.iter()) {
            *bj = cpu::from_array(block);
        }
        for bj in &mut b {
            *bj = _mm_xor_si128(*bj, ks[0]);
        }
        for &k in ks.iter().take(S::NR).skip(1) {
            for bj in &mut b {
                *bj = _mm_aesenc_si128(*bj, k);
            }
        }
        for bj in &mut b {
            *bj = _mm_aesenclast_si128(*bj, ks[S::NR]);
        }
        for (&bj, block) in b.iter().zip(c.iter_mut()) {
            cpu::to_array(block, bj);
        }
    }

    for block in rest {
        let mut s = cpu::from_array(block);
        s = _mm_xor_si128(s, ks[0]);
        for &k in ks.iter().take(S::NR).skip(1) {
            s = _mm_aesenc_si128(s, k);
        }
        s = _mm_aesenclast_si128(s, ks[S::NR]);
        cpu::to_array(block, s);
    }
    cpu::wipe(&mut ks);
    cpu::wipe(&mut b);
}

/// Inverse permutation over independent 16-byte blocks, pipelining 8 at a time.
/// `blocks.len()` must be a multiple of 16.
#[target_feature(enable = "aes,sse2")]
fn decrypt_many<S: Schedule>(round_keys: &S, blocks: &mut [u8]) {
    // Equivalent-inverse-cipher schedule: rk[0], imc(rk[1..S::NR]), rk[S::NR].
    let mut ks = [_mm_setzero_si128(); 15];
    ks[0] = rk(round_keys, 0);
    ks[S::NR] = rk(round_keys, S::NR);
    for (i, k) in ks.iter_mut().enumerate().take(S::NR).skip(1) {
        *k = _mm_aesimc_si128(rk(round_keys, i));
    }

    let (groups, rest) = blocks.as_chunks_mut::<16>().0.as_chunks_mut::<8>();
    let mut b = [_mm_setzero_si128(); 8];
    for c in groups {
        for (bj, block) in b.iter_mut().zip(c.iter()) {
            *bj = cpu::from_array(block);
        }
        for bj in &mut b {
            *bj = _mm_xor_si128(*bj, ks[S::NR]);
        }
        for r in (1..S::NR).rev() {
            for bj in &mut b {
                *bj = _mm_aesdec_si128(*bj, ks[r]);
            }
        }
        for bj in &mut b {
            *bj = _mm_aesdeclast_si128(*bj, ks[0]);
        }
        for (&bj, block) in b.iter().zip(c.iter_mut()) {
            cpu::to_array(block, bj);
        }
    }

    for block in rest {
        let mut s = cpu::from_array(block);
        s = _mm_xor_si128(s, ks[S::NR]);
        for r in (1..S::NR).rev() {
            s = _mm_aesdec_si128(s, ks[r]);
        }
        s = _mm_aesdeclast_si128(s, ks[0]);
        cpu::to_array(block, s);
    }
    // This is the only copy of the AESIMC-transformed inverse schedule
    // anywhere - the cipher struct keeps just the forward keys - so its
    // spill slots are the only place it could survive.
    cpu::wipe(&mut ks);
    cpu::wipe(&mut b);
}
