//! AES-NI hardware backend (x86_64).
//!
//! The single-block and narrow batch paths require AES-NI and SSE2.
//! The wide ECB and CBC paths use the tier captured at key expansion.
//! All read the forward schedule directly and derive inverse round keys
//! with AESIMC as needed.
#![allow(unsafe_code)]

use super::Schedule;
use crate::cipher::wide_x86::*;
use core::arch::x86_64::*;

/// Loads round key `i` (one complete block) into a 128-bit register.
#[inline]
#[target_feature(enable = "sse2")]
unsafe fn rk(rk: &impl Schedule, i: usize) -> __m128i {
    unsafe { _mm_loadu_si128(rk.keys()[i].as_ptr() as *const __m128i) }
}

/// One bare AES round (AESENC): `MixColumns(ShiftRows(SubBytes(state))) ⊕ rk`.
/// The AEGIS/AEZ round primitive.
#[target_feature(enable = "aes,sse2")]
#[cfg(test)]
pub(super) unsafe fn aes_round(state: [u8; 16], rk: [u8; 16]) -> [u8; 16] {
    unsafe {
        let s = _mm_loadu_si128(state.as_ptr() as *const __m128i);
        let k = _mm_loadu_si128(rk.as_ptr() as *const __m128i);
        let r = _mm_aesenc_si128(s, k);
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, r);
        out
    }
}

/// SubWord for the key schedule: `AESKEYGENASSIST` with a zero round constant
/// puts `SubWord(X[1])` in lane 0 (RotWord and Rcon stay in the shared
/// software schedule, which keeps the round-constant immediate out of a
/// per-round match).
#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn sub_word(w: [u8; 4]) -> [u8; 4] {
    let v = _mm_set1_epi32(i32::from_le_bytes(w));
    let s = _mm_aeskeygenassist_si128::<0>(v);
    _mm_cvtsi128_si32(s).to_le_bytes()
}

/// Single forward block via AES-NI.
#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn encrypt_block<S: Schedule>(round_keys: &S, block: &mut [u8; 16]) {
    unsafe {
        let mut s = _mm_loadu_si128(block.as_ptr() as *const __m128i);
        s = _mm_xor_si128(s, rk(round_keys, 0));
        for r in 1..S::NR {
            s = _mm_aesenc_si128(s, rk(round_keys, r));
        }
        s = _mm_aesenclast_si128(s, rk(round_keys, S::NR));
        _mm_storeu_si128(block.as_mut_ptr() as *mut __m128i, s);
    }
}

/// Single inverse block via AES-NI (equivalent inverse cipher).
#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn decrypt_block<S: Schedule>(round_keys: &S, block: &mut [u8; 16]) {
    unsafe {
        let mut s = _mm_loadu_si128(block.as_ptr() as *const __m128i);
        s = _mm_xor_si128(s, rk(round_keys, S::NR));
        for r in (1..S::NR).rev() {
            s = _mm_aesdec_si128(s, _mm_aesimc_si128(rk(round_keys, r)));
        }
        s = _mm_aesdeclast_si128(s, rk(round_keys, 0));
        _mm_storeu_si128(block.as_mut_ptr() as *mut __m128i, s);
    }
}

/// Best-effort wipe of a preloaded `__m128i` schedule (or block group) before
/// the frame is released: a **volatile** zero store per lane followed by a
/// compiler fence, the same contract as [`crate::zeroize::Zeroize`] (which
/// cannot be used directly: `__m128i` is a vendor vector type, not a
/// `DefaultIsZeroes` scalar). The vectors are usually in registers, but with 15
/// keys plus 8 pipelined blocks the allocator does spill, and the spill slots
/// would otherwise keep the round keys (from which the AES key is trivially
/// recovered) alive on the stack. Same idiom as the `Aes*` round-key `Drop`.
#[inline]
#[target_feature(enable = "sse2")]
unsafe fn wipe_xmm(v: &mut [__m128i]) {
    for x in v.iter_mut() {
        // SAFETY: `x` is a live `&mut __m128i`, hence non-null, properly
        // aligned and exclusively held; a volatile store of a zero vector
        // through it is what `*x = _mm_setzero_si128()` does, minus the
        // optimizer's licence to treat it as a dead store.
        unsafe { core::ptr::write_volatile(x, _mm_setzero_si128()) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Forward permutation over independent 16-byte blocks, pipelining 8 at a time
/// so the AESENC latency is hidden. `blocks.len()` must be a multiple of 16.
#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn encrypt_blocks<S: Schedule>(round_keys: &S, blocks: &mut [u8]) {
    unsafe {
        // Preload the schedule once (≤ 15 round keys for AES-256).
        let mut ks = [_mm_setzero_si128(); 15];
        for (i, k) in ks.iter_mut().enumerate().take(S::NR + 1) {
            *k = rk(round_keys, i);
        }

        let mut wide = blocks.chunks_exact_mut(16 * 8);
        // Hoisted so the wipe below covers the last group's outputs (raw
        // keystream when the caller is a CTR mode).
        let mut b = [_mm_setzero_si128(); 8];
        for c in &mut wide {
            for (j, bj) in b.iter_mut().enumerate() {
                *bj = _mm_loadu_si128(c.as_ptr().add(j * 16) as *const __m128i);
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
            for (j, &bj) in b.iter().enumerate() {
                _mm_storeu_si128(c.as_mut_ptr().add(j * 16) as *mut __m128i, bj);
            }
        }

        for block in wide.into_remainder().chunks_exact_mut(16) {
            let mut s = _mm_loadu_si128(block.as_ptr() as *const __m128i);
            s = _mm_xor_si128(s, ks[0]);
            for &k in ks.iter().take(S::NR).skip(1) {
                s = _mm_aesenc_si128(s, k);
            }
            s = _mm_aesenclast_si128(s, ks[S::NR]);
            _mm_storeu_si128(block.as_mut_ptr() as *mut __m128i, s);
        }
        wipe_xmm(&mut ks);
        wipe_xmm(&mut b);
    }
}

/// Inverse permutation over independent 16-byte blocks, pipelining 8 at a time.
/// `blocks.len()` must be a multiple of 16.
#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn decrypt_blocks<S: Schedule>(round_keys: &S, blocks: &mut [u8]) {
    unsafe {
        // Equivalent-inverse-cipher schedule: rk[0], imc(rk[1..S::NR]), rk[S::NR].
        let mut ks = [_mm_setzero_si128(); 15];
        ks[0] = rk(round_keys, 0);
        ks[S::NR] = rk(round_keys, S::NR);
        for (i, k) in ks.iter_mut().enumerate().take(S::NR).skip(1) {
            *k = _mm_aesimc_si128(rk(round_keys, i));
        }

        let mut wide = blocks.chunks_exact_mut(16 * 8);
        let mut b = [_mm_setzero_si128(); 8];
        for c in &mut wide {
            for (j, bj) in b.iter_mut().enumerate() {
                *bj = _mm_loadu_si128(c.as_ptr().add(j * 16) as *const __m128i);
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
            for (j, &bj) in b.iter().enumerate() {
                _mm_storeu_si128(c.as_mut_ptr().add(j * 16) as *mut __m128i, bj);
            }
        }

        for block in wide.into_remainder().chunks_exact_mut(16) {
            let mut s = _mm_loadu_si128(block.as_ptr() as *const __m128i);
            s = _mm_xor_si128(s, ks[S::NR]);
            for r in (1..S::NR).rev() {
                s = _mm_aesdec_si128(s, ks[r]);
            }
            s = _mm_aesdeclast_si128(s, ks[0]);
            _mm_storeu_si128(block.as_mut_ptr() as *mut __m128i, s);
        }
        // This is the only copy of the AESIMC-transformed inverse schedule
        // anywhere - the cipher struct keeps just the forward keys - so its
        // spill slots are the only place it could survive.
        wipe_xmm(&mut ks);
        wipe_xmm(&mut b);
    }
}

/// Loads the forward schedule (`NR + 1` round keys at `rk`), broadcast.
#[inline(always)]
pub(in crate::cipher) unsafe fn enc_keys<V: Lanes, S: Schedule>(rk: &S) -> [V; 15] {
    unsafe {
        let mut k = [V::zero(); 15];
        for (i, ki) in k.iter_mut().enumerate().take(S::NR + 1) {
            *ki = V::splat(_mm_loadu_si128(rk.keys()[i].as_ptr() as *const __m128i));
        }
        k
    }
}

/// The equivalent-inverse-cipher schedule: `rk[0]`, `imc(rk[1..NR])`,
/// `rk[NR]`, broadcast.
#[inline(always)]
unsafe fn dec_keys<V: Lanes, S: Schedule>(rk: &S) -> [V; 15] {
    unsafe {
        let mut k = [V::zero(); 15];
        for (i, ki) in k.iter_mut().enumerate().take(S::NR + 1) {
            let mut x = _mm_loadu_si128(rk.keys()[i].as_ptr() as *const __m128i);
            if i != 0 && i != S::NR {
                x = _mm_aesimc_si128(x);
            }
            *ki = V::splat(x);
        }
        k
    }
}

/// Keeps the instruction schedule round-major. Under register pressure
/// (eight state vectors, the round keys, counter constants, GHASH operands)
/// LLVM's machine scheduler otherwise reorders the independent AES chains
/// vector by vector, leaving only two or so in flight, and hoists the
/// stitched GHASH work out of the rounds; measured on Zen 5 that costs
/// 10-25% in CTR and GCM. A compiler fence emits no instruction but splits
/// the scheduling region, so each round's AES instructions (and the GHASH
/// step placed with it) stay together.
#[inline(always)]
pub(in crate::cipher) fn round_fence() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// The full forward cipher on `N` vectors.
#[inline(always)]
pub(in crate::cipher) unsafe fn encrypt_n<V: Lanes, S: Schedule, const N: usize>(
    b: &mut [V; G],
    k: &[V; 15],
) {
    unsafe {
        for x in &mut b[..N] {
            *x = x.xor(k[0]);
        }
        for kr in &k[1..S::NR] {
            for x in &mut b[..N] {
                *x = x.enc(*kr);
            }
            round_fence();
        }
        for x in &mut b[..N] {
            *x = x.enc_last(k[S::NR]);
        }
    }
}

/// The full inverse cipher on `N` vectors (`k` from [`dec_keys`]).
#[inline(always)]
unsafe fn decrypt_n<V: Lanes, S: Schedule, const N: usize>(b: &mut [V; G], k: &[V; 15]) {
    unsafe {
        for x in &mut b[..N] {
            *x = x.xor(k[S::NR]);
        }
        for r in (1..S::NR).rev() {
            for x in &mut b[..N] {
                *x = x.dec(k[r]);
            }
            round_fence();
        }
        for x in &mut b[..N] {
            *x = x.dec_last(k[0]);
        }
    }
}

// --- ECB ----------------------------------------------------------------------

#[inline(always)]
unsafe fn ecb_group<V: Lanes, S: Schedule, const DEC: bool, const N: usize>(
    k: &[V; 15],
    p: *mut u8,
) {
    unsafe {
        // A local array: kept in registers, not pinned to a stack slot.
        let mut b = [V::zero(); G];
        let b = &mut b;
        for (j, x) in b[..N].iter_mut().enumerate() {
            *x = V::load(p.add(16 * V::L * j));
        }
        if DEC {
            decrypt_n::<V, S, N>(b, k);
        } else {
            encrypt_n::<V, S, N>(b, k);
        }
        for (j, x) in b[..N].iter().enumerate() {
            x.store(p.add(16 * V::L * j));
        }
    }
}

/// Applies the forward (or with `DEC` the inverse) cipher to the `n` blocks
/// at `p` in place, `V`-vector groups first, then single blocks.
#[inline(always)]
unsafe fn ecb_run<V: Lanes, S: Schedule, const DEC: bool>(
    rk: &S,
    mut p: *mut u8,
    mut n: usize,
) -> (*mut u8, usize) {
    unsafe {
        let mut k = if DEC {
            dec_keys::<V, S>(rk)
        } else {
            enc_keys::<V, S>(rk)
        };
        let l = V::L;
        while n >= G * l {
            ecb_group::<V, S, DEC, G>(&k, p);
            p = p.add(16 * G * l);
            n -= G * l;
        }
        if n >= 4 * l {
            ecb_group::<V, S, DEC, 4>(&k, p);
            p = p.add(64 * l);
            n -= 4 * l;
        }
        if n >= 2 * l {
            ecb_group::<V, S, DEC, 2>(&k, p);
            p = p.add(32 * l);
            n -= 2 * l;
        }
        if n >= l {
            ecb_group::<V, S, DEC, 1>(&k, p);
            p = p.add(16 * l);
            n -= l;
        }
        wipe(&mut k);
        (p, n)
    }
}

#[inline(always)]
unsafe fn ecb_kernel<V: Lanes, S: Schedule, const DEC: bool>(rk: &S, buf: &mut [u8]) {
    debug_assert!(buf.len().is_multiple_of(16));
    unsafe {
        let (p, n) = ecb_run::<V, S, DEC>(rk, buf.as_mut_ptr(), buf.len() / 16);
        if n > 0 {
            ecb_run::<Xmm, S, DEC>(rk, p, n);
        }
    }
}

// --- CBC ----------------------------------------------------------------------

/// CBC encryption: inherently serial (each block's input is the previous
/// block's output), so this is one dependency chain. What it saves over a
/// block-at-a-time loop is everything around the chain: the schedule stays
/// in registers, nothing is dispatched per block, and the last round of
/// block `i` is fused with the first XOR of block `i + 1`
/// (`AESENCLAST(s, k_NR ⊕ k_0 ⊕ P_{i+1})`), so the chain is exactly `NR`
/// AES instructions per block.
#[inline(always)]
unsafe fn cbc_encrypt_kernel<S: Schedule>(rk: &S, iv: &mut [u8; 16], buf: &mut [u8]) {
    debug_assert!(buf.len().is_multiple_of(16));
    unsafe {
        let n = buf.len() / 16;
        if n == 0 {
            return;
        }
        let mut k = enc_keys::<Xmm, S>(rk);
        let kx = k[S::NR].xor(k[0]);
        let p = buf.as_mut_ptr();
        let mut s = Xmm::load(iv.as_ptr()).xor(Xmm::load(p)).xor(k[0]);
        for i in 0..n {
            for kr in &k[1..S::NR] {
                s = s.enc(*kr);
            }
            let c = s.enc_last(k[S::NR]);
            if i + 1 < n {
                let t = kx.xor(Xmm::load(p.add(16 * (i + 1))));
                s = s.enc_last(t);
            }
            c.store(p.add(16 * i));
        }
        _mm_storeu_si128(
            iv.as_mut_ptr() as *mut __m128i,
            _mm_loadu_si128(p.add(16 * (n - 1)) as *const __m128i),
        );
        wipe(&mut k);
        let mut s = [s];
        wipe(&mut s);
    }
}

/// One CBC-decrypt group of `N` vectors at `p`; `last` is the ciphertext
/// block before the group (the IV for the first) and becomes the group's
/// last ciphertext block.
#[inline(always)]
unsafe fn cbc_dec_group<V: Lanes, S: Schedule, const N: usize>(
    k: &[V; 15],
    last: &mut __m128i,
    p: *mut u8,
) {
    unsafe {
        // A local array: kept in registers, not pinned to a stack slot.
        let mut b = [V::zero(); G];
        let b = &mut b;
        let l = V::L;
        for (j, x) in b[..N].iter_mut().enumerate() {
            *x = V::load(p.add(16 * l * j));
        }
        let prev0 = V::shift_in(*last, b[0]);
        let next_last = _mm_loadu_si128(p.add(16 * (N * l - 1)) as *const __m128i);
        decrypt_n::<V, S, N>(b, k);
        // All chaining XORs read the (still intact) ciphertext before any
        // plaintext is stored over it.
        b[0] = b[0].xor(prev0);
        for (j, x) in b[..N].iter_mut().enumerate().skip(1) {
            *x = x.xor(V::load(p.add(16 * l * j - 16)));
        }
        for (j, x) in b[..N].iter().enumerate() {
            x.store(p.add(16 * l * j));
        }
        *last = next_last;
    }
}

#[inline(always)]
unsafe fn cbc_dec_run<V: Lanes, S: Schedule>(
    rk: &S,
    last: &mut __m128i,
    mut p: *mut u8,
    mut n: usize,
) -> (*mut u8, usize) {
    unsafe {
        let l = V::L;
        let mut k = dec_keys::<V, S>(rk);
        while n >= G * l {
            cbc_dec_group::<V, S, G>(&k, last, p);
            p = p.add(16 * G * l);
            n -= G * l;
        }
        if n >= 4 * l {
            cbc_dec_group::<V, S, 4>(&k, last, p);
            p = p.add(64 * l);
            n -= 4 * l;
        }
        if n >= 2 * l {
            cbc_dec_group::<V, S, 2>(&k, last, p);
            p = p.add(32 * l);
            n -= 2 * l;
        }
        if n >= l {
            cbc_dec_group::<V, S, 1>(&k, last, p);
            p = p.add(16 * l);
            n -= l;
        }
        wipe(&mut k);
        (p, n)
    }
}

/// CBC decryption of the whole blocks of `buf` in place; `iv` is the
/// chaining block and becomes the last ciphertext block.
#[inline(always)]
unsafe fn cbc_decrypt_kernel<V: Lanes, S: Schedule>(rk: &S, iv: &mut [u8; 16], buf: &mut [u8]) {
    debug_assert!(buf.len().is_multiple_of(16));
    unsafe {
        let mut last = _mm_loadu_si128(iv.as_ptr() as *const __m128i);
        let (p, n) = cbc_dec_run::<V, S>(rk, &mut last, buf.as_mut_ptr(), buf.len() / 16);
        if n > 0 {
            cbc_dec_run::<Xmm, S>(rk, &mut last, p, n);
        }
        _mm_storeu_si128(iv.as_mut_ptr() as *mut __m128i, last);
    }
}

// --- Per-tier entry points ------------------------------------------------------

/// Instantiates the generic kernels for one tier inside `#[target_feature]`
/// functions, which is where the generic bodies inline and get their
/// encoding.
macro_rules! tier_entries {
    ($m:ident, $V:ty, $feat:literal) => {
        mod $m {
            use super::*;

            #[target_feature(enable = $feat)]
            pub(super) unsafe fn ecb<S: Schedule, const DEC: bool>(rk: &S, buf: &mut [u8]) {
                unsafe { super::ecb_kernel::<$V, S, DEC>(rk, buf) }
            }

            #[target_feature(enable = $feat)]
            pub(super) unsafe fn cbc_decrypt<S: Schedule>(
                rk: &S,
                iv: &mut [u8; 16],
                buf: &mut [u8],
            ) {
                unsafe { super::cbc_decrypt_kernel::<$V, S>(rk, iv, buf) }
            }
        }
    };
}

for_each_tier!(tier_entries);

/// The CBC-encrypt chain uses only 128-bit AES-NI.
#[target_feature(enable = "aes,sse2")]
pub(in crate::cipher) unsafe fn cbc_encrypt<S: Schedule>(
    rk: &S,
    iv: &mut [u8; 16],
    buf: &mut [u8],
) {
    unsafe { cbc_encrypt_kernel::<S>(rk, iv, buf) }
}

/// The caller must have detected the selected tier and checked for whole blocks.
#[inline]
pub(super) unsafe fn ecb<S: Schedule, const DEC: bool>(t: Tier, rk: &S, buf: &mut [u8]) {
    unsafe {
        match t {
            Tier::Xmm => xmm::ecb::<S, DEC>(rk, buf),
            Tier::Ymm => ymm::ecb::<S, DEC>(rk, buf),
            Tier::Zmm => zmm::ecb::<S, DEC>(rk, buf),
        }
    }
}

/// CBC decryption over whole blocks; `iv` is the chaining block.
#[inline]
pub(in crate::cipher) unsafe fn cbc_decrypt<S: Schedule>(
    t: Tier,
    rk: &S,
    iv: &mut [u8; 16],
    buf: &mut [u8],
) {
    unsafe {
        match t {
            Tier::Xmm => xmm::cbc_decrypt::<S>(rk, iv, buf),
            Tier::Ymm => ymm::cbc_decrypt::<S>(rk, iv, buf),
            Tier::Zmm => zmm::cbc_decrypt::<S>(rk, iv, buf),
        }
    }
}

/// Differential tests of every kernel tier the host supports against the
/// portable AES (and the modes' generic loops), over every length class:
/// each block count around the group and vector boundaries, large buffers,
/// and unaligned buffers. The capped tiers are
/// selected with `test_cap::with`. The ZMM tier runs only on a host with
/// AVX-512 (look for the `RUNNING Zmm` lines).
#[cfg(test)]
mod tests {
    use crate::cipher::aes::AesKey;
    use crate::cipher::wide_x86::test_cap::{self, fill};
    use crate::cipher::{Aes128, Aes256, Cbc};
    use std::vec::Vec;

    /// Block counts covering every group / vector remainder of every tier
    /// (groups are 8, 16 or 32 blocks), plus large buffers.
    fn block_counts() -> Vec<usize> {
        let mut v: Vec<usize> = (0..=80).collect();
        v.extend([
            95,
            96,
            97,
            127,
            128,
            129,
            255,
            256,
            257,
            1024 + 7,
            4096 + 13,
        ]);
        v
    }

    macro_rules! per_key {
        ($body:ident) => {{
            let mut k16 = [0u8; 16];
            let mut k32 = [0u8; 32];
            fill(16, &mut k16);
            fill(32, &mut k32);
            $body(
                &AesKey::from(Aes128::new(&crate::Zeroizing::new(k16))),
                &AesKey::from(Aes128::new_software(&crate::Zeroizing::new(k16))),
                "AES-128",
            );
            $body(
                &AesKey::from(Aes256::new(&crate::Zeroizing::new(k32))),
                &AesKey::from(Aes256::new_software(&crate::Zeroizing::new(k32))),
                "AES-256",
            );
        }};
    }

    #[test]
    fn ecb_tiers_match_portable() {
        fn run(hw: &AesKey, sw: &AesKey, name: &str) {
            for n in block_counts() {
                // Offset 3: unaligned for every vector width.
                let mut buf = std::vec![0u8; 16 * n + 3];
                fill(n as u64, &mut buf);
                let data = buf[3..].to_vec();
                let mut a = data.clone();
                sw.encrypt_blocks(&mut a);
                hw.encrypt_blocks(&mut buf[3..]);
                assert_eq!(&buf[3..], &a[..], "{name} enc n={n}");
                hw.decrypt_blocks(&mut buf[3..]);
                assert_eq!(&buf[3..], &data[..], "{name} dec n={n}");
            }
        }
        for cap in test_cap::caps("aes ecb") {
            test_cap::with(cap, || per_key!(run));
        }
    }

    #[test]
    fn cbc_tiers_match_portable() {
        fn run(hw: &AesKey, sw: &AesKey, name: &str) {
            let mut iv = [0u8; 16];
            fill(3, &mut iv);
            for n in block_counts() {
                let mut buf = std::vec![0u8; 16 * n + 1];
                fill(n as u64 ^ 0xc0, &mut buf);
                let pt = buf[1..].to_vec();
                // Reference: the generic serial encryptor of the portable AES.
                let mut want = pt.clone();
                Cbc::new(sw.clone(), &iv).encrypt(&mut want).unwrap();
                Cbc::new(hw.clone(), &iv).encrypt(&mut buf[1..]).unwrap();
                assert_eq!(&buf[1..], &want[..], "{name} enc n={n}");
                Cbc::new(hw.clone(), &iv).decrypt(&mut buf[1..]).unwrap();
                assert_eq!(&buf[1..], &pt[..], "{name} dec n={n}");
            }
            // The chain continues across calls of uneven block counts, and
            // agrees with the portable decryptor.
            let mut data = std::vec![0u8; 16 * 300];
            fill(77, &mut data);
            let pt = data.clone();
            let mut enc = Cbc::new(hw.clone(), &iv);
            let mut dec = Cbc::new(hw.clone(), &iv);
            let mut sw_dec = Cbc::new(sw.clone(), &iv);
            let mut off = 0;
            for blocks in [1usize, 7, 33, 2, 64, 17, 100, 76] {
                let part = &mut data[off..off + 16 * blocks];
                enc.encrypt(part).unwrap();
                let mut ct = part.to_vec();
                sw_dec.decrypt(&mut ct).unwrap();
                assert_eq!(ct, &pt[off..off + 16 * blocks], "{name} sw dec {blocks}");
                dec.decrypt(part).unwrap();
                assert_eq!(part, &pt[off..off + 16 * blocks], "{name} chained {blocks}");
                off += 16 * blocks;
            }
            assert_eq!(off, data.len());
        }
        for cap in test_cap::caps("aes cbc") {
            test_cap::with(cap, || per_key!(run));
        }
    }
}
