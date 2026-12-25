//! The wide ECB and CBC paths, on the tier captured at key expansion. See
//! [`crate::cipher::wide_x86`].
#![allow(unsafe_code)]

use super::Schedule;
use crate::cipher::wide_x86::*;
use crate::cpu::{self, WideXmm};
use core::arch::x86_64::__m128i;

/// Loads the forward schedule (`NR + 1` round keys at `rk`), broadcast.
#[inline(always)]
pub(in crate::cipher) fn enc_keys<V: Lanes, S: Schedule>(isa: V::Cpu, rk: &S) -> [V; 15] {
    {
        let mut k = [V::zero(isa); 15];
        for (i, ki) in k.iter_mut().enumerate().take(S::NR + 1) {
            *ki = V::splat(isa, cpu::from_array(&rk.keys()[i]));
        }
        k
    }
}

/// The equivalent-inverse-cipher schedule: `rk[0]`, `imc(rk[1..NR])`,
/// `rk[NR]`, broadcast.
#[inline(always)]
fn dec_keys<V: Lanes, S: Schedule>(isa: V::Cpu, rk: &S) -> [V; 15] {
    {
        let mut k = [V::zero(isa); 15];
        for (i, ki) in k.iter_mut().enumerate().take(S::NR + 1) {
            let mut x = cpu::from_array(&rk.keys()[i]);
            if i != 0 && i != S::NR {
                x = isa.xmm()._mm_aesimc_si128(x);
            }
            *ki = V::splat(isa, x);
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
pub(in crate::cipher) fn encrypt_n<V: Lanes, S: Schedule, const N: usize>(
    isa: V::Cpu,
    b: &mut [V; G],
    k: &[V; 15],
) {
    for x in &mut b[..N] {
        *x = x.xor(isa, k[0]);
    }
    for kr in &k[1..S::NR] {
        for x in &mut b[..N] {
            *x = x.enc(isa, *kr);
        }
        round_fence();
    }
    for x in &mut b[..N] {
        *x = x.enc_last(isa, k[S::NR]);
    }
}

/// The full inverse cipher on `N` vectors (`k` from [`dec_keys`]).
#[inline(always)]
fn decrypt_n<V: Lanes, S: Schedule, const N: usize>(isa: V::Cpu, b: &mut [V; G], k: &[V; 15]) {
    for x in &mut b[..N] {
        *x = x.xor(isa, k[S::NR]);
    }
    for r in (1..S::NR).rev() {
        for x in &mut b[..N] {
            *x = x.dec(isa, k[r]);
        }
        round_fence();
    }
    for x in &mut b[..N] {
        *x = x.dec_last(isa, k[0]);
    }
}

// --- ECB ----------------------------------------------------------------------

/// Applies the forward (or with `DEC` the inverse) cipher to one group of `N`
/// vectors at `p` in place.
///
/// # Safety
/// `1 <= N <= G`. Provide exclusive read/write access to `16 * N * V::L`
/// bytes at `p` in one allocation.
#[inline(always)]
unsafe fn ecb_group<V: Lanes, S: Schedule, const DEC: bool, const N: usize>(
    isa: V::Cpu,
    k: &[V; 15],
    p: *mut u8,
) {
    // A local array: kept in registers, not pinned to a stack slot.
    let mut b = [V::zero(isa); G];
    let b = &mut b;
    for (j, x) in b[..N].iter_mut().enumerate() {
        // SAFETY: j is below the group size, so vector j fits in the supplied range.
        *x = unsafe { V::load(p.add(16 * V::L * j)) };
    }
    if DEC {
        decrypt_n::<V, S, N>(isa, b, k);
    } else {
        encrypt_n::<V, S, N>(isa, b, k);
    }
    for (j, x) in b[..N].iter().enumerate() {
        // SAFETY: j is below the group size, so vector j fits in the supplied range.
        unsafe { x.store(p.add(16 * V::L * j)) };
    }
}

/// Applies the forward (or with `DEC` the inverse) cipher to the `n` blocks
/// at `p` in place, `V`-vector groups first, then single blocks.
///
/// # Safety
/// `p` must be exclusively readable and writable for `16 * n` bytes in one allocation.
#[inline(always)]
unsafe fn ecb_run<V: Lanes, S: Schedule, const DEC: bool>(
    isa: V::Cpu,
    rk: &S,
    mut p: *mut u8,
    mut n: usize,
) -> (*mut u8, usize) {
    // SAFETY: Each group checks its block count against the remaining n before
    // advancing by that many blocks. The scalar tail uses one block per lane.
    unsafe {
        let mut k = if DEC {
            dec_keys::<V, S>(isa, rk)
        } else {
            enc_keys::<V, S>(isa, rk)
        };
        let l = V::L;
        while n >= G * l {
            ecb_group::<V, S, DEC, G>(isa, &k, p);
            p = p.add(16 * G * l);
            n -= G * l;
        }
        if n >= 4 * l {
            ecb_group::<V, S, DEC, 4>(isa, &k, p);
            p = p.add(64 * l);
            n -= 4 * l;
        }
        if n >= 2 * l {
            ecb_group::<V, S, DEC, 2>(isa, &k, p);
            p = p.add(32 * l);
            n -= 2 * l;
        }
        if n >= l {
            ecb_group::<V, S, DEC, 1>(isa, &k, p);
            p = p.add(16 * l);
            n -= l;
        }
        cpu::wipe(&mut k);
        (p, n)
    }
}

#[inline(always)]
fn ecb_kernel<V: Lanes, S: Schedule, const DEC: bool>(isa: V::Cpu, rk: &S, buf: &mut [u8]) {
    assert!(buf.len().is_multiple_of(16), "whole blocks only");
    // SAFETY: the pointers stay inside `buf`, whose whole blocks are counted.
    unsafe {
        let (p, n) = ecb_run::<V, S, DEC>(isa, rk, buf.as_mut_ptr(), buf.len() / 16);
        if n > 0 {
            ecb_run::<Xmm, S, DEC>(isa.xmm(), rk, p, n);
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
fn cbc_encrypt_kernel<S: Schedule>(isa: WideXmm, rk: &S, iv: &mut [u8; 16], buf: &mut [u8]) {
    assert!(buf.len().is_multiple_of(16), "whole blocks only");
    // SAFETY: the pointers stay inside `buf`, whose whole blocks are counted.
    unsafe {
        let n = buf.len() / 16;
        if n == 0 {
            return;
        }
        let mut k = enc_keys::<Xmm, S>(isa, rk);
        let kx = k[S::NR].xor(isa, k[0]);
        let p = buf.as_mut_ptr();
        let mut s = Xmm::load(iv.as_ptr()).xor(isa, Xmm::load(p)).xor(isa, k[0]);
        for i in 0..n {
            for kr in &k[1..S::NR] {
                s = s.enc(isa, *kr);
            }
            let c = s.enc_last(isa, k[S::NR]);
            if i + 1 < n {
                let t = kx.xor(isa, Xmm::load(p.add(16 * (i + 1))));
                s = s.enc_last(isa, t);
            }
            c.store(p.add(16 * i));
        }
        cpu::to_array(iv, cpu::load::<__m128i>(p.add(16 * (n - 1))));
        cpu::wipe(&mut k);
        let mut s = [s];
        cpu::wipe(&mut s);
    }
}

/// One CBC-decrypt group of `N` vectors at `p`; `last` is the ciphertext
/// block before the group (the IV for the first) and becomes the group's
/// last ciphertext block.
///
/// # Safety
/// `1 <= N <= G`. Provide exclusive read/write access to `16 * N * V::L`
/// bytes at `p` in one allocation.
#[inline(always)]
unsafe fn cbc_dec_group<V: Lanes, S: Schedule, const N: usize>(
    isa: V::Cpu,
    k: &[V; 15],
    last: &mut __m128i,
    p: *mut u8,
) {
    // A local array: kept in registers, not pinned to a stack slot.
    let mut b = [V::zero(isa); G];
    let b = &mut b;
    let l = V::L;
    for (j, x) in b[..N].iter_mut().enumerate() {
        // SAFETY: j is below the group size, so vector j fits in the supplied range.
        *x = unsafe { V::load(p.add(16 * l * j)) };
    }
    let prev0 = V::shift_in(isa, *last, b[0]);
    // SAFETY: The nonempty group ends with this 16-byte block.
    let next_last = unsafe { cpu::load::<__m128i>(p.add(16 * (N * l - 1))) };
    decrypt_n::<V, S, N>(isa, b, k);
    // All chaining XORs read the (still intact) ciphertext before any
    // plaintext is stored over it.
    b[0] = b[0].xor(isa, prev0);
    for (j, x) in b[..N].iter_mut().enumerate().skip(1) {
        // SAFETY: j starts at one, so shifting the load back one block stays in range.
        *x = unsafe { x.xor(isa, V::load(p.add(16 * l * j - 16))) };
    }
    for (j, x) in b[..N].iter().enumerate() {
        // SAFETY: j is below the group size, so vector j fits in the supplied range.
        unsafe { x.store(p.add(16 * l * j)) };
    }
    *last = next_last;
}

/// Decrypts the `n` blocks at `p` in place, `V`-vector groups first. `last` chains
/// them, as for [`cbc_dec_group`].
///
/// # Safety
/// `p` must be exclusively readable and writable for `16 * n` bytes in one allocation.
#[inline(always)]
unsafe fn cbc_dec_run<V: Lanes, S: Schedule>(
    isa: V::Cpu,
    rk: &S,
    last: &mut __m128i,
    mut p: *mut u8,
    mut n: usize,
) -> (*mut u8, usize) {
    // SAFETY: Each group checks its block count against the remaining n before
    // advancing by that many blocks. The scalar tail uses one block per lane.
    unsafe {
        let l = V::L;
        let mut k = dec_keys::<V, S>(isa, rk);
        while n >= G * l {
            cbc_dec_group::<V, S, G>(isa, &k, last, p);
            p = p.add(16 * G * l);
            n -= G * l;
        }
        if n >= 4 * l {
            cbc_dec_group::<V, S, 4>(isa, &k, last, p);
            p = p.add(64 * l);
            n -= 4 * l;
        }
        if n >= 2 * l {
            cbc_dec_group::<V, S, 2>(isa, &k, last, p);
            p = p.add(32 * l);
            n -= 2 * l;
        }
        if n >= l {
            cbc_dec_group::<V, S, 1>(isa, &k, last, p);
            p = p.add(16 * l);
            n -= l;
        }
        cpu::wipe(&mut k);
        (p, n)
    }
}

/// CBC decryption of the whole blocks of `buf` in place; `iv` is the
/// chaining block and becomes the last ciphertext block.
#[inline(always)]
fn cbc_decrypt_kernel<V: Lanes, S: Schedule>(
    isa: V::Cpu,
    rk: &S,
    iv: &mut [u8; 16],
    buf: &mut [u8],
) {
    assert!(buf.len().is_multiple_of(16), "whole blocks only");
    // SAFETY: the pointers stay inside `buf`, whose whole blocks are counted.
    unsafe {
        let mut last = cpu::from_array(iv);
        let (p, n) = cbc_dec_run::<V, S>(isa, rk, &mut last, buf.as_mut_ptr(), buf.len() / 16);
        if n > 0 {
            cbc_dec_run::<Xmm, S>(isa.xmm(), rk, &mut last, p, n);
        }
        cpu::to_array(iv, last);
    }
}

// --- Per-tier entry points ------------------------------------------------------

/// The entry points of one tier, into which the generic bodies inline.
macro_rules! tier_entries {
    ($m:ident, $V:ident, $Token:ident) => {
        mod $m {
            use super::*;

            cpu::entry! { $Token =>
                pub(super) fn ecb{S: Schedule, const DEC: bool}[S, DEC](
                    rk: &S,
                    buf: &mut [u8],
                ) => ecb_kernel::<$V, S, DEC>;
            }
            cpu::entry! { $Token =>
                pub(super) fn cbc_decrypt{S: Schedule}[S](
                    rk: &S,
                    iv: &mut [u8; 16],
                    buf: &mut [u8],
                ) => cbc_decrypt_kernel::<$V, S>;
            }
        }
    };
}

for_each_tier!(tier_entries);

cpu::entry! { WideXmm =>
    /// CBC encryption over whole blocks; `iv` is the chaining block.
    pub(in crate::cipher) fn cbc_encrypt{S: Schedule}[S](
        rk: &S,
        iv: &mut [u8; 16],
        buf: &mut [u8],
    ) => cbc_encrypt_kernel;
}

/// The cipher (with `DEC` its inverse) over whole blocks.
#[inline]
pub(super) fn ecb<S: Schedule, const DEC: bool>(t: Tier, rk: &S, buf: &mut [u8]) {
    match t {
        Tier::Xmm(isa) => xmm::ecb::<S, DEC>(isa, rk, buf),
        Tier::Ymm(isa) => ymm::ecb::<S, DEC>(isa, rk, buf),
        Tier::Zmm(isa) => zmm::ecb::<S, DEC>(isa, rk, buf),
    }
}

/// CBC decryption over whole blocks; `iv` is the chaining block.
#[inline]
pub(in crate::cipher) fn cbc_decrypt<S: Schedule>(
    t: Tier,
    rk: &S,
    iv: &mut [u8; 16],
    buf: &mut [u8],
) {
    match t {
        Tier::Xmm(isa) => xmm::cbc_decrypt(isa, rk, iv, buf),
        Tier::Ymm(isa) => ymm::cbc_decrypt(isa, rk, iv, buf),
        Tier::Zmm(isa) => zmm::cbc_decrypt(isa, rk, iv, buf),
    }
}

/// Differential tests of every kernel tier the host supports against the
/// portable AES (and the modes' generic loops), over every length class:
/// each block count around the group and vector boundaries, large buffers,
/// and unaligned buffers. Each test runs at every
/// capability level.
#[cfg(test)]
mod tests {
    use crate::cipher::aes::AesKey;
    use crate::cipher::wide_x86::fill;
    use crate::cipher::{Aes128, Aes256, Cbc};
    use crate::cpu::levels::at_every_level;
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
        let ran = at_every_level("aes ecb", || per_key!(run));
        ran.expect("westmere", "x86_wide::xmm::ecb")
            .expect("alderlake", "x86_wide::ymm::ecb")
            .expect("icelake", "x86_wide::zmm::ecb");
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
        let ran = at_every_level("aes cbc", || per_key!(run));
        ran.expect("westmere", "x86_wide::xmm::cbc_decrypt")
            .expect("alderlake", "x86_wide::ymm::cbc_decrypt")
            .expect("icelake", "x86_wide::zmm::cbc_decrypt");
        ran.expect("westmere", "x86_wide::cbc_encrypt");
    }
}
