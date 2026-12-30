//! Stitched AES-CTR and GHASH on Arm.

use super::GcmCounter;
use crate::cipher::aead::Operation;
use crate::cipher::{
    aes::{Schedule, arm::rk},
    gcm::ghash::pmull_arm::{HTable, clmul_halves, ghash_group8, load_rev, reduce},
};
use crate::cpu;
use core::arch::aarch64::*;

cpu::entry! { ArmAes => @FUSED_ARM_CTR_GHASH_FUSED
    /// CTR and GHASH over whole eight-block groups of `groups`, in one pass.
    pub(super) fn ctr_ghash_fused{S: Schedule, D: Operation}[S, D](
        round_keys: &S,
        ctr: GcmCounter,
        hpow: &HTable,
        acc: u128,
        groups: &mut [[u8; 128]],
    ) -> u128 = fused_kernel::<S,D>;
}

/// CTR-encrypts (⇔ decrypts) `groups` in place with AES under `round_keys`
/// (`nr` ∈ {10, 14} rounds), starting from counter block `ctr` (GCM
/// `inc32` semantics), while folding the *ciphertext* blocks into the
/// GHASH accumulator `acc` using the precomputed powers `hpow[i] =
/// H^{i+1}`. Encryption hashes each group's output with a one-group lag
/// (the ciphertext exists only after the XOR); decryption hashes its
/// input group directly, before the XOR overwrites it. Returns the updated accumulator.
///
/// The interleave is at instruction granularity: the eight AESE→AESMC
/// chains of a group go round-major, and the eight PMULL pairs of the
/// neighbouring group's aggregated GHASH are issued one per AES round
/// (rounds 0..8), so the AES and polynomial-multiply units run
/// concurrently and neither dependency chain stalls the other.
///
/// Constant-time: AESE/AESMC and PMULL are data-independent, and the only
/// branches depend on the public buffer length and direction flag.
#[target_feature(enable = "aes,neon")]
fn fused_kernel<S: Schedule, D: Operation>(
    round_keys: &S,
    ctr: GcmCounter,
    hpow: &HTable,
    acc: u128,
    groups: &mut [[u8; 128]],
) -> u128 {
    {
        // The powers are `u128`, so their little-endian bytes already
        // are the reflected representation.
        let mut h = [vdupq_n_u8(0); 8];
        for (hv, hp) in h.iter_mut().zip(hpow.ascending()) {
            let b = hp.to_le_bytes();
            *hv = cpu::from_array(&b);
        }
        let ab = acc.to_le_bytes();
        let mut acc = cpu::from_array(&ab);
        let zero = vdupq_n_u8(0);

        let mut block = 0;

        // Hoisted out of the loop so the wipe below covers the last
        // group's raw keystream.
        let mut b = [vdupq_n_u8(0); 8];
        for g in 0..groups.len() {
            for bj in &mut b {
                let cb = ctr.advance(block).0.to_be_bytes();
                *bj = cpu::from_array(&cb);
                block += 1;
            }
            // GHASH source: the previous output group when encrypting
            // (none for the first group), the current input group when
            // decrypting.
            let hash = D::OPEN || g > 0;
            let src = &groups[if !D::OPEN { g.saturating_sub(1) } else { g }];
            let mut lo = zero;
            let mut hi = zero;
            for r in 0..S::NR - 1 {
                let k = rk(round_keys, r);
                for bj in &mut b {
                    *bj = vaesmcq_u8(vaeseq_u8(*bj, k));
                }
                // One PMULL pair of the aggregated 8-block GHASH per AES
                // round: `(acc ⊕ b₀)·H⁸ ⊕ b₁·H⁷ ⊕ ... ⊕ b₇·H`, accumulated
                // unreduced.
                if hash && r < 8 {
                    let d = load_rev(&src.as_chunks::<16>().0[r]);
                    let d = if r == 0 { veorq_u8(acc, d) } else { d };
                    let (l, hh) = clmul_halves(d, h[7 - r]);
                    lo = veorq_u8(lo, l);
                    hi = veorq_u8(hi, hh);
                }
            }
            let k = rk(round_keys, S::NR - 1);
            let last = rk(round_keys, S::NR);
            for bj in &mut b {
                *bj = veorq_u8(vaeseq_u8(*bj, k), last);
            }
            if hash {
                acc = reduce(lo, hi);
            }
            // XOR the keystream into the data.
            for (block, bj) in groups[g].as_chunks_mut::<16>().0.iter_mut().zip(&b) {
                let data = cpu::from_array(block);
                cpu::to_array(block, veorq_u8(data, *bj));
            }
        }
        // Flush the lag: the last output group is still unhashed.
        if !D::OPEN
            && let Some(last) = groups.last()
        {
            acc = ghash_group8(acc, &h, &last.as_chunks::<16>().0.as_chunks::<8>().0[0]);
        }

        let mut out = [0u8; 16];
        cpu::to_array(&mut out, acc);
        // The GHASH key powers (H alone forges tags) and the last
        // keystream group are key material. The round keys
        // were read from the schedule in place and never copied.
        cpu::wipe(&mut h);
        cpu::wipe(&mut b);
        u128::from_le_bytes(out)
    }
}
