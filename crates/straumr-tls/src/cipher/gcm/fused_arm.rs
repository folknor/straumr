//! Stitched AES-CTR and GHASH on Arm.
#![allow(unsafe_code)]
use super::GcmCounter;
use crate::cipher::{
    aes::{
        Schedule,
        arm::{rk, wipe},
    },
    ghash::pmull_arm::{HTable, clmul_halves, ghash_group8, load_rev, reduce},
};
use core::arch::aarch64::*;

/// CTR-encrypts (⇔ decrypts) `buf` in place with AES under `round_keys`
/// (`nr` ∈ {10, 14} rounds), starting from counter block `ctr` (GCM
/// `inc32` semantics), while folding the *ciphertext* blocks into the
/// GHASH accumulator `acc` using the precomputed powers `hpow[i] =
/// H^{i+1}`. Encryption hashes each group's output with a one-group lag
/// (the ciphertext exists only after the XOR); decryption hashes its
/// input group directly, before the XOR overwrites it. `buf.len()` must
/// be a multiple of 128. Returns the updated accumulator.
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
pub(super) unsafe fn ctr_ghash_fused<S: Schedule>(
    round_keys: &S,
    ctr: GcmCounter,
    hpow: &HTable,
    acc: u128,
    buf: &mut [u8],
    encrypt: bool,
) -> u128 {
    assert!(
        buf.len().is_multiple_of(128),
        "ctr_ghash_fused: buffer length must be a multiple of 128 bytes"
    );
    unsafe {
        // The powers are `u128`, so their little-endian bytes already
        // are the reflected representation.
        let mut h = [vdupq_n_u8(0); 8];
        for (hv, hp) in h.iter_mut().zip(hpow.iter()) {
            let b = hp.to_le_bytes();
            *hv = vld1q_u8(b.as_ptr());
        }
        let ab = acc.to_le_bytes();
        let mut acc = vld1q_u8(ab.as_ptr());
        let zero = vdupq_n_u8(0);

        let mut block = 0;

        let n = buf.len();
        let base = buf.as_mut_ptr();
        let mut off = 0;
        // Hoisted out of the loop so the wipe below covers the last
        // group's raw keystream.
        let mut b = [vdupq_n_u8(0); 8];
        while off < n {
            for bj in &mut b {
                let cb = ctr.advance(block).0.to_be_bytes();
                *bj = vld1q_u8(cb.as_ptr());
                block += 1;
            }
            // GHASH source: the previous output group when encrypting
            // (none for the first group), the current input group when
            // decrypting.
            let hash = !encrypt || off >= 128;
            // The first encryption group has no predecessor. Keep even
            // the unused pointer within the allocation.
            let src = if encrypt && hash {
                base.add(off - 128)
            } else {
                base.add(off)
            };
            let mut lo = zero;
            let mut hi = zero;
            for r in 0..S::NR - 1 {
                let k = rk(round_keys, r);
                for bj in &mut b {
                    *bj = vaesmcq_u8(vaeseq_u8(*bj, k));
                }
                // One PMULL pair of the aggregated 8-block GHASH per AES
                // round: `(acc ⊕ b₀)·H⁸ ⊕ b₁·H⁷ ⊕ ... ⊕ b₇·H`, accumulated
                // unreduced. `src` is only dereferenced when `hash`.
                if hash && r < 8 {
                    let d = load_rev(src.add(r * 16));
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
            for (j, bj) in b.iter().enumerate() {
                let q = base.add(off + j * 16);
                vst1q_u8(q, veorq_u8(vld1q_u8(q), *bj));
            }
            off += 128;
        }
        // Flush the lag: the last output group is still unhashed.
        if encrypt && n != 0 {
            acc = ghash_group8(acc, &h, base.add(n - 128));
        }

        let mut out = [0u8; 16];
        vst1q_u8(out.as_mut_ptr(), acc);
        // The GHASH key powers (H alone forges tags) and the last
        // keystream group are key material; scrub their registers'
        // spill slots rather than trust the allocator. The round keys
        // were read from the schedule in place and never copied.
        wipe(&mut h);
        wipe(&mut b);
        u128::from_le_bytes(out)
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
mod tests {
    /// The fused CTR+GHASH kernel walks its buffer through raw pointers in
    /// 128-byte groups, so the length precondition is a hard `assert!`
    /// (not `debug_assert!`): a ragged buffer must panic in release builds
    /// too, before any pointer arithmetic happens. Runs only where the
    /// extensions exist (the kernel is `#[target_feature]`-gated).
    #[test]
    fn ctr_ghash_fused_rejects_ragged_buffer() {
        if !crate::cpu::report_kernel(
            "ctr_ghash_fused",
            &"carryless-multiply kernel precondition",
            crate::cpu::aes(),
        ) {
            return;
        }
        // An AES-128 schedule: never read, the length check fires first.
        let rk = crate::cipher::Aes128::new(&crate::Zeroizing::new([0; 16]));
        let hpow = [0u128; 8];
        for len in [16usize, 64, 127, 129, 256 + 16] {
            let mut buf = std::vec![0u8; len];
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                super::ctr_ghash_fused(&rk, super::GcmCounter(0), &hpow, 0, &mut buf, true)
            }));
            let msg = match r {
                Ok(_) => panic!("ctr_ghash_fused accepted a {len}-byte buffer"),
                Err(e) => e,
            };
            let msg = msg
                .downcast_ref::<std::string::String>()
                .map(std::string::String::as_str)
                .or_else(|| msg.downcast_ref::<&str>().copied())
                .unwrap_or("");
            assert!(
                msg.contains("multiple of 128"),
                "unexpected panic message for len {len}: {msg:?}"
            );
        }
    }
}
