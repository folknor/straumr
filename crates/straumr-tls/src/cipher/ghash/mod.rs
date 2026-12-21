//! GHASH with one backend and one set of powers for the lifetime of a key.
use super::aes::AesKey;
#[cfg(target_arch = "x86_64")]
use super::wide_x86::Tier;
use crate::zeroize::Zeroize;
#[cfg(target_arch = "x86_64")]
use alloc::boxed::Box;

#[cfg(target_arch = "x86_64")]
pub(super) mod clmul_x86;
#[cfg(target_arch = "aarch64")]
pub(super) mod pmull_arm;
pub(super) mod soft;
#[cfg(target_arch = "x86_64")]
use clmul_x86 as hw;
#[cfg(target_arch = "aarch64")]
use pmull_arm as hw;

/// Loads up to 16 bytes as a big-endian block, zero-padded on the right.
#[inline]
pub(super) fn load_block(chunk: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b[..chunk.len()].copy_from_slice(chunk);
    u128::from_be_bytes(b)
}

// Keep the variants private. A hardware table and its tier can only
// originate from an AES key expanded on that backend.
#[derive(Clone)]
pub(super) struct Ghash(Engine);

#[derive(Clone)]
enum Engine {
    Soft(u128),
    #[cfg(target_arch = "x86_64")]
    Clmul {
        h: u128,
        tier: Tier,
        table: Box<hw::HTable>,
    },
    #[cfg(target_arch = "aarch64")]
    Pmull(hw::HTable),
}

impl Ghash {
    #[allow(unsafe_code)]
    pub(super) fn new(cipher: &AesKey) -> Self {
        let mut block = [0; 16];
        cipher.encrypt_block(&mut block);
        let h = u128::from_be_bytes(block);
        block.zeroize();
        #[cfg(target_arch = "x86_64")]
        if let Some(tier) = cipher.wide_tier() {
            // SAFETY: every wide tier includes PCLMULQDQ, SSE2 and SSSE3.
            let table = Box::new(unsafe { hw::ghash_table(h) });
            return Self(Engine::Clmul { h, tier, table });
        }
        #[cfg(target_arch = "aarch64")]
        if cipher.hardware() {
            // SAFETY: cpu::aes includes PMULL and NEON.
            return Self(Engine::Pmull(unsafe { hw::ghash_table(h) }));
        }
        Self(Engine::Soft(h))
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn clmul(&self) -> Option<(Tier, &hw::HTable)> {
        match &self.0 {
            Engine::Clmul { tier, table, .. } => Some((*tier, table)),
            Engine::Soft(_) => None,
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub(super) fn pmull(&self) -> Option<&hw::HTable> {
        match &self.0 {
            Engine::Pmull(table) => Some(table),
            Engine::Soft(_) => None,
        }
    }

    /// Fold one segment, padding a partial final block with zeroes.
    #[allow(unsafe_code)]
    pub(super) fn update(&self, x: u128, data: &[u8]) -> u128 {
        if data.is_empty() {
            return x;
        }
        if data.len() < 16 {
            return self.mul_h(x ^ load_block(data));
        }
        let (blocks, tail) = data.split_at(data.len() & !15);
        // SAFETY: new selected the backend after CPU detection. The
        // split above leaves only whole blocks for hardware loads.
        let x = match &self.0 {
            Engine::Soft(h) => blocks
                .chunks_exact(16)
                .fold(x, |x, b| soft::gf_mul(x ^ load_block(b), *h)),
            #[cfg(target_arch = "x86_64")]
            Engine::Clmul { tier, table, .. } => unsafe {
                hw::hash_blocks(*tier, table, x, blocks)
            },
            #[cfg(target_arch = "aarch64")]
            Engine::Pmull(table) => unsafe { hw::ghash_blocks(x, table, blocks) },
        };
        if tail.is_empty() {
            x
        } else {
            self.mul_h(x ^ load_block(tail))
        }
    }

    #[allow(unsafe_code)]
    #[inline]
    pub(super) fn mul_h(&self, x: u128) -> u128 {
        // SAFETY: the private hardware variants require the corresponding CPU features.
        match &self.0 {
            Engine::Soft(h) => soft::gf_mul(x, *h),
            #[cfg(target_arch = "x86_64")]
            Engine::Clmul { h, .. } => unsafe { hw::gf_mul(x, *h) },
            #[cfg(target_arch = "aarch64")]
            Engine::Pmull(table) => unsafe { hw::gf_mul(x, table[0]) },
        }
    }
}

impl Drop for Ghash {
    fn drop(&mut self) {
        // Both H and its precomputed powers are key material.
        match &mut self.0 {
            Engine::Soft(h) => h.zeroize(),
            #[cfg(target_arch = "x86_64")]
            Engine::Clmul { h, table, .. } => {
                h.zeroize();
                table.zeroize();
            }
            #[cfg(target_arch = "aarch64")]
            Engine::Pmull(table) => table.zeroize(),
        }
    }
}

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
mod tests {
    use super::{hw, soft::gf_mul};
    /// The hardware (PCLMULQDQ or PMULL) GHASH multiply must return exactly the same
    /// value as the constant-time software `gf_mul` for every input - this pins
    /// the reflected bit-order/reduction. Runs only where the extension exists.
    #[test]
    #[allow(unsafe_code)]
    fn ghash_hardware_matches_software() {
        if !crate::cpu::report_kernel("ghash", &"carryless-multiply kernel vs software", {
            #[cfg(target_arch = "x86_64")]
            {
                crate::cpu::pclmulqdq() && crate::cpu::sse2() && crate::cpu::ssse3()
            }
            #[cfg(target_arch = "aarch64")]
            {
                crate::cpu::aes()
            }
        }) {
            return;
        }
        let mut s = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        // Edge cases plus randomized coverage.
        let edges: [u128; 4] = [0, 1, u128::MAX, 1u128 << 127];
        for &x in &edges {
            for &y in &edges {
                let hw = unsafe { hw::gf_mul(x, y) };
                assert_eq!(hw, gf_mul(x, y), "edge x={x:032x} y={y:032x}");
            }
        }
        for _ in 0..20_000 {
            let x = ((next() as u128) << 64) | next() as u128;
            let y = ((next() as u128) << 64) | next() as u128;
            let hw = unsafe { hw::gf_mul(x, y) };
            assert_eq!(hw, gf_mul(x, y), "rand x={x:032x} y={y:032x}");
        }
    }
    /// The wide GHASH kernel of every tier the host supports against the
    /// serial software multiply, over every chunk / vector remainder (chunks
    /// are 8, 16 or 32 blocks) and a non-zero starting accumulator.
    #[cfg(target_arch = "x86_64")]
    #[test]
    #[allow(unsafe_code)]
    fn wide_ghash_tiers_match_serial() {
        use super::{clmul_x86, load_block};
        use crate::cipher::wide_x86::test_cap::{self, fill};
        let mut hb = [0u8; 16];
        fill(5, &mut hb);
        let h = u128::from_be_bytes(hb);
        let mut data = std::vec![0u8; 16 * 4200];
        fill(6, &mut data);
        let mut counts: std::vec::Vec<usize> = (0..=100).collect();
        counts.extend([127, 128, 129, 4096 + 9]);
        for cap in test_cap::caps("ghash") {
            let Some(t) = cap else { continue };
            // SAFETY: `t` is a tier this CPU supports.
            let table = unsafe { clmul_x86::ghash_table(h) };
            for &n in &counts {
                let blocks = &data[3..3 + 16 * n];
                let x0 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128 ^ n as u128;
                let want = blocks
                    .chunks_exact(16)
                    .fold(x0, |x, b| gf_mul(x ^ load_block(b), h));
                let got = unsafe { clmul_x86::hash_blocks(t, &table, x0, blocks) };
                assert_eq!(got, want, "{t:?} n={n}");
            }
        }
    }
}
