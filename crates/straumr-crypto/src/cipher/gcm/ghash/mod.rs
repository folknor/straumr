//! GHASH with one backend and one set of powers for the lifetime of a key.
use crate::cipher::aes::AesKey;
#[cfg(target_arch = "x86_64")]
use crate::cipher::wide_x86::Tier;
use crate::zeroize::Zeroize;
#[cfg(target_arch = "x86_64")]
use alloc::boxed::Box;

#[cfg(target_arch = "x86_64")]
pub(super) mod clmul_x86;
#[cfg(target_arch = "x86_64")]
mod gf_mul_x86;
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
    Pmull {
        isa: crate::cpu::ArmAes,
        table: hw::HTable,
    },
}

#[derive(Clone, Copy, Default)]
pub(super) struct Accumulator(pub(super) u128);

impl Ghash {
    pub(super) fn new(cipher: &AesKey) -> Self {
        let mut block = [0; 16];
        cipher.encrypt_block(&mut block);
        let h = crate::Zeroizing::new(u128::from_be_bytes(block));
        block.zeroize();
        #[cfg(target_arch = "x86_64")]
        if let super::Plan::Clmul(tier) = cipher.plan() {
            let table = Box::new(hw::ghash_table(tier.xmm(), *h));
            return Self(Engine::Clmul { h: *h, tier, table });
        }
        #[cfg(target_arch = "aarch64")]
        if let super::Plan::Pmull(isa) = cipher.plan() {
            let table = hw::ghash_table(isa, *h);
            return Self(Engine::Pmull { isa, table });
        }
        Self(Engine::Soft(*h))
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn clmul(&self) -> Option<(Tier, &hw::HTable)> {
        match &self.0 {
            Engine::Clmul { tier, table, .. } => Some((*tier, table)),
            Engine::Soft(_) => None,
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub(super) fn pmull(&self) -> Option<(crate::cpu::ArmAes, &hw::HTable)> {
        match &self.0 {
            Engine::Pmull { isa, table } => Some((*isa, table)),
            Engine::Soft(_) => None,
        }
    }

    /// Ends a field. Two fields each get their own zero padding.
    pub(super) fn padded_field(&self, acc: Accumulator, data: &[u8]) -> Accumulator {
        let (blocks, tail) = data.as_chunks::<16>();
        let acc = self.blocks(acc, blocks);
        if tail.is_empty() {
            acc
        } else {
            Accumulator(self.mul_h(acc.0 ^ load_block(tail)))
        }
    }

    fn blocks(&self, acc: Accumulator, blocks: &[[u8; 16]]) -> Accumulator {
        if blocks.is_empty() {
            return acc;
        }
        let x = acc.0;
        Accumulator(match &self.0 {
            Engine::Soft(h) => blocks
                .iter()
                .fold(x, |x, b| soft::gf_mul(x ^ load_block(b), *h)),
            #[cfg(target_arch = "x86_64")]
            Engine::Clmul { tier, table, .. } => {
                hw::hash_blocks(*tier, table, x, blocks.as_flattened())
            }
            #[cfg(target_arch = "aarch64")]
            Engine::Pmull { isa, table } => hw::ghash_blocks(*isa, x, table, blocks),
        })
    }

    #[inline]
    pub(super) fn mul_h(&self, x: u128) -> u128 {
        match &self.0 {
            Engine::Soft(h) => soft::gf_mul(x, *h),
            #[cfg(target_arch = "x86_64")]
            Engine::Clmul { h, tier, .. } => gf_mul_x86::gf_mul(tier.xmm(), x, *h),
            #[cfg(target_arch = "aarch64")]
            Engine::Pmull { isa, table } => hw::gf_mul(*isa, x, table.ascending()[0]),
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
            Engine::Pmull { table, .. } => table.zeroize(),
        }
    }
}

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
mod tests {
    #[cfg(target_arch = "x86_64")]
    use super::gf_mul_x86::gf_mul as gf_mul_hw;
    #[cfg(target_arch = "aarch64")]
    use super::hw::gf_mul as gf_mul_hw;
    use super::soft::gf_mul;
    #[cfg(target_arch = "aarch64")]
    use crate::cpu::ArmAes as Isa;
    #[cfg(target_arch = "x86_64")]
    use crate::cpu::WideXmm as Isa;

    /// The hardware (PCLMULQDQ or PMULL) GHASH multiply must return exactly the same
    /// value as the constant-time software `gf_mul` for every input - this pins
    /// the reflected bit-order/reduction. Runs only where the extension exists.
    #[test]
    fn ghash_hardware_matches_software() {
        let isa = Isa::get();
        crate::cpu::report_kernel(
            "ghash",
            &"carryless-multiply kernel vs software",
            isa.is_some(),
        );
        let Some(isa) = isa else { return };
        let mut s = straumr_test_support::random::Stream::seeded(0x1234_5678_9abc_def0);
        let mut next = || s.word();
        // Edge cases plus randomized coverage.
        let edges: [u128; 4] = [0, 1, u128::MAX, 1u128 << 127];
        for &x in &edges {
            for &y in &edges {
                let hw = gf_mul_hw(isa, x, y);
                assert_eq!(hw, gf_mul(x, y), "edge x={x:032x} y={y:032x}");
            }
        }
        for _ in 0..20_000 {
            let x = ((next() as u128) << 64) | next() as u128;
            let y = ((next() as u128) << 64) | next() as u128;
            let hw = gf_mul_hw(isa, x, y);
            assert_eq!(hw, gf_mul(x, y), "rand x={x:032x} y={y:032x}");
        }
    }

    /// The bulk kernels load the powers of H into vectors of their own, which
    /// the wipe in `Ghash`'s `Drop` does not reach. The Arm kernel loads all
    /// eight whatever the length, the x86 ones have eight slots or more.
    #[test]
    fn bulk_kernel_wipes_its_powers() {
        use crate::cipher::{Aes128, AesKey};
        let key = AesKey::from(Aes128::new(&crate::Zeroizing::new([7; 16])));
        let ghash = super::Ghash::new(&key);
        if !crate::cpu::report_kernel(
            "ghash",
            &"carryless-multiply kernel wipes its powers",
            !matches!(ghash.0, super::Engine::Soft(_)),
        ) {
            return;
        }
        for blocks in [1usize, 4, 8, 13] {
            let data = std::vec![0x5a_u8; 16 * blocks];
            let wiped = crate::cpu::count_wiped(|| {
                ghash.padded_field(super::Accumulator::default(), &data);
            });
            assert!(wiped >= 8, "{blocks} blocks: only {wiped} vectors wiped");
        }
    }

    /// The wide GHASH kernel of every tier the host supports against the
    /// serial software multiply, over every chunk / vector remainder (chunks
    /// are 8, 16 or 32 blocks) and a non-zero starting accumulator.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn wide_ghash_tiers_match_serial() {
        use super::{clmul_x86, load_block};
        use crate::cipher::wide_x86::{Stream, Tier};
        let mut hb = [0u8; 16];
        Stream::seeded(5).fill(&mut hb);
        let h = u128::from_be_bytes(hb);
        let mut data = std::vec![0u8; 16 * 4200];
        Stream::seeded(6).fill(&mut data);
        let mut counts: std::vec::Vec<usize> = (0..=100).collect();
        counts.extend([127, 128, 129, 4096 + 9]);
        for t in Tier::all("ghash") {
            let table = clmul_x86::ghash_table(t.xmm(), h);
            for &n in &counts {
                let blocks = &data[3..3 + 16 * n];
                let x0 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128 ^ n as u128;
                let want = blocks
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .fold(x0, |x, b| gf_mul(x ^ load_block(b), h));
                let got = clmul_x86::hash_blocks(t, &table, x0, blocks);
                assert_eq!(got, want, "{t:?} n={n}");
            }
        }
    }
}
