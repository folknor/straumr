//! The GHASH kernels. Which of them a key uses is for `engine` to say.
#[cfg(target_arch = "x86_64")]
pub(super) mod clmul_x86;
#[cfg(target_arch = "x86_64")]
pub(super) mod gf_mul_x86;
#[cfg(target_arch = "aarch64")]
pub(super) mod pmull_arm;
pub(super) mod soft;

/// Loads up to 16 bytes as a big-endian block, zero-padded on the right.
#[inline]
pub(super) fn load_block(chunk: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b[..chunk.len()].copy_from_slice(chunk);
    u128::from_be_bytes(b)
}

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
mod tests {
    #[cfg(target_arch = "x86_64")]
    use super::gf_mul_x86::gf_mul as gf_mul_hw;
    #[cfg(target_arch = "aarch64")]
    use super::pmull_arm::gf_mul as gf_mul_hw;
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
                let got = clmul_x86::hash_blocks(t, &table, x0, blocks.as_chunks().0);
                assert_eq!(got, want, "{t:?} n={n}");
            }
        }
    }
}
