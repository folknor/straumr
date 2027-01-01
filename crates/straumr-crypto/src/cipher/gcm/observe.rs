//! Holds what the fused GCM kernels did against what one message needs of them,
//! for the tests here and, through the probe, those of straumr-tls.

use super::engine::{Accelerator as Tier, accelerator};
use crate::cipher::aes::Backend;
use crate::cpu::observed::runs::snapshot::during;
use crate::cpu::observed::{Kernel, Runs, uncounted};
use alloc::collections::BTreeMap;

const FUSED: [Kernel; 6] = [
    Kernel::GCM_XMM_SEAL,
    Kernel::GCM_XMM_OPEN,
    Kernel::GCM_YMM_SEAL,
    Kernel::GCM_YMM_OPEN,
    Kernel::GCM_ZMM_SEAL,
    Kernel::GCM_ZMM_OPEN,
];

/// Compares the runs of the fused GCM kernels with what one record needs of
/// them. Portable work is invisible to it, so the caller must check the
/// operation's result separately.
///
/// Observing takes it mutably, so one operation cannot count as two checks.
#[derive(Default)]
pub struct GcmBlocks {
    checks: usize,
}

impl GcmBlocks {
    /// Checks the fused work during `op` against one seal of `blocks` whole blocks.
    ///
    /// # Panics
    /// Unless the kernel of the widest tier this CPU has now encrypted exactly
    /// that many blocks in one run and no other fused kernel ran, or none
    /// did where there is no tier.
    pub fn seal<R>(&mut self, blocks: usize, op: impl FnOnce() -> R) -> R {
        let kernel = |tier| match tier {
            Tier::Xmm(_) => Kernel::GCM_XMM_SEAL,
            Tier::Ymm(_) => Kernel::GCM_YMM_SEAL,
            Tier::Zmm(_) => Kernel::GCM_ZMM_SEAL,
        };
        self.observe(kernel, blocks, op)
    }

    /// As [`seal`](Self::seal), for opening one message.
    ///
    /// # Panics
    /// As [`seal`](Self::seal).
    pub fn open<R>(&mut self, blocks: usize, op: impl FnOnce() -> R) -> R {
        let kernel = |tier| match tier {
            Tier::Xmm(_) => Kernel::GCM_XMM_OPEN,
            Tier::Ymm(_) => Kernel::GCM_YMM_OPEN,
            Tier::Zmm(_) => Kernel::GCM_ZMM_OPEN,
        };
        self.observe(kernel, blocks, op)
    }

    fn observe<R>(
        &mut self,
        kernel: impl FnOnce(Tier) -> Kernel,
        blocks: usize,
        op: impl FnOnce() -> R,
    ) -> R {
        let expected: BTreeMap<_, _> = uncounted(|| accelerator(Backend::detect()))
            .map(|tier| (kernel(tier), Runs::once().of(blocks)))
            .into_iter()
            .collect();
        let (result, mut ran) = during(op);
        ran.retain(|kernel, _| FUSED.contains(kernel));
        assert_eq!(ran, expected, "the fused kernels, and what one run needs");
        self.checks += 1;
        result
    }

    /// Fails unless there have been exactly `checks` observations.
    fn assert_checks(&self, what: &str, checks: usize) {
        assert_eq!(self.checks, checks, "{what}: completed observations");
    }
}

/// Runs `suite` as if this were each of the CPUs it can stand in for. The suite
/// makes its keys itself and takes each AES-GCM operation through the
/// [`GcmBlocks`] it is given, `checks` of them in every run.
///
/// # Panics
/// If a run completes another number of observations, or none was asked for.
#[cfg(straumr_probe)]
pub fn gcm_at_every_level(what: &str, checks: usize, suite: impl Fn(&mut GcmBlocks)) {
    assert!(checks > 0, "{what}: a suite without a check shows nothing");
    crate::cpu::observed::probe::probe_every_level(what, || {
        let mut blocks = GcmBlocks::default();
        suite(&mut blocks);
        blocks.assert_checks(what, checks);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::{Aead, AeadAlgorithm, Nonce96};
    use crate::cpu::levels::Level;
    use crate::cpu::observed::{at_every_level, with_level};

    /// A message as long as the largest TLS record goes through the stitched kernel
    /// of the tier each capability level has, sealed and opened, whole, and so do
    /// the whole blocks of one that ends within a block.
    ///
    /// The observation goes by the tier that the dispatcher chose, and a dispatcher that no
    /// longer chose any would satisfy it with no block at all. So the kernels are also
    /// expected by the name of the level. With `STRAUMR_EXPECT_CPU=sandybridge` the process
    /// has the CPU of one or fails, and then a pass means that the 128-bit kernel sealed
    /// and opened these messages there.
    #[test]
    fn a_long_message_takes_the_stitched_kernel_of_each_level() {
        let ran = at_every_level("stitched gcm", || {
            let mut blocks = GcmBlocks::default();
            for algorithm in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::Aes256Gcm] {
                for len in [16384, 16385] {
                    let key = algorithm
                        .import_key(&[1; 32][..algorithm.key_len()])
                        .unwrap();
                    let (nonce, plain) = (Nonce96([2; 12]), alloc::vec![42; len]);
                    let mut buffer = plain.clone();
                    // Two keys, as the two ends of a connection have.
                    let tag = blocks
                        .seal(1024, || {
                            Aead::new(&key).seal_with_nonce(
                                crate::cipher::SealNonce(nonce.0),
                                b"header",
                                &mut buffer,
                            )
                        })
                        .unwrap();
                    blocks
                        .open(1024, || {
                            Aead::new(&key).open(nonce, b"header", &mut buffer, &tag)
                        })
                        .unwrap();
                    assert!(buffer == plain, "{algorithm:?} {len}");
                }
            }
            blocks.assert_checks("stitched gcm", 8);
        });
        ran.expect_all(&[
            (Level::WESTMERE, Kernel::GCM_XMM_SEAL),
            (Level::WESTMERE, Kernel::GCM_XMM_OPEN),
            (Level::SANDYBRIDGE, Kernel::GCM_XMM_SEAL),
            (Level::SANDYBRIDGE, Kernel::GCM_XMM_OPEN),
            (Level::ALDERLAKE, Kernel::GCM_YMM_SEAL),
            (Level::ALDERLAKE, Kernel::GCM_YMM_OPEN),
            (Level::ICELAKE, Kernel::GCM_ZMM_SEAL),
            (Level::ICELAKE, Kernel::GCM_ZMM_OPEN),
        ]);
    }

    /// The entry of the kernel is called and returns once, however little there is.
    #[test]
    fn one_run_even_without_a_whole_block() {
        at_every_level("short gcm", || {
            let mut blocks = GcmBlocks::default();
            let aead = Aead::new(&AeadAlgorithm::Aes128Gcm.import_key(&[0; 16]).unwrap());
            for len in [0u8, 1, 15] {
                let nonce = Nonce96([len; 12]);
                let mut buf = alloc::vec![42; usize::from(len)];
                let tag = blocks
                    .seal(0, || {
                        aead.seal_with_nonce(crate::cipher::SealNonce(nonce.0), b"", &mut buf)
                    })
                    .unwrap();
                blocks
                    .open(0, || aead.open(nonce, b"", &mut buf, &tag))
                    .unwrap();
                assert_eq!(buf, alloc::vec![42; usize::from(len)]);
            }
            blocks.assert_checks("short gcm", 6);
        });
    }

    /// With no fused tier these all complete the same number of fused calls.
    #[test]
    fn portable_work_is_outside_the_fused_counter() {
        with_level(Level::PORTABLE, || {
            assert!(Tier::get().is_none());
            let mut blocks = GcmBlocks::default();
            let aead = Aead::new(&AeadAlgorithm::Aes128Gcm.import_key(&[0; 16]).unwrap());
            for calls in 0..=2 {
                let mut done = 0;
                blocks.seal(1, || {
                    for i in 0..calls {
                        aead.seal_with_nonce(
                            crate::cipher::SealNonce([calls * 2 + i; 12]),
                            b"",
                            &mut [0; 16],
                        )
                        .unwrap();
                        done += 1;
                    }
                });
                assert_eq!(done, calls);
            }
            blocks.assert_checks("portable observations", 3);
        });
    }

    /// An observation fails for a wrong number of blocks and for the other
    /// direction, and is over after a panic.
    #[test]
    fn an_observation_sees_what_did_not_happen() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let mut blocks = GcmBlocks::default();
        let mut fails = |observe: &dyn Fn(&mut GcmBlocks)| {
            catch_unwind(AssertUnwindSafe(|| observe(&mut blocks))).is_err()
        };
        let seal = |len: usize| {
            let key = AeadAlgorithm::Aes128Gcm.import_key(&[0; 16]).unwrap();
            Aead::new(&key)
                .seal_with_nonce(
                    crate::cipher::SealNonce([2; 12]),
                    b"",
                    &mut alloc::vec![0; len],
                )
                .unwrap();
        };
        assert!(fails(&|blocks| blocks.seal(1024, || {
            seal(16384);
            panic!("expected");
        })));
        if Tier::get().is_some() {
            assert!(fails(&|blocks| blocks.seal(1023, || seal(16384))));
            assert!(fails(&|blocks| blocks.open(1024, || seal(16384))));
            assert!(fails(&|blocks| blocks.seal(1024, || ())));
            assert!(fails(&|blocks| blocks.seal(0, || ())));
            assert!(fails(&|blocks| blocks.seal(1, || {
                seal(16);
                seal(0);
            })));
            assert!(fails(&|blocks| blocks.seal(1024, || {
                seal(8192);
                seal(8192);
            })));
        }
        blocks.assert_checks("failed observations", 0);
        blocks.seal(1024, || seal(16384));
        blocks.assert_checks("one observation", 1);
    }
}
