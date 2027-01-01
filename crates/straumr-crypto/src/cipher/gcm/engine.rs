//! What GCM runs on for one key: its AES schedule, and GHASH with the kernels
//! that go with it.
//!
//! The choice is made once, in [`Engine::new`], and [`accelerator`] is the only
//! function that makes it. The key knows nothing of it: it may have been
//! expanded for another mode, or at another capability level in a test.

use super::ghash::{load_block, soft};
use super::{GcmCounter, Initial, Mask};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::cipher::aes::with_schedule;
use crate::cipher::aes::{AesKey, Backend};
use crate::cipher::open_guard::{Direction, Progress};
use crate::kernels::Selection;
#[cfg(target_arch = "x86_64")]
use alloc::boxed::Box;
use straumr_base::wipe::{Zeroize, Zeroizing};

#[cfg(target_arch = "aarch64")]
use super::fused::arm::ctr_ghash_fused;
#[cfg(target_arch = "x86_64")]
use super::fused::x86::gcm_crypt;
#[cfg(target_arch = "aarch64")]
use super::ghash::pmull_arm as hw;
#[cfg(target_arch = "x86_64")]
use super::ghash::{clmul_x86 as hw, gf_mul_x86};

/// The proof that the fused kernels and their GHASH can run.
#[cfg(target_arch = "x86_64")]
pub(super) type Accelerator = crate::cipher::wide_x86::Tier;
#[cfg(target_arch = "aarch64")]
pub(super) type Accelerator = crate::cpu::ArmAes;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) type Accelerator = core::convert::Infallible;

/// What accelerates GCM for a key on `aes`, None for the portable GHASH.
///
/// A software key gets nothing: it is what the tests hold the kernels against.
/// The CPU is asked anew, also where the token of the key would do as proof,
/// so that the answer is that of the moment on every architecture.
pub(super) fn accelerator(aes: Backend) -> Option<Accelerator> {
    match aes {
        Backend::Software => None,
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        Backend::Hardware(_) => Accelerator::get(),
    }
}

/// What a key made now runs on.
pub(crate) fn selected() -> Selection {
    match accelerator(Backend::detect()) {
        None => Selection::TwoPass,
        #[cfg(target_arch = "x86_64")]
        Some(tier) => Selection::Kernel(tier.isa()),
        #[cfg(target_arch = "aarch64")]
        Some(isa) => Selection::of(Some(isa)),
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        Some(never) => match never {},
    }
}

/// The state of GHASH between blocks.
#[derive(Clone, Copy, Default)]
pub(super) struct Accumulator(pub(super) u128);

/// Holds the schedule beside the powers that were derived from it, so neither
/// can be used with those of another key.
#[derive(Clone)]
pub(super) struct Engine {
    aes: AesKey,
    hash: Hash,
}

// Private to this module: a hardware table and its proof only come from
// `Engine::new`.
#[derive(Clone)]
enum Hash {
    Portable(u128),
    #[cfg(target_arch = "x86_64")]
    Clmul {
        h: u128,
        tier: Accelerator,
        table: Box<hw::HTable>,
    },
    #[cfg(target_arch = "aarch64")]
    Pmull {
        isa: Accelerator,
        table: hw::HTable,
    },
}

impl Engine {
    pub(super) fn new(aes: AesKey) -> Self {
        let mut block = [0; 16];
        aes.encrypt_block(&mut block);
        let h = Zeroizing::new(u128::from_be_bytes(block));
        block.zeroize();
        let hash = match accelerator(aes.backend()) {
            None => Hash::Portable(*h),
            #[cfg(target_arch = "x86_64")]
            Some(tier) => Hash::Clmul {
                h: *h,
                tier,
                table: Box::new(hw::ghash_table(tier.xmm(), *h)),
            },
            #[cfg(target_arch = "aarch64")]
            Some(isa) => Hash::Pmull {
                isa,
                table: hw::ghash_table(isa, *h),
            },
        };
        Self { aes, hash }
    }

    /// Whether this engine has fused kernels.
    #[cfg(test)]
    pub(super) fn accelerated(&self) -> bool {
        !matches!(self.hash, Hash::Portable(_))
    }

    /// As [`accelerated`](Self::accelerated), and tells the log of the kernels that
    /// this engine holds, whatever the CPU would be granted now.
    #[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn reported(&self, what: &str) -> bool {
        use crate::cpu::{Capability, Isa};
        // The least that the fused kernels and their GHASH need.
        #[cfg(target_arch = "aarch64")]
        const LEAST: Isa = crate::cpu::ArmAes::ISA;
        #[cfg(target_arch = "x86_64")]
        const LEAST: Isa = crate::cpu::WideXmm::ISA;
        let isa = match &self.hash {
            Hash::Portable(_) => LEAST,
            #[cfg(target_arch = "x86_64")]
            Hash::Clmul { tier, .. } => tier.isa(),
            #[cfg(target_arch = "aarch64")]
            Hash::Pmull { isa, .. } => Isa::of(*isa),
        };
        crate::cpu::report(what, isa, self.accelerated());
        self.accelerated()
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
        Accumulator(match &self.hash {
            Hash::Portable(h) => blocks
                .iter()
                .fold(x, |x, b| soft::gf_mul(x ^ load_block(b), *h)),
            #[cfg(target_arch = "x86_64")]
            Hash::Clmul { tier, table, .. } => hw::hash_blocks(*tier, table, x, blocks),
            #[cfg(target_arch = "aarch64")]
            Hash::Pmull { isa, table } => hw::ghash_blocks(*isa, x, table, blocks),
        })
    }

    #[inline]
    pub(super) fn mul_h(&self, x: u128) -> u128 {
        match &self.hash {
            Hash::Portable(h) => soft::gf_mul(x, *h),
            #[cfg(target_arch = "x86_64")]
            Hash::Clmul { h, tier, .. } => gf_mul_x86::gf_mul(tier.xmm(), x, *h),
            #[cfg(target_arch = "aarch64")]
            Hash::Pmull { isa, table } => hw::gf_mul(*isa, x, table.ascending()[0]),
        }
    }

    /// The tag mask `E_K(J0)`. With the tag it gives the GHASH of the message,
    /// an equation in `H`, so its buffer is wiped like other keystream.
    pub(super) fn mask(&self, j0: Initial) -> Mask {
        let mut ej0 = j0.0.to_be_bytes();
        self.aes.encrypt_block(&mut ej0);
        let mask = Mask(Zeroizing::new(u128::from_be_bytes(ej0)));
        ej0.zeroize();
        mask
    }

    /// XORs the GCTR keystream (counter increments only its low 32 bits) into
    /// `buf`, starting from `counter`.
    ///
    /// Keystream blocks are generated a window at a time and permuted with the
    /// batched [`encrypt_blocks`](AesKey::encrypt_blocks), so a
    /// hardware AES backend pipelines them; the per-block counter sequence is
    /// identical to the scalar form.
    pub(super) fn gctr(&self, mut counter: GcmCounter, buf: &mut [u8]) {
        const WINDOW: usize = 16 * crate::tuning::GCTR_BLOCKS.count();
        let mut ks = [[0u8; 16]; crate::tuning::GCTR_BLOCKS.count()];
        for chunk in buf.chunks_mut(WINDOW) {
            let window = &mut ks[..chunk.len().div_ceil(16)];
            for block in &mut *window {
                *block = counter.0.to_be_bytes();
                counter = counter.advance(1);
            }
            self.aes.encrypt_blocks(window);
            for (byte, key) in chunk.iter_mut().zip(window.as_flattened()) {
                *byte ^= *key;
            }
            window.as_flattened_mut().zeroize();
        }
        counter.0.zeroize();
    }

    /// Transforms and hashes as much of `buffer` as the engine does in one pass,
    /// and leaves the rest to [`gctr`](Self::gctr) and
    /// [`padded_field`](Self::padded_field). Interleaving the two dependency
    /// chains lets the CPU's AES units and carryless multiplier work at the same
    /// time.
    ///
    /// The portable engine does nothing here, so its message goes through in two
    /// passes. The x86 kernels take every whole block, the Arm kernel groups of
    /// eight.
    ///
    /// Invariant the open's [`Rollback`](crate::cipher::open_guard::Rollback)
    /// rests on: nothing here can unwind from the kernel's first store until
    /// this returns. The only indices are bounded by the fixed schedule and
    /// whole groups.
    pub(super) fn bulk<'a, D: Direction<'a>>(
        &self,
        counter: GcmCounter,
        x: Accumulator,
        buffer: &'a mut [u8],
        direction: D,
    ) -> (Accumulator, Progress<'a, D::Prefix, GcmCounter>) {
        match &self.hash {
            Hash::Portable(_) => {
                let progress = Progress {
                    prefix: direction.completed(&mut []),
                    tail: buffer,
                    next: counter,
                };
                (x, progress)
            }
            #[cfg(target_arch = "x86_64")]
            Hash::Clmul { tier, table, .. } => {
                let (bulk, tail) = buffer.as_chunks_mut::<16>();
                let next = counter.advance(bulk.len());
                let x = with_schedule!(&self.aes, |s| gcm_crypt::<_, D>(
                    *tier, s, counter, table, x.0, bulk
                ));
                let prefix = direction.completed(bulk.as_flattened_mut());
                (Accumulator(x), Progress { prefix, tail, next })
            }
            #[cfg(target_arch = "aarch64")]
            Hash::Pmull { isa, table } => {
                let (bulk, tail) = buffer.as_chunks_mut::<128>();
                let next = counter.advance(bulk.len() * 8);
                let x = with_schedule!(&self.aes, |s| ctr_ghash_fused::<_, D>(
                    *isa, s, counter, table, x.0, bulk
                ));
                let prefix = direction.completed(bulk.as_flattened_mut());
                (Accumulator(x), Progress { prefix, tail, next })
            }
        }
    }
}

crate::secret_type!(Engine, aes, hash);
crate::secret_type!(drop Hash, |self| {
        // Both H and its precomputed powers are key material.
        match self {
            Hash::Portable(h) => h.zeroize(),
            #[cfg(target_arch = "x86_64")]
            Hash::Clmul { h, table, .. } => {
                h.zeroize();
                table.zeroize();
            }
            #[cfg(target_arch = "aarch64")]
            Hash::Pmull { table, .. } => table.zeroize(),
        }
});

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
mod tests {
    use super::*;
    use crate::cipher::Aes128;
    use crate::cpu::levels::Level;
    use crate::cpu::observed::runs::snapshot::during;
    use crate::cpu::observed::{Kernel, with_level};

    /// The bulk kernels load the powers of H into vectors of their own, which
    /// the wipe in `Hash`'s `Drop` does not reach. The Arm kernel loads all
    /// eight whatever the length, the x86 ones have eight slots or more.
    #[test]
    fn bulk_kernel_wipes_its_powers() {
        let engine = Engine::new(Aes128::new(&Zeroizing::new([7; 16])).into());
        if !engine.reported("ghash wipes its powers") {
            return;
        }
        for blocks in [1usize, 4, 8, 13] {
            let data = std::vec![0x5a_u8; 16 * blocks];
            let wiped = crate::cpu::count_wiped(|| {
                engine.padded_field(Accumulator::default(), &data);
            });
            assert!(wiped >= 8, "{blocks} blocks: only {wiped} vectors wiped");
        }
    }

    /// The engine follows from the backend of the key and the CPU at the moment
    /// it is made, and stays when the level changes. A software key keeps the
    /// portable GHASH, which a right answer alone would not show.
    #[test]
    fn an_engine_is_chosen_when_it_is_made() {
        #[cfg(target_arch = "x86_64")]
        const HARDWARE: [Level; 5] = [
            Level::AES_ONLY,
            Level::WESTMERE,
            Level::ALDERLAKE,
            Level::ICELAKE,
            Level::HOST,
        ];
        #[cfg(target_arch = "aarch64")]
        const HARDWARE: [Level; 2] = [Level::ARMV8_CRYPTO, Level::HOST];

        #[cfg(target_arch = "x86_64")]
        let fused = |tier| match tier {
            Accelerator::Xmm(_) => Kernel::GCM_XMM_SEAL,
            Accelerator::Ymm(_) => Kernel::GCM_YMM_SEAL,
            Accelerator::Zmm(_) => Kernel::GCM_ZMM_SEAL,
        };
        #[cfg(target_arch = "aarch64")]
        let fused = |_| Kernel::FUSED_ARM_CTR_GHASH_FUSED;
        let key = Zeroizing::new([42; 16]);
        let nonce = crate::cipher::Nonce96([3; 12]);
        let plain = [0x5a; 128];
        let mut want = plain;
        let want_tag = super::super::Gcm::new(Aes128::new_software(&key))
            .try_encrypt(nonce, b"header", &mut want)
            .unwrap();

        for expanded in [Level::PORTABLE].into_iter().chain(HARDWARE) {
            for wrapped in [Level::PORTABLE].into_iter().chain(HARDWARE) {
                let aes = with_level(expanded, || Aes128::new(&key));
                let software = matches!(AesKey::from(aes.clone()).backend(), Backend::Software);
                let expected = if software {
                    None
                } else {
                    with_level(wrapped, Accelerator::get).map(fused)
                };
                let gcm = with_level(wrapped, || super::super::Gcm::new(aes));
                for used in [Level::PORTABLE, Level::HOST] {
                    let mut data = plain;
                    let (tag, ran) = with_level(used, || {
                        during(|| gcm.try_encrypt(nonce, b"header", &mut data).unwrap())
                    });
                    let what = (expanded.name, wrapped.name, used.name);
                    assert_eq!((data, tag.0), (want, want_tag.0), "{what:?}");
                    // Those of GHASH are below `gcm` too.
                    let of_gcm = |k: &Kernel| k.path.contains("::gcm::");
                    match expected {
                        Some(kernel) => {
                            assert_eq!(ran[&kernel].runs, 1, "{what:?}");
                            assert_eq!(ran[&kernel].work, 8, "{what:?}");
                        }
                        None => assert!(!ran.keys().any(of_gcm), "{what:?}: {ran:?}"),
                    }
                }
            }
        }
    }
}
