//! Stitched AES-CTR and GHASH on x86.
#![allow(unsafe_code)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use core::arch::x86_64::__m128i;

use super::GcmCounter;
use crate::cipher::{
    aes::{
        Schedule,
        x86_wide::{enc_keys, encrypt_n, round_fence},
    },
    gcm::ghash::clmul_x86::{Acc, HTable, ghash_chunk, ghash_run, load_data, load_powers},
    wide_x86::*,
};
use crate::cpu;
/// `n` (≤ 255) in the low 64 bits of every lane: a counter increment.
#[inline(always)]
fn inc<V: Lanes>(isa: V::Cpu, n: usize) -> V {
    V::splat(isa, isa.xmm()._mm_set_epi64x(0, n as i64))
}

/// `l` in lane `l`: the per-lane offsets of consecutive counters.
#[inline(always)]
fn lane_index<V: Lanes>() -> V {
    const IDX: [u64; 8] = [0, 0, 1, 0, 2, 0, 3, 0];
    // SAFETY: `IDX` is as long as the widest vector.
    unsafe { V::load(IDX.as_ptr().cast()) }
}

// Vector equivalent of GcmCounter::advance: the counter word has been
// moved to the low lane word and the other increment words are zero.
#[inline(always)]
fn ctr_add<V: Lanes>(isa: V::Cpu, c: V, d: V) -> V {
    c.add32(isa, d)
}

// --- CTR ----------------------------------------------------------------------

/// One group of `N` counter vectors: keystream from `c` (advanced past the
/// group), XORed into the `N · L` blocks at `p`.
///
/// # Safety
/// `1 <= N <= G`. Provide exclusive read/write access to `16 * N * V::L`
/// bytes at `p` in one allocation.
#[inline(always)]
unsafe fn ctr_group<V: Lanes, S: Schedule, const N: usize>(
    isa: V::Cpu,
    k: &[V; 15],
    c: &mut V,
    p: *mut u8,
) {
    // A local array: kept in registers, not pinned to a stack slot.
    let mut b = [V::zero(isa); G];
    let b = &mut b;
    for (j, x) in b[..N].iter_mut().enumerate() {
        *x = if j == 0 {
            *c
        } else {
            ctr_add::<V>(isa, *c, inc(isa, j * V::L))
        };
    }
    *c = ctr_add::<V>(isa, *c, inc(isa, N * V::L));
    {
        for x in &mut b[..N] {
            *x = x.bswap(isa);
        }
    }
    encrypt_n::<V, S, N>(isa, b, k);
    for (j, x) in b[..N].iter().enumerate() {
        // SAFETY: j is below the group size. This vector is exclusively writable and readable.
        unsafe {
            let q = p.add(16 * V::L * j);
            V::load(q).xor(isa, *x).store(q);
        }
    }
}

/// CTR over the `n` whole blocks at `p` with `V` vectors, then the 128-bit
/// form for what is left below one vector. `c` is the first counter in the
/// register form. Returns the counter after the last block.
///
/// # Safety
/// `p` must be exclusively readable and writable for `16 * n` bytes in one allocation.
#[inline(always)]
unsafe fn ctr_run<V: Lanes, S: Schedule>(
    isa: V::Cpu,
    rk: &S,
    c: __m128i,
    mut p: *mut u8,
    mut n: usize,
) -> __m128i {
    // SAFETY: Each group checks its block count against the remaining n before
    // advancing by that many blocks. The scalar tail uses one block per lane.
    unsafe {
        let l = V::L;
        let mut next = c;
        if n >= l {
            let mut k = enc_keys::<V, S>(isa, rk);
            let mut cv = ctr_add::<V>(isa, V::splat(isa, c), lane_index());
            while n >= G * l {
                ctr_group::<V, S, G>(isa, &k, &mut cv, p);
                p = p.add(16 * G * l);
                n -= G * l;
            }
            if n >= 4 * l {
                ctr_group::<V, S, 4>(isa, &k, &mut cv, p);
                p = p.add(64 * l);
                n -= 4 * l;
            }
            if n >= 2 * l {
                ctr_group::<V, S, 2>(isa, &k, &mut cv, p);
                p = p.add(32 * l);
                n -= 2 * l;
            }
            if n >= l {
                ctr_group::<V, S, 1>(isa, &k, &mut cv, p);
                p = p.add(16 * l);
                n -= l;
            }
            next = cv.first(isa);
            cpu::wipe(&mut k);
        }
        if n > 0 {
            // At most three blocks (`L ≤ 4`), one at a time.
            let isa = isa.xmm();
            let mut k = enc_keys::<Xmm, S>(isa, rk);
            let mut cv = Xmm::from(next);
            for _ in 0..n {
                ctr_group::<Xmm, S, 1>(isa, &k, &mut cv, p);
                p = p.add(16);
            }
            next = cv.first(isa);
            cpu::wipe(&mut k);
        }
        next
    }
}

// --- Stitched GCM ---------------------------------------------------------------

/// One stitched GCM group: AES-CTR keystream for the `G` vectors at `io`
/// (counters from `c`, advanced) interleaved round by round with the GHASH
/// of the `G` vectors at `hsrc` - the previous group's ciphertext when
/// encrypting, this group's when decrypting - so the AES units and the
/// carry-less multiplier work at the same time.
///
/// # Safety
/// `hsrc` must be readable and `io` exclusively readable and writable for
/// `16 * G * V::L` bytes each. They may coincide. All hash reads precede stores.
#[inline(always)]
#[allow(
    clippy::too_many_arguments,
    reason = "the stitched round needs both schedules, both data pointers and live counters"
)]
unsafe fn gcm_group<V: Lanes, S: Schedule>(
    isa: V::Cpu,
    k: &[V; 15],
    c: &mut V,
    hp: &[V; G],
    hk: &[V; G],
    a: &mut __m128i,
    hsrc: *const u8,
    io: *mut u8,
) {
    // A local array: kept in registers, not pinned to a stack slot.
    let mut b = [V::zero(isa); G];
    let b = &mut b;
    let l = V::L;
    for (j, x) in b.iter_mut().enumerate() {
        *x = if j == 0 {
            *c
        } else {
            ctr_add::<V>(isa, *c, inc(isa, j * l))
        };
    }
    *c = ctr_add::<V>(isa, *c, inc(isa, G * l));
    for x in b.iter_mut() {
        *x = x.bswap(isa).xor(isa, k[0]);
    }
    let mut acc = Acc::<V>::new(isa);
    // NR − 1 ≥ 9 middle rounds: one GHASH vector after each of the
    // first G.
    for (r, kr) in k.iter().enumerate().take(S::NR).skip(1) {
        for x in b.iter_mut() {
            *x = x.enc(isa, *kr);
        }
        if r <= G {
            let j = r - 1;
            // SAFETY: j is below the group size, so vector j fits in the supplied range.
            let mut d = unsafe { load_data::<V>(isa, hsrc.add(16 * l * j)) };
            if j == 0 {
                d = d.xor(isa, V::lane0(isa, *a));
            }
            acc.mul(isa, d, hp[j], hk[j]);
        }
        round_fence();
    }
    for x in b.iter_mut() {
        *x = x.enc_last(isa, k[S::NR]);
    }
    *a = acc.reduce(isa);
    for (j, x) in b.iter().enumerate() {
        // SAFETY: j is below the group size. This vector is exclusively writable and readable.
        unsafe {
            let q = io.add(16 * l * j);
            V::load(q).xor(isa, *x).store(q);
        }
    }
}

/// How many groups behind its AES the stitched encryption hashes.
const LAG: usize = 2;

/// GCM bulk: CTR (`inc32`) from counter block `ctr` (a big-endian `u128`)
/// over the whole blocks of `buf` in place, and GHASH of the ciphertext into
/// `x`. Returns the new GHASH accumulator.
#[inline(always)]
fn gcm_kernel<V: Lanes, S: Schedule, const ENC: bool>(
    isa: V::Cpu,
    rk: &S,
    ctr: u128,
    htab: &HTable,
    x: u128,
    buf: &mut [u8],
) -> u128 {
    // All validation precedes the first store, so that open can arm its
    // rollback as soon as this returns.
    assert!(buf.len().is_multiple_of(16), "whole blocks only");
    // SAFETY: the pointers stay inside `buf`, whose whole blocks are counted.
    unsafe {
        let l = V::L;

        let mut p = buf.as_mut_ptr();
        let mut n = buf.len() / 16;
        // The register form of a big-endian counter block is the integer
        // itself, little-endian.
        let mut c = cpu::from_array(&ctr.to_le_bytes());
        let mut a = cpu::from_array(&x.to_le_bytes());

        if n >= LAG * G * l + G * l || (!ENC && n >= G * l) {
            let mut k = enc_keys::<V, S>(isa, rk);
            let mut hp = [V::zero(isa); G];
            let mut hk = [V::zero(isa); G];
            load_powers(isa, htab, G * l, G, &mut hp, &mut hk);
            let mut cv = ctr_add::<V>(isa, V::splat(isa, c), lane_index());
            if ENC {
                // Encryption hashes the ciphertext of the group `LAG` groups
                // back, so the GHASH loads never wait on the stores that end
                // the group just before (two groups back measured a few
                // percent faster than one on Zen 5). The first `LAG` groups
                // have nothing to hash yet.
                let gb = 16 * G * l;
                for _ in 0..LAG {
                    ctr_group::<V, S, G>(isa, &k, &mut cv, p);
                    p = p.add(gb);
                    n -= G * l;
                }
                while n >= G * l {
                    gcm_group::<V, S>(isa, &k, &mut cv, &hp, &hk, &mut a, p.sub(LAG * gb), p);
                    p = p.add(gb);
                    n -= G * l;
                }
                for i in (1..=LAG).rev() {
                    a = ghash_chunk::<V>(isa, a, &hp, &hk, p.sub(i * gb), G);
                }
            } else {
                // Decryption hashes the ciphertext of the group it is
                // decrypting, before the XOR overwrites it.
                let gb = 16 * G * l;
                while n >= G * l {
                    gcm_group::<V, S>(isa, &k, &mut cv, &hp, &hk, &mut a, p, p);
                    p = p.add(gb);
                    n -= G * l;
                }
            }
            c = cv.first(isa);
            cpu::wipe(&mut k);
            cpu::wipe(&mut hp);
            cpu::wipe(&mut hk);
        }

        // Fewer than one stitched group left: the two halves separately,
        // hashing the ciphertext (after encrypting, before decrypting).
        if n > 0 {
            if !ENC {
                a = ghash_run::<V>(isa, htab, a, p, n);
            }
            ctr_run::<V, S>(isa, rk, c, p, n);
            if ENC {
                a = ghash_run::<V>(isa, htab, a, p, n);
            }
        }
        let mut out = [0u8; 16];
        cpu::to_array(&mut out, a);
        #[cfg(any(test, straumr_probe))]
        completed::<V, ENC>(buf.len() / 16);
        u128::from_le_bytes(out)
    }
}

// --- Per-tier entry points ------------------------------------------------------

/// The entry point of one tier, into which the generic body inlines.
macro_rules! tier_entries {
    ($m:ident, $V:ident, $Token:ident, $gcm:ident, $ghash:ident) => {
        mod $m {
            use super::*;

            cpu::entry! { $Token => @$gcm
                pub(super) fn gcm{S: Schedule, const ENC: bool}[S, ENC](
                    rk: &S,
                    ctr: u128,
                    htab: &HTable,
                    x: u128,
                    buf: &mut [u8],
                ) -> u128 => gcm_kernel::<$V, S, ENC>;
            }
        }
    };
}

for_each_tier!(tier_entries);

/// The stitched GCM bulk over whole blocks, on the tier the key was expanded
/// for.
pub(super) fn gcm_crypt<S: Schedule>(
    t: Tier,
    rk: &S,
    ctr: GcmCounter,
    htab: &HTable,
    x: u128,
    buf: &mut [u8],
    encrypt: bool,
) -> u128 {
    let ctr = ctr.0;
    match (t, encrypt) {
        (Tier::Xmm(isa), true) => xmm::gcm::<S, true>(isa, rk, ctr, htab, x, buf),
        (Tier::Xmm(isa), false) => xmm::gcm::<S, false>(isa, rk, ctr, htab, x, buf),
        (Tier::Ymm(isa), true) => ymm::gcm::<S, true>(isa, rk, ctr, htab, x, buf),
        (Tier::Ymm(isa), false) => ymm::gcm::<S, false>(isa, rk, ctr, htab, x, buf),
        (Tier::Zmm(isa), true) => zmm::gcm::<S, true>(isa, rk, ctr, htab, x, buf),
        (Tier::Zmm(isa), false) => zmm::gcm::<S, false>(isa, rk, ctr, htab, x, buf),
    }
}

/// Runs completed by one tier in one direction and their total block count.
/// Even an empty message or a partial block enters the kernel once.
#[cfg(any(test, straumr_probe))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Completions {
    runs: usize,
    blocks: usize,
}

#[cfg(any(test, straumr_probe))]
std::thread_local! {
    /// By [`slot`].
    static COMPLETED: core::cell::Cell<[Completions; 6]> =
        const { core::cell::Cell::new([Completions { runs: 0, blocks: 0 }; 6]) };
    static OBSERVED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Where [`COMPLETED`] counts a tier of `lanes` blocks per vector.
#[cfg(any(test, straumr_probe))]
const fn slot(lanes: usize, encrypt: bool) -> usize {
    let tier = match lanes {
        1 => 0,
        2 => 2,
        4 => 4,
        _ => panic!("no such tier"),
    };
    tier + encrypt as usize
}

/// Counts what a kernel has done. An open has not armed its rollback yet when
/// this runs, so nothing here may panic or allocate.
#[cfg(any(test, straumr_probe))]
#[inline(always)]
fn completed<V: Lanes, const ENC: bool>(blocks: usize) {
    let mut all = COMPLETED.get();
    let one = &mut all[const { slot(V::L, ENC) }];
    one.runs = one.runs.saturating_add(1);
    one.blocks = one.blocks.saturating_add(blocks);
    COMPLETED.set(all);
}

/// Compares what the stitched GCM kernels did with what one record needs of
/// them. Only fused completions are observed. Portable work is invisible,
/// so the caller must check the operation's result separately.
#[cfg(any(test, straumr_probe))]
#[derive(Default)]
pub struct GcmBlocks {
    checks: core::cell::Cell<usize>,
}

#[cfg(any(test, straumr_probe))]
impl GcmBlocks {
    /// Checks the fused work during `op` against one seal of `blocks` whole blocks.
    ///
    /// # Panics
    /// Unless the kernel of the widest tier this CPU has now encrypted exactly
    /// that many blocks in one run and no other kernel did anything, or none
    /// did where there is no tier. Also if `op` observes for itself.
    pub fn seal<R>(&self, blocks: usize, op: impl FnOnce() -> R) -> R {
        self.observe(true, blocks, op)
    }

    /// As [`seal`](Self::seal), for opening one message.
    ///
    /// # Panics
    /// As [`seal`](Self::seal).
    pub fn open<R>(&self, blocks: usize, op: impl FnOnce() -> R) -> R {
        self.observe(false, blocks, op)
    }

    fn observe<R>(&self, encrypt: bool, blocks: usize, op: impl FnOnce() -> R) -> R {
        struct Stop;
        impl Drop for Stop {
            fn drop(&mut self) {
                COMPLETED.take();
                OBSERVED.set(false);
            }
        }
        assert!(!OBSERVED.get(), "an observation within another");
        let mut expected = [Completions::default(); 6];
        let lanes = crate::cpu::levels::uncounted(Tier::get).map(|tier| match tier {
            Tier::Xmm(_) => Xmm::L,
            Tier::Ymm(_) => Ymm::L,
            Tier::Zmm(_) => Zmm::L,
        });
        if let Some(lanes) = lanes {
            expected[slot(lanes, encrypt)] = Completions { runs: 1, blocks };
        }
        OBSERVED.set(true);
        COMPLETED.take();
        let stop = Stop;
        let result = op();
        let done = COMPLETED.get();
        drop(stop);
        assert_eq!(
            done, expected,
            "by tier, each opening before sealing (encrypt: {encrypt}, lanes: {lanes:?})"
        );
        self.checks.set(self.checks.get() + 1);
        result
    }

    /// Fails unless there have been exactly `checks` observations.
    fn assert_checks(&self, what: &str, checks: usize) {
        assert_eq!(self.checks.get(), checks, "{what}: completed observations");
    }
}

/// Runs `suite` as if this were each of the CPUs it can stand in for. The suite
/// makes its keys itself and takes each AES-GCM operation through the
/// [`GcmBlocks`] it is given, `checks` of them in every run.
///
/// # Panics
/// If a run completes another number of observations, or none was asked for.
#[cfg(straumr_probe)]
pub fn gcm_at_every_level(what: &str, checks: usize, suite: impl Fn(&GcmBlocks)) {
    assert!(checks > 0, "{what}: a suite without a check shows nothing");
    crate::cpu::levels::probe_every_level(what, || {
        let blocks = GcmBlocks::default();
        suite(&blocks);
        blocks.assert_checks(what, checks);
    });
}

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
    use crate::cipher::{Aead, AeadAlgorithm, Nonce96};

    let ran = crate::cpu::levels::at_every_level("stitched gcm", || {
        let blocks = GcmBlocks::default();
        for algorithm in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::Aes256Gcm] {
            for len in [16384, 16385] {
                let key = algorithm
                    .import_key(&[1; 32][..algorithm.key_len()])
                    .unwrap();
                let (nonce, plain) = (Nonce96([2; 12]), alloc::vec![42; len]);
                let mut buffer = plain.clone();
                // Two keys, as the two ends of a connection have.
                let tag = blocks
                    .seal(1024, || Aead::new(&key).seal(nonce, b"header", &mut buffer))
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
    ran.expect(
        crate::cpu::levels::Level::WESTMERE,
        crate::cpu::levels::Kernel::GCM_XMM,
    )
    .expect(
        crate::cpu::levels::Level::SANDYBRIDGE,
        crate::cpu::levels::Kernel::GCM_XMM,
    )
    .expect(
        crate::cpu::levels::Level::ALDERLAKE,
        crate::cpu::levels::Kernel::GCM_YMM,
    )
    .expect(
        crate::cpu::levels::Level::ICELAKE,
        crate::cpu::levels::Kernel::GCM_ZMM,
    );
}

#[test]
fn one_run_even_without_a_whole_block() {
    use crate::cipher::{Aead, AeadAlgorithm, Nonce96};

    crate::cpu::levels::at_every_level("short gcm", || {
        let blocks = GcmBlocks::default();
        let aead = Aead::new(&AeadAlgorithm::Aes128Gcm.import_key(&[0; 16]).unwrap());
        for len in [0u8, 1, 15] {
            let nonce = Nonce96([len; 12]);
            let mut buf = alloc::vec![42; usize::from(len)];
            let tag = blocks.seal(0, || aead.seal(nonce, b"", &mut buf)).unwrap();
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
    use crate::cipher::{Aead, AeadAlgorithm, Nonce96};
    crate::cpu::levels::with_level("portable", || {
        assert!(Tier::get().is_none());
        let blocks = GcmBlocks::default();
        let aead = Aead::new(&AeadAlgorithm::Aes128Gcm.import_key(&[0; 16]).unwrap());
        for calls in 0..=2 {
            let mut done = 0;
            blocks.seal(1, || {
                for i in 0..calls {
                    aead.seal(Nonce96([calls * 2 + i; 12]), b"", &mut [0; 16])
                        .unwrap();
                    done += 1;
                }
            });
            assert_eq!(done, calls);
        }
        blocks.assert_checks("portable observations", 3);
    });
}

/// An observation fails for a wrong number of blocks, for the other direction
/// and within another one, and is over after a panic.
#[test]
fn an_observation_sees_what_did_not_happen() {
    use crate::cipher::{Aead, AeadAlgorithm, Nonce96};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let blocks = GcmBlocks::default();
    let fails = |f: &dyn Fn()| catch_unwind(AssertUnwindSafe(f)).is_err();
    let seal = |len: usize| {
        let key = AeadAlgorithm::Aes128Gcm.import_key(&[0; 16]).unwrap();
        Aead::new(&key)
            .seal(Nonce96([2; 12]), b"", &mut alloc::vec![0; len])
            .unwrap();
    };
    let entered = core::cell::Cell::new(false);
    assert!(fails(
        &|| blocks.seal(1, || blocks.seal(1, || entered.set(true)))
    ));
    assert!(!entered.get());
    if Tier::get().is_some() {
        assert!(fails(&|| blocks.seal(1023, || seal(16384))));
        assert!(fails(&|| blocks.open(1024, || seal(16384))));
        assert!(fails(&|| blocks.seal(1024, || ())));
        assert!(fails(&|| blocks.seal(0, || ())));
        assert!(fails(&|| blocks.seal(1, || {
            seal(16);
            seal(0);
        })));
        assert!(fails(&|| blocks.seal(1024, || {
            seal(8192);
            seal(8192);
        })));
    }
    blocks.assert_checks("failed observations", 0);
    blocks.seal(1024, || seal(16384));
    blocks.assert_checks("one observation", 1);
}
