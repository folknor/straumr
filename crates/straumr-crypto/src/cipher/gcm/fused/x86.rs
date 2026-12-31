//! Stitched AES-CTR and GHASH on x86.
#![allow(unsafe_code)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use core::arch::x86_64::__m128i;

use crate::cipher::{
    aes::{
        Schedule,
        x86_wide::{enc_keys, encrypt_n, round_fence},
    },
    gcm::{
        GcmCounter,
        ghash::clmul_x86::{Acc, HTable, ghash_chunk, ghash_run, group_powers, load_data},
    },
    open_guard::{Open, Operation, Seal},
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
            let k = cpu::Wiped(enc_keys::<V, S>(isa, rk));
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
        }
        if n > 0 {
            // At most three blocks (`L ≤ 4`), one at a time.
            let isa = isa.xmm();
            let k = cpu::Wiped(enc_keys::<Xmm, S>(isa, rk));
            let mut cv = Xmm::from(next);
            for _ in 0..n {
                ctr_group::<Xmm, S, 1>(isa, &k, &mut cv, p);
                p = p.add(16);
            }
            next = cv.first(isa);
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
fn gcm_kernel<V: Lanes, S: Schedule, D: Operation>(
    isa: V::Cpu,
    rk: &S,
    ctr: GcmCounter,
    htab: &HTable,
    x: u128,
    buf: &mut [[u8; 16]],
) -> u128 {
    // SAFETY: the pointers stay inside `buf`, whose whole blocks are counted.
    unsafe {
        let l = V::L;

        let mut p = buf.as_mut_ptr().cast::<u8>();
        let mut n = buf.len();
        // The register form of a big-endian counter block is the integer
        // itself, little-endian.
        let mut c = cpu::from_array(&ctr.0.to_le_bytes());
        let mut a = cpu::from_array(&x.to_le_bytes());

        if n >= LAG * G * l + G * l || (D::OPEN && n >= G * l) {
            let k = cpu::Wiped(enc_keys::<V, S>(isa, rk));
            let mut hp = cpu::Wiped([V::zero(isa); G]);
            let mut hk = cpu::Wiped([V::zero(isa); G]);
            group_powers(isa, htab, &mut hp, &mut hk);
            let mut cv = ctr_add::<V>(isa, V::splat(isa, c), lane_index());
            if !D::OPEN {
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
        }

        // Fewer than one stitched group left: the two halves separately,
        // hashing the ciphertext (after encrypting, before decrypting).
        if n > 0 {
            if D::OPEN {
                a = ghash_run::<V>(isa, htab, a, p, n);
            }
            ctr_run::<V, S>(isa, rk, c, p, n);
            if !D::OPEN {
                a = ghash_run::<V>(isa, htab, a, p, n);
            }
        }
        let mut out = [0u8; 16];
        cpu::to_array(&mut out, a);
        u128::from_le_bytes(out)
    }
}

// --- Per-tier entry points ------------------------------------------------------

/// The entry points of one tier, one for each direction, into which the generic
/// body inlines.
macro_rules! tier_entries {
    ($m:ident, $V:ident, $Token:ident, $seal:ident, $open:ident, $ghash:ident) => {
        mod $m {
            use super::*;

            cpu::entry! { $Token => @$seal{buf.len()}
                pub(super) fn seal{S: Schedule}[S](
                    rk: &S,
                    ctr: GcmCounter,
                    htab: &HTable,
                    x: u128,
                    buf: &mut [[u8; 16]],
                ) -> u128 => gcm_kernel::<$V, S, Seal>;
            }
            cpu::entry! { $Token => @$open{buf.len()}
                pub(super) fn open{S: Schedule}[S](
                    rk: &S,
                    ctr: GcmCounter,
                    htab: &HTable,
                    x: u128,
                    buf: &mut [[u8; 16]],
                ) -> u128 => gcm_kernel::<$V, S, Open<()>>;
            }
        }
    };
}

for_each_tier!(tier_entries);

/// The stitched GCM bulk over whole blocks, on the tier of the key's
/// engine.
pub(in crate::cipher::gcm) fn gcm_crypt<S: Schedule, D: Operation>(
    t: Tier,
    rk: &S,
    ctr: GcmCounter,
    htab: &HTable,
    x: u128,
    buf: &mut [[u8; 16]],
) -> u128 {
    match (t, D::OPEN) {
        (Tier::Xmm(isa), false) => xmm::seal(isa, rk, ctr, htab, x, buf),
        (Tier::Xmm(isa), true) => xmm::open(isa, rk, ctr, htab, x, buf),
        (Tier::Ymm(isa), false) => ymm::seal(isa, rk, ctr, htab, x, buf),
        (Tier::Ymm(isa), true) => ymm::open(isa, rk, ctr, htab, x, buf),
        (Tier::Zmm(isa), false) => zmm::seal(isa, rk, ctr, htab, x, buf),
        (Tier::Zmm(isa), true) => zmm::open(isa, rk, ctr, htab, x, buf),
    }
}
