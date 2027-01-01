//! Stitched AES-CTR and GHASH on x86.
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
        ghash::clmul_x86::{Acc, HTable, Powers, ghash_group, ghash_run, load_data},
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

// Vector equivalent of GcmCounter::advance: the counter word has been
// moved to the low lane word and the other increment words are zero.
#[inline(always)]
fn ctr_add<V: Lanes>(isa: V::Cpu, c: V, d: V) -> V {
    c.add32(isa, d)
}

// --- CTR ----------------------------------------------------------------------

/// The counters of `G` vectors in a row, the first `N` of them from `c` on.
/// Advances `c` past those.
///
/// A local array of the caller: kept in registers, not pinned to a stack slot.
#[inline(always)]
fn counters<V: Lanes, const N: usize>(isa: V::Cpu, c: &mut V) -> [V; G] {
    const { assert!(0 < N && N <= G) };
    let mut b = [V::zero(isa); G];
    for (j, x) in b[..N].iter_mut().enumerate() {
        *x = if j == 0 {
            *c
        } else {
            ctr_add::<V>(isa, *c, inc(isa, j * V::L))
        };
    }
    *c = ctr_add::<V>(isa, *c, inc(isa, N * V::L));
    b
}

/// One group of `N` counter vectors: keystream from `c` (advanced past the
/// group), XORed into the vectors of `io`.
#[inline(always)]
fn ctr_group<V: Lanes, S: Schedule, const N: usize>(
    isa: V::Cpu,
    k: &[V; 15],
    c: &mut V,
    io: &mut [V::Chunk; N],
) {
    let mut b = counters::<V, N>(isa, c);
    for x in &mut b[..N] {
        *x = x.bswap(isa);
    }
    encrypt_n::<V, S, N>(isa, &mut b, k);
    for (chunk, x) in io.iter_mut().zip(&b) {
        V::load(chunk).xor(isa, *x).store(chunk);
    }
}

/// CTR over `blocks` with `V` vectors, then the 128-bit form for what is left
/// below one vector. `c` is the first counter in the register form.
#[inline(always)]
fn ctr_run<V: Lanes, S: Schedule>(isa: V::Cpu, rk: &S, c: __m128i, blocks: &mut [[u8; 16]]) {
    let mut next = c;
    let (vectors, blocks) = V::chunks_mut(blocks);
    if !vectors.is_empty() {
        let k = cpu::Wiped(enc_keys::<V, S>(isa, rk));
        let mut cv = ctr_add::<V>(isa, V::splat(isa, c), V::lane_index());
        let (groups, rest) = vectors.as_chunks_mut::<G>();
        for group in groups {
            ctr_group::<V, S, G>(isa, &k, &mut cv, group);
        }
        let (fours, rest) = rest.as_chunks_mut::<4>();
        for four in fours {
            ctr_group::<V, S, 4>(isa, &k, &mut cv, four);
        }
        let (twos, rest) = rest.as_chunks_mut::<2>();
        for two in twos {
            ctr_group::<V, S, 2>(isa, &k, &mut cv, two);
        }
        for one in rest.as_chunks_mut::<1>().0 {
            ctr_group::<V, S, 1>(isa, &k, &mut cv, one);
        }
        next = cv.first(isa);
    }
    if !blocks.is_empty() {
        // At most three blocks (`L ≤ 4`), one at a time.
        let isa = isa.xmm();
        let k = cpu::Wiped(enc_keys::<__m128i, S>(isa, rk));
        for one in __m128i::chunks_mut(blocks).0.as_chunks_mut::<1>().0 {
            ctr_group::<__m128i, S, 1>(isa, &k, &mut next, one);
        }
    }
}

// --- Stitched GCM ---------------------------------------------------------------

/// The ciphertext that a stitched group hashes.
enum Hashed<'a, C> {
    /// That of the group itself, which is being decrypted.
    Own,
    /// That of a group encrypted before.
    Earlier(&'a [C; G]),
}

/// One stitched GCM group: AES-CTR keystream for the `G` vectors of `io`
/// (counters from `c`, advanced) interleaved round by round with the GHASH
/// of the `G` vectors of `hashed`, so the AES units and the carry-less
/// multiplier work at the same time. All hash reads precede the stores.
#[inline(always)]
#[allow(
    clippy::too_many_arguments,
    reason = "the stitched round needs both schedules, both groups and live counters"
)]
fn gcm_group<V: Lanes, S: Schedule>(
    isa: V::Cpu,
    k: &[V; 15],
    c: &mut V,
    powers: &Powers<V>,
    a: &mut __m128i,
    hashed: &Hashed<'_, V::Chunk>,
    io: &mut [V::Chunk; G],
) {
    let mut b = counters::<V, G>(isa, c);
    for x in &mut b {
        *x = x.bswap(isa).xor(isa, k[0]);
    }
    let mut acc = Acc::<V>::new(isa);
    {
        let hashed = match hashed {
            Hashed::Own => &*io,
            Hashed::Earlier(group) => group,
        };
        // NR − 1 ≥ 9 middle rounds: one GHASH vector after each of the
        // first G.
        for (r, kr) in k.iter().enumerate().take(S::NR).skip(1) {
            for x in &mut b {
                *x = x.enc(isa, *kr);
            }
            if r <= G {
                let j = r - 1;
                let mut d = load_data::<V>(isa, &hashed[j]);
                if j == 0 {
                    d = d.xor(isa, V::lane0(isa, *a));
                }
                acc.mul(isa, d, powers.h[j], powers.hk[j]);
            }
            round_fence();
        }
    }
    for x in &mut b {
        *x = x.enc_last(isa, k[S::NR]);
    }
    *a = acc.reduce(isa);
    for (chunk, x) in io.iter_mut().zip(&b) {
        V::load(chunk).xor(isa, *x).store(chunk);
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
    // The register form of a big-endian counter block is the integer
    // itself, little-endian.
    let mut c = cpu::from_array(&ctr.0.to_le_bytes());
    let mut a = cpu::from_array(&x.to_le_bytes());

    // The blocks that go through the stitched loop, in whole groups. Sealing
    // needs one more than the lag, or nothing would be stitched.
    let groups = buf.len() / (G * V::L);
    let stitched = if groups > if D::OPEN { 0 } else { LAG } {
        groups * (G * V::L)
    } else {
        0
    };
    let (bulk, rest) = buf.split_at_mut(stitched);
    if !bulk.is_empty() {
        let k = cpu::Wiped(enc_keys::<V, S>(isa, rk));
        let powers = Powers::of_group(isa, htab);
        let mut cv = ctr_add::<V>(isa, V::splat(isa, c), V::lane_index());
        let groups = V::chunks_mut(bulk).0.as_chunks_mut::<G>().0;
        if D::OPEN {
            // Decryption hashes the ciphertext of the group it is
            // decrypting, before the XOR overwrites it.
            for group in groups {
                gcm_group::<V, S>(isa, &k, &mut cv, &powers, &mut a, &Hashed::Own, group);
            }
        } else {
            // Encryption hashes the ciphertext of the group `LAG` groups
            // back, so the GHASH loads never wait on the stores that end
            // the group just before (two groups back measured a few
            // percent faster than one on Zen 5). The first `LAG` groups
            // have nothing to hash yet.
            let (first, later) = groups
                .split_first_chunk_mut::<LAG>()
                .expect("more groups than the lag");
            for group in &mut *first {
                ctr_group::<V, S, G>(isa, &k, &mut cv, group);
            }
            let mut behind = first.each_ref();
            for group in later {
                let [oldest, newer] = behind;
                let hashed = Hashed::Earlier(oldest);
                gcm_group::<V, S>(isa, &k, &mut cv, &powers, &mut a, &hashed, group);
                behind = [newer, group];
            }
            for group in behind {
                a = ghash_group(isa, a, &powers, group);
            }
        }
        c = cv.first(isa);
    }

    // What is left of the stitched loop: the two halves separately, hashing
    // the ciphertext (after encrypting, before decrypting).
    if !rest.is_empty() {
        if D::OPEN {
            a = ghash_run::<V>(isa, htab, a, rest);
        }
        ctr_run::<V, S>(isa, rk, c, rest);
        if !D::OPEN {
            a = ghash_run::<V>(isa, htab, a, rest);
        }
    }
    let mut out = [0u8; 16];
    cpu::to_array(&mut out, a);
    u128::from_le_bytes(out)
}

// --- Per-tier entry points ------------------------------------------------------

/// The entry points of one tier, one for each direction, into which the generic
/// body inlines.
macro_rules! tier_entries {
    ($m:ident, $V:ty, $Token:ident, $seal:ident, $open:ident, $ghash:ident) => {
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
