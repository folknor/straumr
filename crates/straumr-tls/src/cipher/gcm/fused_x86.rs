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
    ghash::clmul_x86::{Acc, HTable, ghash_chunk, ghash_run, load_data, load_powers},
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
        #[cfg(test)]
        if !buf.is_empty() {
            COMPLETED.set(Some((V::L, buf.len() / 16)));
        }
        u128::from_le_bytes(out)
    }
}

// --- Per-tier entry points ------------------------------------------------------

/// The entry point of one tier, into which the generic body inlines.
macro_rules! tier_entries {
    ($m:ident, $V:ident, $Token:ident) => {
        mod $m {
            use super::*;

            cpu::entry! { $Token =>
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

#[cfg(test)]
std::thread_local! {
    static COMPLETED: core::cell::Cell<Option<(usize,usize)>> = const {core::cell::Cell::new(None)};
}

/// TLS records of both versions go through the fused kernel of the tier each
/// capability level has, seal and open, whole.
#[test]
fn tls_gcm_dispatch() {
    // The run on a real Sandy Bridge says so: the host itself must be one, and
    // the build must not have had the instructions to begin with.
    if crate::cpu::expect_xmm() {
        assert!(!core::hint::black_box(cfg!(any(
            target_feature = "avx",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "ssse3"
        ))));
        assert!(matches!(Tier::get(), Some(Tier::Xmm(_))));
    }

    crate::cpu::levels::at_every_level("tls gcm", tls_records_use_the_fused_kernel);
}

#[cfg(test)]
fn tls_records_use_the_fused_kernel() {
    use crate::cipher::{AeadAlgorithm, AeadKey};
    use crate::tls::{
        ContentType,
        crypto::{AeadAlg, HashAlg, RecordCrypter, Secret, aead12::RecordCrypter12},
    };
    let data = [42; 16384];
    let alg = AeadAlg::Aes128Gcm;
    let mut wire = alloc::vec::Vec::new();
    let lanes = |t| match t {
        Tier::Xmm(_) => Xmm::L,
        Tier::Ymm(_) => Ymm::L,
        Tier::Zmm(_) => Zmm::L,
    };
    let expected = Tier::get().map(|t| (lanes(t), data.len() / 16));
    macro_rules! exchange {
        ($ctor:expr) => {{
            let mut enc = $ctor;
            let mut dec = $ctor;
            wire.clear();
            COMPLETED.set(None);
            enc.encrypt_into(ContentType::ApplicationData, &data, &mut wire)
                .unwrap();
            assert_eq!(COMPLETED.take(), expected);
            let (_, plain) = dec
                .decrypt(wire[..5].try_into().unwrap(), &wire[5..])
                .unwrap();
            assert_eq!(plain, data);
            assert_eq!(COMPLETED.take(), expected);
        }};
    }
    let key = || {
        let mut key = AeadKey::zeroed(AeadAlgorithm::Aes128Gcm);
        key.bytes_mut().fill(1);
        key
    };
    exchange!(RecordCrypter12::new(key(), &[2; 4]));
    exchange!(RecordCrypter::new(
        HashAlg::Sha256,
        alg,
        &Secret::new(&[3; 32])
    ));
    std::eprintln!(
        "TLS 1.2 and 1.3 seal/open completed {:?}, lanes and full blocks {:?}",
        Tier::get(),
        expected
    );
}
