//! Stitched AES-CTR and GHASH on x86.
#![allow(unsafe_code)]
#![allow(unused_unsafe)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use core::arch::x86_64::*;

use super::GcmCounter;
use crate::cipher::{
    aes::{
        Schedule,
        x86::{enc_keys, encrypt_n, round_fence},
    },
    ghash::clmul_x86::{Acc, HTable, ghash_chunk, ghash_run, load_data, load_powers},
    wide_x86::*,
};
/// `n` (≤ 255) in the low 64 bits of every lane: a counter increment.
#[inline(always)]
unsafe fn inc<V: Lanes>(n: usize) -> V {
    unsafe { V::splat(_mm_set_epi64x(0, n as i64)) }
}

/// `l` in lane `l`: the per-lane offsets of consecutive counters.
#[inline(always)]
unsafe fn lane_index<V: Lanes>() -> V {
    const IDX: [u64; 8] = [0, 0, 1, 0, 2, 0, 3, 0];
    unsafe { V::load(IDX.as_ptr() as *const u8) }
}

// Vector equivalent of GcmCounter::advance: the counter word has been
// moved to the low lane word and the other increment words are zero.
#[inline(always)]
unsafe fn ctr_add<V: Lanes>(c: V, d: V) -> V {
    unsafe { c.add32(d) }
}

// --- CTR ----------------------------------------------------------------------

/// One group of `N` counter vectors: keystream from `c` (advanced past the
/// group), XORed into the `N · L` blocks at `p`.
#[inline(always)]
unsafe fn ctr_group<V: Lanes, S: Schedule, const N: usize>(k: &[V; 15], c: &mut V, p: *mut u8) {
    unsafe {
        // A local array: kept in registers, not pinned to a stack slot.
        let mut b = [V::zero(); G];
        let b = &mut b;
        for (j, x) in b[..N].iter_mut().enumerate() {
            *x = if j == 0 {
                *c
            } else {
                ctr_add::<V>(*c, inc(j * V::L))
            };
        }
        *c = ctr_add::<V>(*c, inc(N * V::L));
        {
            for x in &mut b[..N] {
                *x = x.bswap();
            }
        }
        encrypt_n::<V, S, N>(b, k);
        for (j, x) in b[..N].iter().enumerate() {
            let q = p.add(16 * V::L * j);
            V::load(q).xor(*x).store(q);
        }
    }
}

/// CTR over the `n` whole blocks at `p` with `V` vectors, then the 128-bit
/// form for what is left below one vector. `c` is the first counter in the
/// register form. Returns the counter after the last block.
#[inline(always)]
unsafe fn ctr_run<V: Lanes, S: Schedule>(
    rk: &S,
    c: __m128i,
    mut p: *mut u8,
    mut n: usize,
) -> __m128i {
    unsafe {
        let l = V::L;
        let mut next = c;
        if n >= l {
            let mut k = enc_keys::<V, S>(rk);
            let mut cv = ctr_add::<V>(V::splat(c), lane_index());
            while n >= G * l {
                ctr_group::<V, S, G>(&k, &mut cv, p);
                p = p.add(16 * G * l);
                n -= G * l;
            }
            if n >= 4 * l {
                ctr_group::<V, S, 4>(&k, &mut cv, p);
                p = p.add(64 * l);
                n -= 4 * l;
            }
            if n >= 2 * l {
                ctr_group::<V, S, 2>(&k, &mut cv, p);
                p = p.add(32 * l);
                n -= 2 * l;
            }
            if n >= l {
                ctr_group::<V, S, 1>(&k, &mut cv, p);
                p = p.add(16 * l);
                n -= l;
            }
            next = cv.first();
            wipe(&mut k);
        }
        if n > 0 {
            // At most three blocks (`L ≤ 4`), one at a time.
            let mut k = enc_keys::<Xmm, S>(rk);
            let mut cv = Xmm(next);
            for _ in 0..n {
                ctr_group::<Xmm, S, 1>(&k, &mut cv, p);
                p = p.add(16);
            }
            next = cv.0;
            wipe(&mut k);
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
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn gcm_group<V: Lanes, S: Schedule>(
    k: &[V; 15],
    c: &mut V,
    hp: &[V; G],
    hk: &[V; G],
    a: &mut __m128i,
    hsrc: *const u8,
    io: *mut u8,
) {
    unsafe {
        // A local array: kept in registers, not pinned to a stack slot.
        let mut b = [V::zero(); G];
        let b = &mut b;
        let l = V::L;
        for (j, x) in b.iter_mut().enumerate() {
            *x = if j == 0 {
                *c
            } else {
                ctr_add::<V>(*c, inc(j * l))
            };
        }
        *c = ctr_add::<V>(*c, inc(G * l));
        for x in b.iter_mut() {
            *x = x.bswap().xor(k[0]);
        }
        let mut acc = Acc::<V>::new();
        // NR − 1 ≥ 9 middle rounds: one GHASH vector after each of the
        // first G.
        for (r, kr) in k.iter().enumerate().take(S::NR).skip(1) {
            for x in b.iter_mut() {
                *x = x.enc(*kr);
            }
            if r <= G {
                let j = r - 1;
                let mut d = load_data::<V>(hsrc.add(16 * l * j));
                if j == 0 {
                    d = d.xor(V::lane0(*a));
                }
                acc.mul(d, hp[j], hk[j]);
            }
            round_fence();
        }
        for x in b.iter_mut() {
            *x = x.enc_last(k[S::NR]);
        }
        *a = acc.reduce();
        for (j, x) in b.iter().enumerate() {
            let q = io.add(16 * l * j);
            V::load(q).xor(*x).store(q);
        }
    }
}

/// How many groups behind its AES the stitched encryption hashes.
const LAG: usize = 2;

/// GCM bulk: CTR (`inc32`) from counter block `ctr` (a big-endian `u128`)
/// over the whole blocks of `buf` in place, and GHASH of the ciphertext into
/// `x`. Returns the new GHASH accumulator.
#[inline(always)]
unsafe fn gcm_kernel<V: Lanes, S: Schedule, const ENC: bool>(
    rk: &S,
    ctr: u128,
    htab: &HTable,
    x: u128,
    buf: &mut [u8],
) -> u128 {
    debug_assert!(buf.len().is_multiple_of(16));
    unsafe {
        let l = V::L;

        let mut p = buf.as_mut_ptr();
        let mut n = buf.len() / 16;
        // The register form of a big-endian counter block is the integer
        // itself, little-endian.
        let mut c = _mm_loadu_si128(ctr.to_le_bytes().as_ptr() as *const __m128i);
        let mut a = _mm_loadu_si128(x.to_le_bytes().as_ptr() as *const __m128i);

        if n >= LAG * G * l + G * l || (!ENC && n >= G * l) {
            let mut k = enc_keys::<V, S>(rk);
            let mut hp = [V::zero(); G];
            let mut hk = [V::zero(); G];
            load_powers(htab, G * l, G, &mut hp, &mut hk);
            let mut cv = ctr_add::<V>(V::splat(c), lane_index());
            if ENC {
                // Encryption hashes the ciphertext of the group `LAG` groups
                // back, so the GHASH loads never wait on the stores that end
                // the group just before (two groups back measured a few
                // percent faster than one on Zen 5). The first `LAG` groups
                // have nothing to hash yet.
                let gb = 16 * G * l;
                for _ in 0..LAG {
                    ctr_group::<V, S, G>(&k, &mut cv, p);
                    p = p.add(gb);
                    n -= G * l;
                }
                while n >= G * l {
                    gcm_group::<V, S>(&k, &mut cv, &hp, &hk, &mut a, p.sub(LAG * gb), p);
                    p = p.add(gb);
                    n -= G * l;
                }
                for i in (1..=LAG).rev() {
                    a = ghash_chunk::<V>(a, &hp, &hk, p.sub(i * gb), G);
                }
            } else {
                // Decryption hashes the ciphertext of the group it is
                // decrypting, before the XOR overwrites it.
                let gb = 16 * G * l;
                while n >= G * l {
                    gcm_group::<V, S>(&k, &mut cv, &hp, &hk, &mut a, p, p);
                    p = p.add(gb);
                    n -= G * l;
                }
            }
            c = cv.first();
            wipe(&mut k);
            wipe(&mut hp);
            wipe(&mut hk);
        }

        // Fewer than one stitched group left: the two halves separately,
        // hashing the ciphertext (after encrypting, before decrypting).
        if n > 0 {
            if !ENC {
                a = ghash_run::<V>(htab, a, p, n);
            }
            ctr_run::<V, S>(rk, c, p, n);
            if ENC {
                a = ghash_run::<V>(htab, a, p, n);
            }
        }
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, a);
        #[cfg(test)]
        if !buf.is_empty() {
            COMPLETED.set(Some((V::L, buf.len() / 16)));
        }
        u128::from_le_bytes(out)
    }
}

// --- Per-tier entry points ------------------------------------------------------

/// Instantiates the generic kernels for one tier inside `#[target_feature]`
/// functions, which is where the generic bodies inline and get their
/// encoding.
macro_rules! tier_entries {
    ($m:ident, $V:ty, $feat:literal) => {
        mod $m {
            use super::*;

            #[target_feature(enable = $feat)]
            pub(super) unsafe fn gcm<S: Schedule, const ENC: bool>(
                rk: &S,
                ctr: u128,
                htab: &HTable,
                x: u128,
                buf: &mut [u8],
            ) -> u128 {
                unsafe { super::gcm_kernel::<$V, S, ENC>(rk, ctr, htab, x, buf) }
            }
        }
    };
}

for_each_tier!(tier_entries);

/// The caller must select a supported tier. All validation precedes the
/// first store so that open can arm its rollback as soon as we return.
pub(super) unsafe fn gcm_crypt<S: Schedule>(
    t: Tier,
    rk: &S,
    ctr: GcmCounter,
    htab: &HTable,
    x: u128,
    buf: &mut [u8],
    encrypt: bool,
) -> u128 {
    assert!(buf.len().is_multiple_of(16), "whole blocks only");
    let ctr = ctr.0;
    unsafe {
        match (t, encrypt) {
            (Tier::Xmm, true) => xmm::gcm::<S, true>(rk, ctr, htab, x, buf),
            (Tier::Xmm, false) => xmm::gcm::<S, false>(rk, ctr, htab, x, buf),
            (Tier::Ymm, true) => ymm::gcm::<S, true>(rk, ctr, htab, x, buf),
            (Tier::Ymm, false) => ymm::gcm::<S, false>(rk, ctr, htab, x, buf),
            (Tier::Zmm, true) => zmm::gcm::<S, true>(rk, ctr, htab, x, buf),
            (Tier::Zmm, false) => zmm::gcm::<S, false>(rk, ctr, htab, x, buf),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static COMPLETED: core::cell::Cell<Option<(usize,usize)>> = const {core::cell::Cell::new(None)};
}

#[test]
fn tls_gcm_dispatch() {
    use crate::tls::{
        ContentType,
        crypto::{AeadAlg, AeadKey, HashAlg, RecordCrypter, Secret, aead12::RecordCrypter12},
    };
    let data = [42; 16384];
    let alg = AeadAlg::Aes128Gcm;
    let mut wire = alloc::vec::Vec::new();
    let expected = tier().map(|t| (1usize << (t as usize - 1), data.len() / 16));
    if crate::cpu::expect_xmm() {
        assert!(!core::hint::black_box(cfg!(any(
            target_feature = "avx",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "ssse3"
        ))));
        assert_eq!(tier(), Some(Tier::Xmm));
    }
    macro_rules! exchange {
        ($ctor:expr $(,$version:expr)?) => {{
            let mut enc = $ctor;
            let mut dec = $ctor;
            wire.clear();
            COMPLETED.set(None);
            enc.encrypt_into(ContentType::ApplicationData, $($version,)? &data, &mut wire).unwrap();
            assert_eq!(COMPLETED.take(), expected);
            let (_, plain) = dec.decrypt(wire[..5].try_into().unwrap(), &wire[5..]).unwrap();
            assert_eq!(plain, data);
            assert_eq!(COMPLETED.take(), expected);
        }};
    }
    exchange!(
        RecordCrypter12::new(AeadKey::Aes128(crate::Zeroizing::new([1; 16])), &[2; 4]),
        crate::tls::ProtocolVersion::TLSv1_2
    );
    exchange!(RecordCrypter::new(
        HashAlg::Sha256,
        alg,
        &Secret::new(&[3; 32])
    ));
    std::eprintln!(
        "TLS 1.2 and 1.3 seal/open completed {:?}, lanes and full blocks {:?}",
        tier(),
        expected
    );
}
