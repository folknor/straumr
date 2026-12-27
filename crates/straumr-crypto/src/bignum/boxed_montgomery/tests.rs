use super::*;
use crate::bignum::{MontModulus, Uint};
use alloc::vec;
use alloc::vec::Vec;

/// The modulus is a secret whenever it is an RSA prime factor (the CRT
/// path builds one context per prime), so `Debug` must not print the
/// limbs - the derived impl used to dump `n` and `r2`.
#[test]
fn debug_does_not_print_the_modulus() {
    let modulus = BoxedUint::from_be_bytes(&[0xC0, 0x05, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89]);
    let m = BoxedMontModulus::new(&modulus);
    let s = alloc::format!("{m:?}");
    assert!(!s.contains("13836218847371372169"), "leaked n: {s}");
    for limb in m.n.iter().chain(m.r2.iter()) {
        assert!(
            !s.contains(&alloc::format!("{limb}")),
            "Debug leaked a limb: {s}"
        );
    }
}

#[test]
fn power_contract_modulo_one() {
    let one = BoxedUint::from_u64(1);
    let m = BoxedMontModulus::new(&one);
    let z = BoxedUint::zero(1);
    assert_eq!(*m.r2, [0]);
    assert_eq!(m.reduce(&one), z);
    assert_eq!(m.pow(&z, SecretExponent(&z)), z);
    assert_eq!(m.pow_public(&z, PublicExponent(&z)), z);
}

#[test]
fn power_contract_wide_bases() {
    let m = BoxedMontModulus::new(&BoxedUint::from_u64(17));
    // 2^64 = 1 (mod 17), so these bases reduce to 3 and 4.
    let a = BoxedUint::from_limbs(vec![2, 1]);
    let b = BoxedUint::from_limbs(vec![3, 1]);
    let e = BoxedUint::from_u64(2);
    let check = |m: &BoxedMontModulus| {
        assert_eq!(m.pow(&a, SecretExponent(&e)), BoxedUint::from_u64(9));
        assert_eq!(
            m.pow_public(&b, PublicExponent(&e)),
            BoxedUint::from_u64(16)
        );
        assert_eq!(
            m.pow2_bits(&a, SecretExponent(&e), &b, SecretExponent(&e), 2),
            BoxedUint::from_u64(8)
        );
    };
    check(&m);
    #[cfg(target_arch = "x86_64")]
    {
        let mut portable = m;
        portable.ifma = None;
        check(&portable);
    }
}

#[test]
fn power_contract_partial_windows() {
    let m = BoxedMontModulus::new(&BoxedUint::from_u64(7));
    let a = BoxedUint::from_u64(3);
    let e = BoxedUint::from_limbs(vec![4, 3]);
    for bits in [0, 64, 65] {
        // 3^4 = 4 and 3^(4 + 2^64) = 2 (mod 7).
        let want = BoxedUint::from_u64(match bits {
            0 => 1,
            64 => 4,
            _ => 2,
        });
        assert_eq!(m.pow_bits_portable(&a, &e, bits), want);
        assert_eq!(m.pow_bits(&a, SecretExponent(&e), bits), want);
        let want = m.mul_mod(&want, &want);
        assert_eq!(m.pow2_bits_portable(&a, &e, &a, &e, bits), want);
        assert_eq!(
            m.pow2_bits(&a, SecretExponent(&e), &a, SecretExponent(&e), bits),
            want
        );
    }
}

#[test]
fn pow_public_matches_pow() {
    // The public-exponent modexp must return exactly the same value as the
    // constant-time `pow` for every (base, exp); it only changes timing.
    let modulus = BoxedUint::from_be_bytes(&[
        0xC0, 0x05, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x00, 0x11, 0x22, 0x33,
        0x45,
    ]); // odd 128-bit
    let m = BoxedMontModulus::new(&modulus);
    let exps: [u64; 7] = [0, 1, 2, 3, 65537, 0x1_0001, u32::MAX as u64];
    for be in 1u64..=9 {
        let base = BoxedUint::from_u64(be.wrapping_mul(0x9E37_79B9));
        for &e in &exps {
            let exp = BoxedUint::from_u64(e);
            assert_eq!(
                m.pow(&base, SecretExponent(&exp)),
                m.pow_public(&base, PublicExponent(&exp)),
                "base={be} e={e}"
            );
        }
    }
}

#[test]
fn modexp_matches_u128() {
    // Cross-check against the const-generic path for 64-bit moduli.
    let moduli: [u64; 3] = [0xFFFF_FFFF_FFFF_FFFF, 0x8000_0000_0000_0001, 1_000_003];
    let bases: [u64; 3] = [2, 3, 0x1234_5678_9abc_def1];
    let exps: [u64; 3] = [1, 17, 0xdead_beef];
    for &nv in &moduli {
        let m = BoxedMontModulus::new(&BoxedUint::from_u64(nv));
        for &b in &bases {
            for &e in &exps {
                let got = m
                    .pow(
                        &BoxedUint::from_u64(b % nv),
                        SecretExponent(&BoxedUint::from_u64(e)),
                    )
                    .to_be_bytes(8);
                let nn = nv as u128;
                let mut r: u128 = 1 % nn;
                let mut base = (b % nv) as u128 % nn;
                let mut exp = e;
                while exp > 0 {
                    if exp & 1 == 1 {
                        r = r * base % nn;
                    }
                    base = base * base % nn;
                    exp >>= 1;
                }
                let mut expected = [0u8; 8];
                expected.copy_from_slice(&(r as u64).to_be_bytes());
                assert_eq!(got, expected, "n={nv} b={b} e={e}");
            }
        }
    }
}

#[test]
fn textbook_rsa() {
    // n=3233, e=17, d=2753; encrypt/decrypt 65.
    let m = BoxedMontModulus::new(&BoxedUint::from_u64(3233));
    let msg = BoxedUint::from_u64(65);
    let ct = m.pow(&msg, SecretExponent(&BoxedUint::from_u64(17)));
    assert_eq!(ct, BoxedUint::from_u64(2790));
    assert_eq!(m.pow(&ct, SecretExponent(&BoxedUint::from_u64(2753))), msg);
}

/// `add_mod` / `sub_residues` against `u128` arithmetic on a 64-bit modulus,
/// including the wrap-around cases (sum >= n, a < b) and operands padded
/// with leading zero limbs.
#[test]
fn add_sub_mod_match_u128() {
    let n: u64 = 0xFFFF_FFFF_FFFF_FFC5;
    let m = BoxedMontModulus::new(&BoxedUint::from_u64(n));
    let vals: [u64; 5] = [0, 1, n - 1, n / 2, 0x0123_4567_89ab_cdef];
    for &a in &vals {
        for &b in &vals {
            let (ba, bb) = (BoxedUint::from_u64(a), BoxedUint::from_u64(b));
            let sum = ((a as u128 + b as u128) % n as u128) as u64;
            let diff = ((a as u128 + n as u128 - b as u128) % n as u128) as u64;
            assert_eq!(m.add_mod(&ba, &bb), BoxedUint::from_u64(sum), "{a}+{b}");
            let got = m.sub_residues(&ba, &bb);
            assert_eq!(got, BoxedUint::from_u64(diff), "{a}-{b}");
            // Wider-than-modulus (zero-padded) operands are resized.
            let wide = BoxedUint::from_limbs(vec![a, 0, 0]);
            assert_eq!(m.sub_residues(&wide, &bb), BoxedUint::from_u64(diff));
        }
    }
}

#[test]
#[should_panic(expected = "modulus must be nonzero")]
fn new_zero_modulus_panics() {
    // Zero is also even, but the explicit nonzero check fires first
    // and gives the diagnostic that matches the documented contract.
    let _ = BoxedMontModulus::new(&BoxedUint::zero(2));
}

#[test]
fn pow_does_not_truncate_overwide_exponent() {
    // Modulus is a single 64-bit limb but the exponent spans two limbs:
    // the silent-truncation bug would reduce `exp mod 2^64`, dropping
    // the bottom 64 bits to zero and computing `base^0 = 1`. With the
    // fix the full exponent is honoured.
    let n: u64 = 0xFFFF_FFFF_FFFF_FFC5; // small odd prime-like
    let m = BoxedMontModulus::new(&BoxedUint::from_u64(n));
    // exp = 2^64 (only the high limb is set). `base^(2^64) mod n` for
    // base=3 must equal the iterated 64-square of 3 mod n.
    let exp = BoxedUint::from_limbs(vec![0, 1]);
    let got = m
        .pow(&BoxedUint::from_u64(3), SecretExponent(&exp))
        .to_be_bytes(8);

    // Reference: square 3 sixty-four times mod n via u128.
    let mut r: u128 = 3;
    for _ in 0..64 {
        r = (r * r) % n as u128;
    }
    let expected = (r as u64).to_be_bytes();
    assert_eq!(got, expected);

    // Sanity: the truncation bug would have produced 1.
    assert_ne!(got, [0, 0, 0, 0, 0, 0, 0, 1]);
}

use straumr_test_support::random::splitmix64;

#[test]
fn mont_sqr_matches_mont_mul() {
    // Differential: the dedicated squaring must produce bit-identical
    // output to the general multiply with both operands equal, across
    // every limb width the RSA paths use, random odd moduli, random
    // residues, and the edge values 0, 1, n-1, and all-limbs-set
    // (reduced). Both routines require inputs < n.
    let mut rng: u64 = 0x5EED_CAFE_F00D_D00D;
    for limbs in 1..=64usize {
        // More modulus/value samples at the small widths where edge
        // cases concentrate; keep the total runtime sane at width 64.
        let moduli_per_width = if limbs <= 8 { 4 } else { 2 };
        for shape in 0..moduli_per_width {
            let mut n_limbs: Vec<Limb> = (0..limbs).map(|_| splitmix64(&mut rng)).collect();
            n_limbs[0] |= 1; // odd
            if shape % 2 == 0 {
                n_limbs[limbs - 1] |= 1 << 63; // full width
            } else {
                // One bit short of it, as the prime of Curve25519 is.
                n_limbs[limbs - 1] = n_limbs[limbs - 1] >> 1 | 1 << 62;
            }
            let n = BoxedUint::from_limbs(n_limbs);
            let m = BoxedMontModulus::new(&n);
            assert_eq!(m.limbs(), limbs);

            let mut values: Vec<BoxedUint> = Vec::new();
            // Edge values: 0, 1, n-1, all-ones (reduced mod n).
            values.push(BoxedUint::zero(limbs));
            values.push(BoxedUint::from_u64(1));
            values.push(n.sub(&BoxedUint::from_u64(1)));
            let ones = BoxedUint::from_limbs(vec![Limb::MAX; limbs]);
            values.push(ones.reduce(&n));
            // Random residues, including some with only high limbs set.
            for k in 0..6 {
                let v: Vec<Limb> = (0..limbs)
                    .map(|j| {
                        if k >= 4 && j < limbs / 2 {
                            0 // top-heavy value
                        } else {
                            splitmix64(&mut rng)
                        }
                    })
                    .collect();
                values.push(BoxedUint::from_limbs(v).reduce(&n));
            }

            let mut t_mul = vec![0 as Limb; limbs];
            let mut t_sqr = vec![0 as Limb; 2 * limbs];
            let mut out_mul = vec![0 as Limb; limbs];
            let mut out_sqr = vec![0 as Limb; limbs];
            for v in &values {
                let a = &v.limbs_resized(limbs)[..];
                m.mont_mul_to(a, a, &mut t_mul, &mut out_mul);
                m.mont_sqr_to(a, &mut t_sqr, &mut out_sqr);
                assert_eq!(out_sqr, out_mul, "limbs={limbs} a={a:x?}");
            }
        }
    }
}

/// The textbook `R²` computation `compute_r2` replaced: `2·64·limbs`
/// modular doublings of 1.
fn r2_by_doubling(n: &[Limb]) -> Limbs {
    let mut r2 = Limbs::zeroed(n.len());
    r2[0] = 1;
    for _ in 0..2 * 64 * n.len() {
        r2 = add_mod_limbs(n, &r2, &r2);
    }
    r2
}

#[test]
fn r2_matches_doubling_oracle() {
    let mut rng: u64 = 0x0123_4567_89AB_CDEF;
    let check = |n: BoxedUint| {
        let m = BoxedMontModulus::new(&n);
        let expected = r2_by_doubling(&n.limbs_resized(m.limbs()));
        assert_eq!(*m.r2, *expected, "n={:x?}", n.as_limbs());
    };
    // Small and boundary moduli, including padded storage (the context
    // strips leading zero limbs).
    for v in [3u64, 5, 7, 0xFFFF_FFFF_FFFF_FFC5, 1 << 63 | 1, u64::MAX] {
        check(BoxedUint::from_u64(v));
        check(BoxedUint::from_limbs(vec![v, 0, 0]));
    }
    check(BoxedUint::from_limbs(vec![1, 1]));
    check(BoxedUint::from_limbs(vec![u64::MAX; 5]));
    for limbs in 1..=40usize {
        for k in 0..3 {
            let mut v: Vec<Limb> = (0..limbs).map(|_| splitmix64(&mut rng)).collect();
            // Full-width, small top limb, and top limb = 1.
            match k {
                0 => v[limbs - 1] |= 1 << 63,
                1 => v[limbs - 1] = (v[limbs - 1] >> 40).max(1),
                _ => v[limbs - 1] = 1,
            }
            v[0] |= 1;
            if v == [1] {
                v[0] = 3;
            }
            check(BoxedUint::from_limbs(v));
        }
    }
}

#[test]
fn mont_reduce_matches_long_division() {
    let mut rng: u64 = 0xA076_1D64_78BD_642F;
    for nl in 1..=20usize {
        for k in 0..2 {
            let mut v: Vec<Limb> = (0..nl).map(|_| splitmix64(&mut rng)).collect();
            if k == 0 {
                v[nl - 1] |= 1 << 63;
            } else {
                v[nl - 1] = (v[nl - 1] >> 33).max(1);
            }
            v[0] |= 1;
            if v == [1] {
                v[0] = 3;
            }
            let n = BoxedUint::from_limbs(v);
            let m = BoxedMontModulus::new(&n);
            // Inputs narrower, equal and up to 3x wider than n, plus the
            // edge values 0, n - 1, n, all-ones.
            let mut xs = vec![
                BoxedUint::zero(1),
                n.sub(&BoxedUint::from_u64(1)),
                n.clone(),
                BoxedUint::from_limbs(vec![Limb::MAX; 3 * nl]),
            ];
            for xl in [
                1,
                nl.saturating_sub(1).max(1),
                nl,
                nl + 1,
                2 * nl,
                3 * nl + 1,
            ] {
                xs.push(BoxedUint::from_limbs(
                    (0..xl).map(|_| splitmix64(&mut rng)).collect(),
                ));
            }
            for x in &xs {
                let got = m.reduce(x);
                assert_eq!(got.limbs(), m.limbs());
                let input = (x.as_limbs(), n.as_limbs());
                assert_eq!(got, x.reduce(&n), "x, n = {input:x?}");
            }
        }
    }
}

/// Reference modexp: right-to-left binary over `mul_mod`, one bit at a
/// time with ordinary branches (test-only, nothing secret).
fn pow_reference(m: &BoxedMontModulus, base: &BoxedUint, exp: &BoxedUint) -> BoxedUint {
    let mut acc = m.reduce(&BoxedUint::from_u64(1));
    let mut b = m.reduce(base);
    for i in 0..exp.limbs() * 64 {
        if (exp.as_limbs()[i / 64] >> (i % 64)) & 1 == 1 {
            acc = m.mul_mod(&acc, &b);
        }
        b = m.mul_mod(&b, &b);
    }
    acc
}

#[test]
fn pow_variants_match_reference() {
    let mut rng: u64 = 0x7A3C_91E5_0B2D_F468;
    for nl in [1usize, 2, 3, 5, 8, 16] {
        let mut v: Vec<Limb> = (0..nl).map(|_| splitmix64(&mut rng)).collect();
        v[0] |= 1;
        v[nl - 1] |= 1 << 63;
        let n = BoxedUint::from_limbs(v);
        let m = BoxedMontModulus::new(&n);
        let rand = |rng: &mut u64, limbs: usize| {
            BoxedUint::from_limbs((0..limbs).map(|_| splitmix64(rng)).collect())
        };
        let mut exps = vec![
            BoxedUint::zero(1),
            BoxedUint::from_u64(1),
            BoxedUint::from_u64(2),
            BoxedUint::from_u64(65537),
            BoxedUint::from_u64(u64::MAX),
            BoxedUint::from_limbs(vec![0, 1]),
            BoxedUint::from_limbs(vec![u64::MAX; nl + 1]),
        ];
        for el in [1, nl, nl + 2] {
            exps.push(rand(&mut rng, el));
        }
        // Exponents with a sparse top: bit lengths 65..=68 exercise the
        // public window's partial top nibble.
        for top in 0..4u32 {
            exps.push(BoxedUint::from_limbs(vec![splitmix64(&mut rng), 1 << top]));
        }
        let bases = [
            BoxedUint::zero(1),
            BoxedUint::from_u64(1),
            n.sub(&BoxedUint::from_u64(1)),
            m.reduce(&rand(&mut rng, nl)),
        ];
        for base in &bases {
            for e in &exps {
                let limbs = e.as_limbs();
                let want = pow_reference(&m, base, e);
                assert_eq!(m.pow(base, SecretExponent(e)), want, "pow {nl} {limbs:x?}");
                assert_eq!(
                    m.pow_public(base, PublicExponent(e)),
                    want,
                    "pow_public {nl} {limbs:x?}"
                );
                // Tightest public bound and a looser, odd one.
                let bits = e.bit_len();
                assert_eq!(
                    m.pow_bits(base, SecretExponent(e), bits),
                    want,
                    "pow_bits nl={nl}"
                );
                assert_eq!(
                    m.pow_bits(base, SecretExponent(e), bits + 7),
                    want,
                    "pow_bits nl={nl}"
                );
            }
        }
        for i in 0..exps.len() {
            let j = (i * 5 + 3) % exps.len();
            let (x, y) = (&exps[i], &exps[j]);
            let (a, b) = (&bases[i % 4], &bases[3 - j % 4]);
            let want = m.mul_mod(&pow_reference(&m, a, x), &pow_reference(&m, b, y));
            let bits = x.bit_len().max(y.bit_len());
            assert_eq!(
                m.pow2_bits(a, SecretExponent(x), b, SecretExponent(y), bits),
                want,
                "pow2 nl={nl}"
            );
            assert_eq!(
                m.pow2_bits(a, SecretExponent(x), b, SecretExponent(y), bits + 3),
                want,
                "pow2 nl={nl}"
            );
        }
    }
}

#[test]
fn matches_const_generic_256bit() {
    // Boxed modexp must equal bitwise powers over the fixed-width type.
    let n4 = Uint::<4>::from_limbs([
        0x1234_5678_9abc_def1,
        0xfedc_ba98_7654_3211,
        0x0f0f_0f0f_0f0f_0f0f,
        0x8000_0000_0000_0001,
    ]);
    let mut n_bytes = [0u8; 32];
    n4.write_be_bytes(&mut n_bytes);

    let base4 = Uint::<4>::from_u64(0xdead_beef);
    let exp4 = Uint::<4>::from_u64(65537);
    let fixed = MontModulus::new(n4).pow_vartime(&base4, &exp4);
    let mut fixed_bytes = [0u8; 32];
    fixed.write_be_bytes(&mut fixed_bytes);

    let boxed = BoxedMontModulus::new(&BoxedUint::from_be_bytes(&n_bytes)).pow(
        &BoxedUint::from_u64(0xdead_beef),
        SecretExponent(&BoxedUint::from_u64(65537)),
    );
    assert_eq!(boxed.to_be_bytes(32), fixed_bytes);
}

/// A random `bits`-bit odd modulus; `shape` picks the top limbs: random,
/// all ones (stresses the `< 2n` bound of the almost-Montgomery
/// kernels), or `2^(bits−1) + small` (the smallest modulus of the width).
fn random_modulus(rng: &mut u64, bits: usize, shape: usize) -> BoxedUint {
    let l = bits.div_ceil(64);
    let mut n: Vec<Limb> = (0..l).map(|_| splitmix64(rng)).collect();
    match shape {
        1 => n.iter_mut().for_each(|w| *w = u64::MAX),
        2 => {
            n.iter_mut().for_each(|w| *w = 0);
            n[0] = splitmix64(rng) & 0xffff;
        }
        _ => {}
    }
    let top = bits - 64 * (l - 1);
    if top < 64 {
        n[l - 1] &= (1u64 << top) - 1;
    }
    n[l - 1] |= 1u64 << (top - 1);
    n[0] |= 1;
    BoxedUint::from_limbs(n)
}

/// A random value below `n` (same limb width).
fn random_below(rng: &mut u64, n: &BoxedUint) -> BoxedUint {
    let x: Vec<Limb> = (0..n.limbs()).map(|_| splitmix64(rng)).collect();
    BoxedUint::from_limbs(x).reduce(n)
}

/// The dispatched exponentiations (the AVX-512 IFMA kernels on a CPU
/// that has them) against the portable CIOS bodies, across widths that
/// hit every digit/register boundary of the IFMA layout: RSA prime and
/// modulus sizes, odd sizes one bit past a limb or digit boundary, the
/// largest width the IFMA backend takes (6654 bits) and one past it.
///
/// Split by width so the slow wide cases run in parallel.
const DISPATCHED_POW_SIZES: [usize; 25] = [
    62, 64, 65, 127, 256, 414, 415, 512, 1022, 1023, 1024, 1025, 1038, 1039, 1536, 2047, 2048,
    2049, 3072, 3326, 3327, 4096, 4097, 6654, 6655,
];
#[test]
fn dispatched_pow_matches_portable_to_1039() {
    dispatched_pow_matches_portable(0..14);
}
#[test]
fn dispatched_pow_matches_portable_to_3072() {
    dispatched_pow_matches_portable(14..19);
}
#[test]
fn dispatched_pow_matches_portable_to_3327() {
    dispatched_pow_matches_portable(19..21);
}
#[test]
fn dispatched_pow_matches_portable_to_4097() {
    dispatched_pow_matches_portable(21..23);
}
#[test]
fn dispatched_pow_matches_portable_to_6655() {
    dispatched_pow_matches_portable(23..25);
}
fn dispatched_pow_matches_portable(range: core::ops::Range<usize>) {
    let mut rng = 0x1f3a_9b2c_77d1_0e45u64 ^ range.start as u64;
    for si in range {
        let bits = DISPATCHED_POW_SIZES[si];
        let shape = si % 3;
        let n = random_modulus(&mut rng, bits, shape);
        let m = BoxedMontModulus::new(&n);
        let big = bits > 3000;
        let trials = if big { 1 } else { 3 };
        for t in 0..trials {
            let base = match t {
                0 => random_below(&mut rng, &n),
                1 => n.sub(&BoxedUint::from_u64(1)),
                _ => BoxedUint::from_u64(t as u64 - 2),
            };
            let base2 = random_below(&mut rng, &n);
            let exp = random_below(&mut rng, &n);
            let exp2 = random_below(&mut rng, &n);
            // Bounds that are and are not multiples of the window
            // widths, and one that cuts the exponent short (bits above
            // the bound must be ignored identically).
            let ebits = [64 * n.limbs(), bits, bits.saturating_sub(3).max(1), 1];
            for &eb in &ebits[..if big { 1 } else { 4 }] {
                // The bound is a precondition (`exp < 2^eb`).
                let cut = |e: &BoxedUint| {
                    let mut l = e.as_limbs().to_vec();
                    for (i, w) in l.iter_mut().enumerate() {
                        let lo = 64 * i;
                        if lo >= eb {
                            *w = 0;
                        } else if eb - lo < 64 {
                            *w &= (1u64 << (eb - lo)) - 1;
                        }
                    }
                    BoxedUint::from_limbs(l)
                };
                let (exp, exp2) = (cut(&exp), cut(&exp2));
                assert_eq!(
                    m.pow_bits(&base, SecretExponent(&exp), eb),
                    m.pow_bits_portable(&base, &exp, eb),
                    "pow_bits bits={bits} eb={eb} t={t}"
                );
                if !big {
                    assert_eq!(
                        m.pow2_bits(
                            &base,
                            SecretExponent(&exp),
                            &base2,
                            SecretExponent(&exp2),
                            eb
                        ),
                        m.pow2_bits_portable(&base, &exp, &base2, &exp2, eb),
                        "pow2_bits bits={bits} eb={eb} t={t}"
                    );
                }
            }
            for e in [0u64, 1, 2, 3, 65537, splitmix64(&mut rng), u64::MAX] {
                let e = BoxedUint::from_u64(e);
                assert_eq!(
                    m.pow_public(&base, PublicExponent(&e)),
                    m.pow_public_portable(&base, &e),
                    "pow_public bits={bits} t={t}"
                );
            }
        }
    }
}

/// The paired exponentiations (lock-step on the IFMA backend) against
/// two portable runs, for equal-width moduli (paired) and unequal ones
/// (sequential fallback).
#[test]
fn pow_pairs_match_portable() {
    let mut rng = 0x5eed_0fba_1100_u64;
    for &(ba, bb) in &[
        (256usize, 256usize),
        (512, 512),
        (1024, 1024),
        (1025, 1025),
        (1536, 1536),
        (2048, 2048),
        (1024, 1023),
        (1024, 1100),
        (4096, 4096),
        (4200, 4200),
    ] {
        let (na, nb) = (
            random_modulus(&mut rng, ba, 0),
            random_modulus(&mut rng, bb, 1),
        );
        let (ma, mb) = (BoxedMontModulus::new(&na), BoxedMontModulus::new(&nb));
        let bits = 64 * na.limbs().max(nb.limbs());
        let (xa, ea, ya, fa) = (
            random_below(&mut rng, &na),
            random_below(&mut rng, &na),
            random_below(&mut rng, &na),
            random_below(&mut rng, &na),
        );
        let (xb, eb, yb, fb) = (
            random_below(&mut rng, &nb),
            random_below(&mut rng, &nb),
            random_below(&mut rng, &nb),
            random_below(&mut rng, &nb),
        );
        let (ra, rb) = BoxedMontModulus::pow_bits_pair(
            &ma,
            &xa,
            SecretExponent(&ea),
            &mb,
            &xb,
            SecretExponent(&eb),
            bits,
        );
        assert_eq!(ra, ma.pow_bits_portable(&xa, &ea, bits), "{ba}/{bb}");
        assert_eq!(rb, mb.pow_bits_portable(&xb, &eb, bits), "{ba}/{bb}");
        let (ra, rb) = BoxedMontModulus::pow2_bits_pair(
            &ma,
            (&xa, SecretExponent(&ea), &ya, SecretExponent(&fa)),
            &mb,
            (&xb, SecretExponent(&eb), &yb, SecretExponent(&fb)),
            bits,
        );
        assert_eq!(ra, ma.pow2_bits_portable(&xa, &ea, &ya, &fa, bits));
        assert_eq!(rb, mb.pow2_bits_portable(&xb, &eb, &yb, &fb, bits));
    }
}
