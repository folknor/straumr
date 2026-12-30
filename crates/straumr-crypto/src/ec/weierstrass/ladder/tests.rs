use crate::ec::curves::{P256Params, p256_field as field};
type P256 = Engine<P256Params, 4>;
type Integer = Uint<4>;
type Point = super::Point<P256Params, 4>;
type Jacobian = super::Jacobian<P256Params, 4>;
fn fe_from_hex(hex: &str) -> Integer {
    Integer::from_be_hex_const(hex)
}
use super::*;
use crate::rng::RngCore;

/// Any 256 bits, not reduced.
fn random_fe(rng: &mut impl RngCore) -> Integer {
    Integer::from_limbs(core::array::from_fn(|_| {
        let mut limb = [0; 8];
        rng.try_fill_bytes(&mut limb).unwrap();
        u64::from_le_bytes(limb)
    }))
}

#[test]
fn generator_on_curve() {
    let curve = P256::new();
    let (gx, gy) = curve.to_affine(&curve.generator()).unwrap();
    assert!(curve.is_on_curve(&gx, &gy));
}

#[test]
fn double_and_triple_generator() {
    let curve = P256::new();
    let g = curve.generator();

    let two_g = curve.to_affine(&curve.double(&g)).unwrap();
    assert_eq!(
        two_g.0,
        fe_from_hex("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978")
    );
    assert_eq!(
        two_g.1,
        fe_from_hex("07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1")
    );

    // 3G via scalar_mul.
    let three_g = curve
        .to_affine(&curve.mul_generator(Multiplier::bits(&Integer::from_u64(3))))
        .unwrap();
    assert_eq!(
        three_g.0,
        fe_from_hex("5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c")
    );
    assert!(curve.is_on_curve(&three_g.0, &three_g.1));
}

#[test]
fn scalar_mul_matches_repeated_addition() {
    let curve = P256::new();
    let g = curve.generator();
    // 5*G by scalar mul vs G+G+G+G+G.
    let mut acc = g;
    for _ in 0..4 {
        acc = curve.point_add(&acc, &g);
    }
    let expected = curve.to_affine(&acc).unwrap();
    let got = curve
        .to_affine(&curve.mul_generator(Multiplier::bits(&Integer::from_u64(5))))
        .unwrap();
    assert_eq!(got, expected);
}

#[test]
fn order_times_generator_is_identity() {
    let curve = P256::new();
    let n = P256Params::N;
    let result = curve.mul_generator(Multiplier::bits(&n));
    assert!(
        curve.to_affine(&result).is_none(),
        "n*G must be the identity"
    );
}

/// The hard-coded generator limbs are the FIPS 186 `G`.
#[test]
fn generator_matches_hex() {
    let curve = P256::new();
    let g = curve.generator();
    let (gx, gy) = curve.to_affine(&g).unwrap();
    assert_eq!(gx, P256Params::GX);
    assert_eq!(gy, P256Params::GY);
    assert!(curve.is_on_curve(&gx, &gy));
}

/// Differential test: the fixed-base comb agrees with the generic
/// windowed ladder for edge scalars (0, 1, 2, n−1, n, n+1, 2²⁵⁵-ish,
/// all-ones) and a batch of random ones.
#[test]
fn mul_generator_matches_generic_scalar_mul() {
    let curve = P256::new();
    let g = curve.generator();
    let n = P256Params::N;

    let check = |k: &Integer| {
        assert_eq!(
            curve.to_affine(&curve.mul_generator(Multiplier::bits(k))),
            curve.to_affine(&curve.scalar_mul(Multiplier::bits(k), &g)),
            "comb/ladder mismatch"
        );
    };

    let edges = [
        Integer::ZERO,
        Integer::ONE,
        Integer::from_u64(2),
        n.wrapping_sub(&Integer::ONE),
        n,
        n.wrapping_add(&Integer::ONE),
        fe_from_hex("8000000000000000000000000000000000000000000000000000000000000000"),
        Integer::from_limbs([u64::MAX; 4]),
    ];
    for k in &edges {
        check(k);
    }

    let mut rng = crate::test_util::drbg(b"p256-comb-differential", b"nonce");
    for _ in 0..32 {
        check(&random_fe(&mut rng));
    }
}

/// Differential test: the variable-time double-scalar multiplication
/// (verify path) agrees with the constant-time comb + windowed ladder on
/// edge scalars and a random batch, for a random non-generator base.
#[test]
fn mul_double_vartime_matches_constant_time() {
    let curve = P256::new();
    let n = P256Params::N;

    let mut rng = crate::test_util::drbg(b"p256-vartime-differential", b"nonce");

    // A "random" public point Q = t·G.
    let t = random_fe(&mut rng).reduce(&n);
    let (qx, qy) = curve
        .to_affine(&curve.mul_generator(Multiplier::bits(&t)))
        .unwrap();
    let q = curve.lift_affine(&crate::ec::values::Affine::checked(qx, qy));

    let check = |u1: &Integer, u2: &Integer| {
        let ct = curve.point_add(
            &curve.mul_generator(Multiplier::bits(u1)),
            &curve.scalar_mul(Multiplier::bits(u2), &q),
        );
        let vt = curve.mul_double_vartime(Multiplier::bits(u1), Multiplier::bits(u2), &q);
        assert_eq!(
            curve.to_affine(&ct),
            curve.to_affine(&vt),
            "vartime/ct mismatch: u1={:x?} u2={:x?}",
            u1.as_limbs(),
            u2.as_limbs()
        );
    };

    let edges = [
        Integer::ZERO,
        Integer::ONE,
        Integer::from_u64(2),
        Integer::from_u64(15),
        Integer::from_u64(16),
        Integer::from_u64(17),
        n.wrapping_sub(&Integer::ONE),
        n.wrapping_sub(&Integer::from_u64(15)),
        fe_from_hex("8000000000000000000000000000000000000000000000000000000000000000"),
    ];
    for u1 in &edges {
        for u2 in &edges {
            check(u1, u2);
        }
    }

    for _ in 0..48 {
        let u1 = random_fe(&mut rng).reduce(&n);
        let u2 = random_fe(&mut rng).reduce(&n);
        check(&u1, &u2);
    }
}

/// Plain left-to-right double-and-add over the bits of `k` with the
/// complete formulas - the reference for the windowed ladders.
fn reference_mul(curve: &P256, k: &Integer, p: &Point) -> Point {
    let mut acc = curve.identity();
    for i in (0..256).rev() {
        acc = curve.double(&acc);
        if (k.as_limbs()[i / 64] >> (i % 64)) & 1 == 1 {
            acc = curve.point_add(&acc, p);
        }
    }
    acc
}

/// The scalars that stress the odd recoding: zero and the identity
/// multiples, even and odd values, `n ± 1`, scalars at and above
/// `2²⁵⁵` and `n` (reduced first), all-ones, powers of 16 (every other
/// digit even), and the all-`0xf` / alternating-nibble patterns.
fn recoding_edge_scalars() -> [Integer; 16] {
    let n = P256Params::N;
    [
        Integer::ZERO,
        Integer::ONE,
        Integer::from_u64(2),
        Integer::from_u64(15),
        Integer::from_u64(16),
        Integer::from_u64(17),
        Integer::from_u64(0x8000_0000_0000_0000),
        n.wrapping_sub(&Integer::from_u64(2)),
        n.wrapping_sub(&Integer::ONE),
        n,
        n.wrapping_add(&Integer::ONE),
        n.wrapping_add(&Integer::from_u64(16)),
        fe_from_hex("8000000000000000000000000000000000000000000000000000000000000000"),
        fe_from_hex("7fffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"),
        Integer::from_limbs([u64::MAX; 4]),
        Integer::from_limbs([0xf0f0_f0f0_f0f0_f0f0; 4]),
    ]
}

/// Both constant-time ladders agree with double-and-add on `G` and on
/// a random base for every edge scalar (a scalar `>= n` acts as `k mod
/// n`, the documented policy) and a random batch.
#[test]
fn ladders_match_double_and_add_reference() {
    let curve = P256::new();
    let n = P256Params::N;
    let g = curve.generator();
    let mut rng = crate::test_util::drbg(b"p256-ladder-reference", b"nonce");
    let mut rand_fe = || random_fe(&mut rng);
    let (qx, qy) = curve
        .to_affine(&curve.mul_generator(Multiplier::bits(&rand_fe().reduce(&n))))
        .unwrap();
    let q = curve.lift_affine(&crate::ec::values::Affine::checked(qx, qy));

    let check = |k: &Integer| {
        let want_g = curve.to_affine(&reference_mul(&curve, k, &g));
        assert_eq!(
            curve.to_affine(&curve.mul_generator(Multiplier::bits(k))),
            want_g,
            "mul_generator mismatch for {:x?}",
            k.as_limbs()
        );
        assert_eq!(
            curve.to_affine(&curve.scalar_mul(Multiplier::bits(k), &g)),
            want_g,
            "scalar_mul(G) mismatch for {:x?}",
            k.as_limbs()
        );
        assert_eq!(
            curve.to_affine(&curve.scalar_mul(Multiplier::bits(k), &q)),
            curve.to_affine(&reference_mul(&curve, k, &q)),
            "scalar_mul(Q) mismatch for {:x?}",
            k.as_limbs()
        );
    };
    for k in &recoding_edge_scalars() {
        check(k);
    }
    for _ in 0..16 {
        check(&rand_fe());
    }
    // The identity base multiplies to the identity.
    assert!(
        curve
            .to_affine(
                &curve.scalar_mul(Multiplier::bits(&Integer::from_u64(7)), &curve.identity())
            )
            .is_none()
    );
}

/// The scalars whose last window meets the Jacobian formulas'
/// exceptional inputs (`k' = n − 2`: `acc = [d₀]P`, a doubling, for
/// `k ≡ ±2`; `k' = n`: `acc = −[d₀]P`, the identity, for `k ≡ 0`) and
/// their neighbours, through both constant-time ladders on `G` and on
/// a random base, against double-and-add. Window 0 runs on the complete
/// formula precisely so these come out right.
#[test]
fn ladders_final_window_exceptions() {
    let curve = P256::new();
    let n = P256Params::N;
    let g = curve.generator();
    let mut rng = crate::test_util::drbg(b"p256-final-window", b"nonce");
    let t = random_fe(&mut rng).reduce(&n);
    let (qx, qy) = curve
        .to_affine(&curve.mul_generator(Multiplier::bits(&t)))
        .unwrap();
    let q = curve.lift_affine(&crate::ec::values::Affine::checked(qx, qy));
    let small = |v: u64| Integer::from_u64(v);
    let scalars = [
        Integer::ZERO,
        n,
        small(1),
        small(2),
        small(3),
        small(4),
        n.wrapping_sub(&small(1)),
        n.wrapping_sub(&small(2)),
        n.wrapping_sub(&small(3)),
        n.wrapping_sub(&small(4)),
        n.wrapping_add(&small(2)),
        n.wrapping_add(&small(1)),
    ];
    for k in &scalars {
        let want_g = curve.to_affine(&reference_mul(&curve, k, &g));
        assert_eq!(
            curve.to_affine(&curve.mul_generator(Multiplier::bits(k))),
            want_g,
            "comb {k:x?}"
        );
        assert_eq!(
            curve.to_affine(&curve.scalar_mul(Multiplier::bits(k), &g)),
            want_g,
            "ladder(G) {k:x?}"
        );
        assert_eq!(
            curve.to_affine(&curve.scalar_mul(Multiplier::bits(k), &q)),
            curve.to_affine(&reference_mul(&curve, k, &q)),
            "ladder(Q) {k:x?}"
        );
    }
}

/// The base-`2^w` recoding (`w = 2..=8`, the comb's widths and beyond)
/// reconstructs `k'`: `2^(w·W) + Σ dᵢ·2^(w·i)` over `W = ⌈256/w⌉`
/// windows, evaluated mod `n` (the top term exceeds `2²⁵⁶` when `w ∤
/// 256`), with every digit odd and below `2^w` in magnitude.
#[test]
fn odd_scalar_recoding_any_width() {
    let n = P256Params::N;
    let fq = &P256Params::FQ;
    let mut rng = crate::test_util::drbg(b"p256-odd-recoding-w", b"nonce");
    let mut scalars = recoding_edge_scalars().to_vec();
    for _ in 0..32 {
        scalars.push(random_fe(&mut rng));
    }
    for w in 2..=8usize {
        let windows = 256usize.div_ceil(w);
        let base = Integer::from_u64(1 << w);
        for k in &scalars {
            let odd = OddScalar::new::<P256Params>(Multiplier::bits(k));
            // Horner mod n from the implicit top digit 1.
            let mut acc = Integer::ONE;
            for i in (0..windows).rev() {
                let Digit { index, neg } = odd.digit_w(w, i);
                assert!(index < (1 << (w - 1)), "index out of range");
                assert!(neg.word() == 0 || neg.word() == u64::MAX);
                let mag = Integer::from_u64(2 * index + 1);
                acc = fq.mul_mod(&acc, &base);
                acc = if neg.word() == u64::MAX {
                    fq.sub_mod(&acc, &mag)
                } else {
                    fq.add_mod(&acc, &mag)
                };
            }
            assert_eq!(acc, odd.k.reduce(&n), "w={w} k={:x?}", k.as_limbs());
        }
    }
}

/// The odd recoding reconstructs `k'`: `16⁶⁴ + Σ dᵢ·16ⁱ`, evaluated
/// as integers, equals the odd representative, every digit is odd and
/// within `±15`, and the result-negation flag matches `k mod n`'s
/// parity.
#[test]
fn odd_scalar_recoding_is_exact() {
    let n = P256Params::N;
    let mut rng = crate::test_util::drbg(b"p256-odd-recoding", b"nonce");
    let check = |k: &Integer| {
        let odd = OddScalar::new::<P256Params>(Multiplier::bits(k));
        let reduced = k.reduce_once(&n);
        let even = !bool::from(reduced.is_odd());
        assert_eq!(odd.negate_result.word(), if even { u64::MAX } else { 0 });
        let expect = if even {
            n.wrapping_sub(&reduced)
        } else {
            reduced
        };
        assert!(bool::from(odd.k.is_odd()));
        assert_eq!(odd.k, expect);
        // Horner evaluation from the implicit top digit, in wrapping
        // 256-bit arithmetic (the true value is < 2²⁵⁶, and every
        // partial sum stays within ±2²⁵⁶ so the wrap is harmless).
        let mut acc = Integer::ONE;
        for i in (0..64).rev() {
            let Digit { index, neg } = odd.digit(i);
            assert!(index < 8, "index out of range");
            assert!(neg.word() == 0 || neg.word() == u64::MAX);
            let mag = Integer::from_u64(2 * index + 1);
            for _ in 0..4 {
                acc = acc.wrapping_add(&acc);
            }
            acc = if neg.word() == u64::MAX {
                acc.wrapping_sub(&mag)
            } else {
                acc.wrapping_add(&mag)
            };
        }
        assert_eq!(acc, expect, "recoding mismatch for {:x?}", k.as_limbs());
    };
    for k in &recoding_edge_scalars() {
        check(k);
    }
    for _ in 0..64 {
        check(&random_fe(&mut rng));
    }
}

/// The variable-time ladder against the constant-time path on the
/// bases that trigger every exceptional branch of the Jacobian
/// formulas: `Q = ±G` (digit collisions, `acc = ±[d]G`), `Q = [2^k]G`
/// (aligned digit positions), with `u1`/`u2` zero, one, `n − 1`, powers
/// of two and the recoding edges.
#[test]
fn mul_double_vartime_exceptional_bases() {
    let curve = P256::new();
    let n = P256Params::N;
    let g = curve.generator();
    let pow2 = |k: u32| {
        let mut p = g;
        for _ in 0..k {
            p = curve.double(&p);
        }
        p
    };
    let bases = [
        g,
        Point {
            x: g.x,
            y: field::negate(&g.y),
            z: g.z,
        },
        pow2(1),
        pow2(4),
        pow2(5),
        pow2(64),
        pow2(255),
    ];
    let scalars = [
        Integer::ZERO,
        Integer::ONE,
        Integer::from_u64(2),
        Integer::from_u64(3),
        Integer::from_u64(16),
        Integer::from_u64(17),
        n.wrapping_sub(&Integer::ONE),
        n.wrapping_sub(&Integer::from_u64(2)),
        fe_from_hex("8000000000000000000000000000000000000000000000000000000000000000"),
        fe_from_hex("0000000000000000000000000000000100000000000000000000000000000000"),
    ];
    for base in &bases {
        let (qx, qy) = curve.to_affine(base).unwrap();
        let q = curve.lift_affine(&crate::ec::values::Affine::checked(qx, qy));
        for u1 in &scalars {
            for u2 in &scalars {
                let ct = curve.point_add(
                    &curve.mul_generator(Multiplier::bits(u1)),
                    &curve.scalar_mul(Multiplier::bits(u2), &q),
                );
                let vt = curve.mul_double_vartime(Multiplier::bits(u1), Multiplier::bits(u2), &q);
                assert_eq!(
                    curve.to_affine(&ct),
                    curve.to_affine(&vt),
                    "vartime/ct mismatch: u1={:x?} u2={:x?}",
                    u1.as_limbs(),
                    u2.as_limbs()
                );
            }
        }
    }
    // An identity base contributes nothing.
    let id = curve.identity();
    for u1 in &scalars {
        assert_eq!(
            curve.to_affine(&curve.mul_double_vartime(
                Multiplier::bits(u1),
                Multiplier::bits(&Integer::from_u64(5)),
                &id
            )),
            curve.to_affine(&curve.mul_generator(Multiplier::bits(u1)))
        );
    }
}

/// Each exceptional branch of the Jacobian mixed addition, directly:
/// identity accumulator, `acc = P` (doubling) and `acc = −P` (identity),
/// plus the generic case against the complete projective formulas.
#[test]
fn jacobian_add_affine_branches() {
    let curve = P256::new();
    let g = curve.generator();
    let two_g = curve.double(&g);
    let (gx, gy) = (g.x, g.y);
    let affine_of = |j: &Jacobian| {
        let z2 = curve.sqr(&j.z);
        curve.to_affine(&Point {
            x: curve.mul(&j.x, &j.z),
            y: j.y,
            z: curve.mul(&z2, &j.z),
        })
    };
    // Identity + G = G.
    let r = curve.jac_add_affine(&Jacobian::IDENTITY, &gx, &gy);
    assert_eq!(affine_of(&r), curve.to_affine(&g));
    // Non-trivially scaled G (Z ≠ 1) + G = 2G through the doubling branch.
    let lambda = field::to_mont(&Integer::from_u64(7));
    let l2 = curve.sqr(&lambda);
    let scaled = Jacobian {
        x: curve.mul(&gx, &l2),
        y: curve.mul(&gy, &curve.mul(&l2, &lambda)),
        z: lambda,
    };
    let r = curve.jac_add_affine(&scaled, &gx, &gy);
    assert_eq!(affine_of(&r), curve.to_affine(&two_g));
    // Scaled G + (−G) = identity.
    let r = curve.jac_add_affine(&scaled, &gx, &field::negate(&gy));
    assert!(bool::from(r.z.is_zero()));
    assert!(affine_of(&r).is_none());
    // Generic: 2G + G = 3G, and doubling 2G = 4G.
    let j2 = curve.jac_add_affine(
        &curve.jac_add_affine(&Jacobian::IDENTITY, &gx, &gy),
        &gx,
        &gy,
    );
    let r = curve.jac_add_affine(&j2, &gx, &gy);
    assert_eq!(affine_of(&r), curve.to_affine(&curve.point_add(&two_g, &g)));
    assert_eq!(
        affine_of(&curve.jac_double(&j2)),
        curve.to_affine(&curve.double(&two_g))
    );
    assert!(bool::from(
        curve.jac_double(&Jacobian::IDENTITY).z.is_zero()
    ));
}

use crate::ct::ConstantTimeLess;
use crate::ec::curves::{CurveId, for_each_engine};

/// Visit [(2j+1) B^i]G in storage order and return [B^windows]G.
/// RCB Algorithm 1 throughout, with no dependence on the stored table.
fn derive_table<C: CurveParams<L>, const L: usize>(
    c: &Engine<C, L>,
    mut visit: impl FnMut(usize, usize, super::Point<C, L>),
) -> super::Point<C, L> {
    let mut base = c.generator();
    for i in 0..C::N_BITS.div_ceil(C::WIDTH) {
        let step = c.add_general(&base, &base);
        let mut p = base;
        for j in 0..1 << (C::WIDTH - 1) {
            visit(i, j, p);
            p = c.add_general(&p, &step);
        }
        for _ in 0..C::WIDTH {
            base = c.add_general(&base, &base);
        }
    }
    base
}

/// Print the Rust constants with `brokkr test -p straumr-crypto --sweep all generate_prime_tables`.
#[test]
#[ignore = "prints the generator tables"]
#[allow(
    clippy::print_stdout,
    reason = "the generated Rust source is the output"
)]
fn generate_prime_tables() {
    for_each_engine!(emit);
    fn emit<C: CurveParams<L>, const L: usize>(id: CurveId, c: &Engine<C, L>) {
        let entry = |p: &super::Point<C, L>| {
            let (x, y) = c.to_affine(p).unwrap();
            std::format!(
                "Entry {{ x: Field::from_limbs({:#018x?}), y: Field::from_limbs({:#018x?}) }}",
                c.to_mont(&x).as_limbs(),
                c.to_mont(&y).as_limbs()
            )
        };
        let len = C::N_BITS.div_ceil(C::WIDTH) << (C::WIDTH - 1);
        println!(
            "#[rustfmt::skip]\npub(in crate::ec) static TABLE: [Entry<{id:?}Params, {L}>; {len}] = ["
        );
        let top = derive_table(c, |_, _, p| println!("    {},", entry(&p)));
        println!(
            "];\npub(in crate::ec) const TOP: Entry<{id:?}Params, {L}> = {};",
            entry(&top)
        );
    }
}

/// Derive every stored Montgomery pair from G with RCB Algorithm 1.
/// Cross multiplication also checks both signs of every table lookup.
#[test]
fn gen_table_matches_computed() {
    for_each_engine!(check);
    fn check<C: CurveParams<L>, const L: usize>(id: CurveId, c: &Engine<C, L>) {
        let validate = |entry: &Entry<C, L>, p: &super::Point<C, L>| {
            assert!(!p.z.is_zero().declassify(), "{id:?}");
            assert!(entry.x.raw().ct_lt(&C::P).declassify());
            assert!(entry.y.raw().ct_lt(&C::P).declassify());
            assert_eq!(c.mul(&entry.x, &p.z), p.x);
            assert_eq!(c.mul(&entry.y, &p.z), p.y);
        };
        let base = derive_table(c, |i, j, p| {
            let row = Engine::<C, L>::window(i);
            validate(&row[j], &p);
            for sign in 0..2 {
                let (x, y) = gather_affine(
                    row,
                    Digit {
                        index: j as u64,
                        neg: mask_from_bit(sign),
                    },
                );
                validate(&Entry { x, y }, &if sign == 0 { p } else { c.negate(&p) });
            }
        });
        validate(&C::TOP, &base);
    }
}

#[test]
fn signed_ladders_against_unsigned_oracle() {
    for_each_engine!(check);
    fn check<C: CurveParams<L>, const L: usize>(id: CurveId, c: &Engine<C, L>) {
        let g = c.generator();
        let max = Uint::from_limbs([u64::MAX; L]);
        let rem = max.wrapping_sub(&C::N);
        let mut seed = straumr_test_support::random::Stream::seeded(0x384);
        let mut inputs = alloc::vec::Vec::new();
        for k in [
            Uint::ZERO,
            C::N,
            max,
            rem,
            rem.shr1(),
            max.wrapping_sub(&rem.shr1()),
        ] {
            inputs.extend([k, k.wrapping_sub(&Uint::ONE), k.wrapping_add(&Uint::ONE)]);
        }
        for byte in [0x55, 0xaa, 0x80, 0x01] {
            inputs.push(Uint::from_limbs([u64::from_le_bytes([byte; 8]); L]));
        }
        for _ in 0..64 {
            inputs.push(Uint::from_limbs(core::array::from_fn(|_| seed.word())));
        }
        // A = B*q1 with q1 odd. Doubling needs A-d0 = n, so
        // d0 = -(n mod B), k' = n + 2*d0, and floor(n/B) odd.
        // This occurs at B=16 on P-256, both widths on P-384,
        // neither on P-521. All cancel for the representative n.
        for b in [16, 1 << C::WIDTH] {
            let d = C::N.as_limbs()[0] % b;
            inputs.push(C::N.wrapping_sub(&Uint::from_u64(2 * d)));
        }
        for k in inputs {
            let bits = Multiplier::bits(&k);
            let want = c.to_affine(&c.reference_mul(bits, &g));
            for got in [c.mul_generator(bits), c.scalar_mul(bits, &g)] {
                if got.z.is_zero().declassify() {
                    assert_eq!(got.x, Field::ZERO);
                    assert_ne!(got.y, Field::ZERO);
                }
                assert_eq!(c.to_affine(&got), want, "{id:?} {k:x?}");
            }
        }
    }
}

#[test]
fn mixed_add_exceptional_inputs() {
    for_each_engine!(check);
    fn check<C: CurveParams<L>, const L: usize>(_: CurveId, c: &Engine<C, L>) {
        for i in 0..C::N_BITS.div_ceil(C::WIDTH) {
            let row = Engine::<C, L>::window(i);
            let lift = |e: &Entry<C, L>| super::Point {
                x: e.x,
                y: e.y,
                z: C::ONE_MONT,
            };
            let q = lift(&row[0]);
            for p in [c.identity(), q, c.negate(&q), lift(&row[1])] {
                let l = c.to_mont(&Uint::from_u64(i as u64 + 2));
                let p = super::Point {
                    x: c.mul(&p.x, &l),
                    y: c.mul(&p.y, &l),
                    z: c.mul(&p.z, &l),
                };
                let got = c.add_complete(&p, &q.x, &q.y, None);
                assert_eq!(c.to_affine(&got), c.to_affine(&c.add_general(&p, &q)));
            }
        }
    }
}

/// Test the second candidate directly, including its strict upper
/// bound. An arbitrary projective ratio suffices to isolate the predicate.
#[test]
fn second_x_candidate() {
    for_each_engine!(check);
    fn check<C: CurveParams<L>, const L: usize>(_: CurveId, c: &Engine<C, L>) {
        let z = c.to_mont(&Uint::from_u64(7));
        let limit = C::P.wrapping_sub(&C::N);
        let r = limit.wrapping_sub(&Uint::ONE);
        let mut point = super::Jacobian {
            x: c.mul(&c.to_mont(&C::P.wrapping_sub(&Uint::ONE)), &c.sqr(&z)),
            y: C::ONE_MONT,
            z,
        };
        assert!(c.affine_x_eq_mod_n(&point, &crate::ec::values::Order::reduced(r)));
        point.x = Field::ZERO;
        assert!(!c.affine_x_eq_mod_n(&point, &crate::ec::values::Order::reduced(limit)));
        point.z = Field::ZERO;
        assert!(!c.affine_x_eq_mod_n(&point, &crate::ec::values::Order::reduced(Uint::ONE)));
    }
}

#[test]
fn every_scalar_bit_crosses_the_right_windows() {
    for_each_engine!(check);
    fn check<C: CurveParams<L>, const L: usize>(_: CurveId, _: &Engine<C, L>) {
        for pos in 0..C::N_BITS {
            let mut limbs = [0; L];
            limbs[pos / 64] = 1 << (pos % 64);
            let k = OddScalar {
                k: Uint::from_limbs(limbs),
                negate_result: mask_from_bit(0),
            };
            for w in [4, C::WIDTH] {
                for i in 0..=C::N_BITS.div_ceil(w) {
                    let expected = if i == pos / w { 1 << (pos % w) } else { 0 };
                    assert_eq!(k.bits(i * w, w), expected);
                }
            }
        }
    }
}
