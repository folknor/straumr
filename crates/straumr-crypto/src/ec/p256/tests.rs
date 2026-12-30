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
    let n = P256::order();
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
    assert_eq!(gx, fe_from_hex(GX_HEX));
    assert_eq!(gy, fe_from_hex(GY_HEX));
    assert!(curve.is_on_curve(&gx, &gy));
}

/// Re-derives every entry of the embedded fixed-base table from the
/// group law and cross-checks the constants, so `P256_GEN_TABLE` is
/// verified on every test run rather than trusted. The check is
/// inversion-free: the stored affine `(x, y)` matches the computed
/// projective `(X : Y : Z)` iff `x·Z == X` and `y·Z == Y`.
#[test]
fn gen_table_matches_computed() {
    let curve = P256::new();
    let check = |entry: &AffineEntry, acc: &Point| {
        assert!(
            !bool::from(acc.z.is_zero()),
            "table entry must not be the identity"
        );
        let ex = entry.x;
        let ey = entry.y;
        assert_eq!(curve.mul(&ex, &acc.z), acc.x, "x mismatch");
        assert_eq!(curve.mul(&ey, &acc.z), acc.y, "y mismatch");
    };
    // base = [B^i]G; entry j of window i is [(2j + 1)·B^i]G.
    let mut base = curve.generator();
    for window in &P256_GEN_TABLE {
        let two_base = curve.double(&base);
        let mut acc = base;
        for (j, entry) in window.iter().enumerate() {
            if j > 0 {
                acc = curve.point_add(&acc, &two_base);
            }
            check(entry, &acc);
        }
        for _ in 0..COMB_W {
            base = curve.double(&base);
        }
    }
    // After every window, base = [B^W]G, the comb's starting point.
    check(&P256_GEN_TOP, &base);
}

/// Differential test: the fixed-base comb agrees with the generic
/// windowed ladder for edge scalars (0, 1, 2, n−1, n, n+1, 2²⁵⁵-ish,
/// all-ones) and a batch of random ones.
#[test]
fn mul_generator_matches_generic_scalar_mul() {
    let curve = P256::new();
    let g = curve.generator();
    let n = P256::order();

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
    let n = P256::order();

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

/// Regenerates the fixed-base table source (`src/ec/p256_gtable.rs`) for
/// the current [`COMB_W`]. Run with:
/// `brokkr test -p straumr-crypto gen_p256_gen_table -- --ignored --nocapture`
/// Paste the emitted `static`s between the header comment and EOF, then
/// run `brokkr fmt`. The non-ignored `gen_table_matches_computed` test keeps the
/// pasted constants honest on every test run.
#[test]
#[ignore = "table generator; emits Rust source on stdout"]
#[allow(
    clippy::print_stdout,
    reason = "the generated Rust source is the output"
)]
fn gen_p256_gen_table() {
    use std::{print, println};
    let curve = P256::new();
    // base = [B^i]G for the current window i.
    let mut base = curve.generator();
    let emit = |indent: &str, point: &Point| {
        let (x, y) = curve
            .to_affine(point)
            .expect("table entry is never identity");
        print!("{indent}AffineEntry::from_limbs([");
        for l in field::to_mont(&x).as_limbs() {
            print!("0x{l:016x}, ");
        }
        for l in field::to_mont(&y).as_limbs() {
            print!("0x{l:016x}, ");
        }
        println!("]),");
    };
    println!("pub(crate) static P256_GEN_TABLE: [[AffineEntry; COMB_ENTRIES]; COMB_WINDOWS] = [");
    for _ in 0..COMB_WINDOWS {
        println!("    [");
        let two_base = curve.double(&base);
        let mut acc = base;
        for j in 0..COMB_ENTRIES {
            if j > 0 {
                acc = curve.point_add(&acc, &two_base);
            }
            emit("        ", &acc);
        }
        println!("    ],");
        for _ in 0..COMB_W {
            base = curve.double(&base);
        }
    }
    println!("];");
    println!();
    println!("/// `[B^W]G` (`B = 2^COMB_W`, `W = COMB_WINDOWS`), the comb's starting point.");
    print!("pub(crate) static P256_GEN_TOP: AffineEntry = ");
    emit("", &base);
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
    let n = P256::order();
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
    let n = P256::order();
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
    let n = P256::order();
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
    let n = P256::order();
    let fq = P256::order_modulus();
    let mut rng = crate::test_util::drbg(b"p256-odd-recoding-w", b"nonce");
    let mut scalars = recoding_edge_scalars().to_vec();
    for _ in 0..32 {
        scalars.push(random_fe(&mut rng));
    }
    for w in 2..=8usize {
        let windows = 256usize.div_ceil(w);
        let base = Integer::from_u64(1 << w);
        for k in &scalars {
            let odd = OddScalar::new(Multiplier::bits(k));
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
    let n = P256::order();
    let mut rng = crate::test_util::drbg(b"p256-odd-recoding", b"nonce");
    let check = |k: &Integer| {
        let odd = OddScalar::new(Multiplier::bits(k));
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
    let n = P256::order();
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
