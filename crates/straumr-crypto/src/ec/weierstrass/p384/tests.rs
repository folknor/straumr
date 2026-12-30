type Integer = crate::bignum::Uint<6>;
use super::*;
use crate::ct::ConstantTimeLess;
use crate::ec::curves::P384_ENGINE as F;

const MAX: Integer = Integer::from_limbs([u64::MAX; 6]);

fn check_valid(p: &Point<P384Params, 6>) {
    if p.z == Fe::ZERO {
        assert_eq!(p.x, Fe::ZERO);
        assert_ne!(p.y, Fe::ZERO);
    } else {
        let (x, y) = F.to_affine(p).unwrap();
        assert!(F.is_on_curve(&x, &y));
    }
}

#[test]
fn matches_general_ladder() {
    let check = |k: Integer| {
        let actual = F.mul_generator(Multiplier::bits(&k));
        check_valid(&actual);
        let expected = F.scalar_mul(Multiplier::bits(&k), &F.generator());
        assert_eq!(F.to_affine(&actual), F.to_affine(&expected), "{k:x?}");
    };
    let n = P384Params::N;
    let rem = MAX.wrapping_sub(&n);
    for k in [
        Integer::ZERO,
        n,
        MAX,
        rem,
        rem.shr1(),
        MAX.wrapping_sub(&rem.shr1()),
    ] {
        check(k);
        check(k.wrapping_sub(&Integer::ONE));
        check(k.wrapping_add(&Integer::ONE));
    }
    for byte in [0x55, 0xaa, 0x80, 0x01] {
        check(Integer::from_le_bytes(&[byte; 48]));
    }
    let mut seed = straumr_test_support::random::Stream::seeded(0x384);
    for _ in 0..64 {
        check(Integer::from_limbs(core::array::from_fn(|_| seed.word())));
    }
}

#[test]
fn before_correction() {
    // Before adding C the sum is [2k - MAX]H. Exercise all exceptional
    // relationships to C, including cancellation *inside* the comb.
    let n = P384Params::N;
    let rem = MAX.wrapping_sub(&n);
    let c = CORRECTION.projective();
    for (k, expected) in [
        (Integer::ZERO, F.negate(&c)),
        (n, F.negate(&c)),
        (MAX, c),
        (rem, c),
        (rem.shr1(), F.identity()),
        (MAX.wrapping_sub(&rem.shr1()), F.identity()),
    ] {
        let got = F.comb(Multiplier::bits(&k));
        check_valid(&got);
        assert_eq!(F.to_affine(&got), F.to_affine(&expected));
    }
}

#[test]
fn all_scalar_bits() {
    for i in 0..384 {
        let mut bytes = [0; 48];
        bytes[i / 8] = 1 << (i % 8);
        let scalar = Integer::from_le_bytes(&bytes);
        for pos in 0..64 {
            let expected = if pos == i % 64 { 1 << (i / 64) } else { 0 };
            assert_eq!(digit(&Multiplier::bits(&scalar), pos), expected);
        }
    }
}

#[test]
fn complete_mixed_addition() {
    let mut seed = straumr_test_support::random::Stream::seeded(384);
    for row in &ROWS {
        let q = &row[0];
        let affine = q.projective();
        for p in [F.identity(), affine, F.negate(&affine), row[1].projective()] {
            let l = F.to_mont(&Integer::from_u64(seed.word()));
            let p = Point {
                x: F.mul(&p.x, &l),
                y: F.mul(&p.y, &l),
                z: F.mul(&p.z, &l),
            };
            let got = F.add_mixed(&p, q);
            check_valid(&got);
            assert_eq!(F.to_affine(&got), F.to_affine(&F.add_general(&p, &affine)));
        }
    }
}

// Compute a row from the six powers of the input point, using the general
// group law independently of the production comb and its addition formula.
fn teeth(base: Point<P384Params, 6>, row: usize) -> [Point<P384Params, 6>; 6] {
    let mut p = base;
    for _ in 0..8 * row {
        p = F.add_general(&p, &p);
    }
    core::array::from_fn(|j| {
        if j != 0 {
            for _ in 0..64 {
                p = F.add_general(&p, &p);
            }
        }
        p
    })
}

fn signed_sum(points: &[Point<P384Params, 6>; 6], bits: usize) -> Point<P384Params, 6> {
    let mut sum = F.identity();
    for (j, p) in points.iter().enumerate() {
        let term = if bits & (1 << j) != 0 {
            *p
        } else {
            F.negate(p)
        };
        sum = F.add_general(&sum, &term);
    }
    sum
}

#[test]
fn table_and_every_signed_gather() {
    let validate = |q: &Affine| {
        assert!(q.x.raw().ct_lt(&P384Params::P).declassify());
        assert!(q.y.raw().ct_lt(&P384Params::P).declassify());
        assert_eq!(F.mul(&q.y, &q.y), F.rhs_mont(&q.x));
    };
    validate(&CORRECTION);
    assert_eq!(
        F.to_affine(&F.double(&CORRECTION.projective())),
        F.to_affine(&F.scalar_mul(Multiplier::bits(&MAX), &F.generator()))
    );
    for (r, row) in ROWS.iter().enumerate() {
        let points = teeth(F.generator(), r);
        for entry in row {
            validate(entry);
        }
        for bits in 0..64 {
            let selected = F.gather(row, bits);
            let expected = signed_sum(&points, bits);
            if bits >= 32 {
                assert_eq!(selected.x, row[bits - 32].x);
                assert_eq!(selected.y, row[bits - 32].y);
            }
            // Doubling cancels the factor of 1/2 in the table.
            let twice = F.double(&selected.projective());
            assert_ne!(expected.z, Fe::ZERO);
            assert_ne!(twice.z, Fe::ZERO);
            for (a, b) in [(twice.x, expected.x), (twice.y, expected.y)] {
                assert_eq!(
                    F.mul(&a, &expected.z),
                    F.mul(&b, &twice.z),
                    "row {r}, digit {bits}"
                );
            }
        }
    }
}

/// Recreate table.rs with `brokkr test -p straumr-crypto generate_p384_table`
/// and format the printed Rust with `brokkr fmt`.
#[test]
#[ignore = "prints the precomputed constants"]
#[allow(
    clippy::print_stdout,
    reason = "the generated Rust source is the output"
)]
fn generate_p384_table() {
    let print_point = |p: Point<P384Params, 6>| {
        let (x, y) = F.to_affine(&p).unwrap();
        println!(
            "Affine {{ x: Fe::from_limbs({:#018x?}), y: Fe::from_limbs({:#018x?}) }}",
            F.to_mont(&x).as_limbs(),
            F.to_mont(&y).as_limbs()
        );
    };
    let h = F.scalar_mul(
        Multiplier::bits(&P384Params::N.shr1().wrapping_add(&Integer::ONE)),
        &F.generator(),
    );
    println!("use super::{{Affine, Fe}};\npub(super) static CORRECTION: Affine = ");
    print_point(F.scalar_mul(Multiplier::bits(&MAX), &h));
    println!(";\npub(super) static ROWS: [[Affine; 32]; 8] = [");
    for row in 0..8 {
        println!("[");
        // Build the integer coefficient directly, independently of the
        // test's signed sums of points. Bit 5 makes it strictly positive.
        let weights = |bits: u64| {
            Integer::from_limbs(core::array::from_fn(|j| ((bits >> j) & 1) << (8 * row)))
        };
        for d in 32..64 {
            let coefficient = weights(d).wrapping_sub(&weights(!d));
            print_point(F.scalar_mul(Multiplier::bits(&coefficient), &h));
            println!(",");
        }
        println!("],");
    }
    println!("];");
}
