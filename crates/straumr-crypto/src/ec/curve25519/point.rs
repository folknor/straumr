//! The fixed-base comb on edwards25519, behind X25519's public keys.
//!
//! X25519 multiplies its base point on the birationally equivalent twisted
//! Edwards curve `−x² + y² = 1 + d·x²·y²`, where a precomputed signed radix-16
//! table of affine Niels points (`super::base_table`) needs no doublings.
//! Points are in extended coordinates `(X:Y:Z:T)` and are added by the complete
//! Hisil-Wong-Carter-Dawson 2008 formula. Nothing here takes a point from a
//! peer: the shared secret is computed by the Montgomery ladder.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use super::base_table::{ED25519_BASE_2_256, ED25519_BASE_TABLE};
use super::field::{Fe, eq_mask, mask_from_bit};
use crate::zeroize::Zeroize;

/// Both combs need the magnitude and the same opaque sign mask.
#[inline]
pub(super) fn signed_digit(d: i8) -> (u64, u64) {
    let neg = mask_from_bit(u64::from(d.cast_unsigned() >> 7));
    let mask = neg as u8;
    (
        u64::from((d.cast_unsigned() ^ mask).wrapping_sub(mask)),
        neg,
    )
}

/// A curve point in extended homogeneous coordinates `(X:Y:Z:T)`.
#[derive(Clone, Copy)]
pub(crate) struct Point {
    pub(crate) x: Fe,
    pub(crate) y: Fe,
    pub(crate) z: Fe,
    pub(crate) t: Fe,
}

impl Point {
    /// The neutral element `(0:1:1:0)`.
    const IDENTITY: Point = Point {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// Mixed addition `self + n` with an affine Niels point (add-2008-hwcd-3
    /// with `Z₂ = 1` and the Niels values precomputed): 7 multiplications.
    /// Complete for `a = −1`, since `d` is a non-square on edwards25519, so
    /// adding the identity `(1, 1, 0)` is a uniform no-op.
    ///
    /// The sums and differences skip the carry pass (see [`Fe::add_lazy`]):
    /// `2·Z` has limbs `< 2^52 + 2^14` and the others stay below `2^54`. They
    /// only feed multiplications, whose outputs are reduced.
    #[inline]
    fn add_niels(&self, n: &Niels) -> Point {
        let pp = self.y.add_lazy(&self.x).mul(&n.ypx);
        let mm = self.y.sub_lazy(&self.x).mul(&n.ymx);
        let tt = self.t.mul(&n.t2d);
        let zz2 = self.z.add_lazy(&self.z);
        let e = pp.sub_lazy(&mm);
        let h = pp.add_lazy(&mm);
        let g = zz2.add_lazy(&tt);
        let f = zz2.sub_lazy(&tt);
        Point {
            x: e.mul(&f),
            y: h.mul(&g),
            z: g.mul(&f),
            t: e.mul(&h),
        }
    }
}

/// An affine point in **Niels** form `(y + x, y − x, 2·d·x·y)`: exactly the
/// three values the mixed addition [`Point::add_niels`] multiplies by, so a
/// precomputed point costs no conversion. The identity is `(1, 1, 0)`, and
/// negation swaps the first two values and negates the third.
#[derive(Clone, Copy)]
pub(crate) struct Niels {
    ypx: Fe,
    ymx: Fe,
    t2d: Fe,
}

impl Niels {
    /// The neutral element `(1, 1, 0)`.
    const IDENTITY: Niels = Niels {
        ypx: Fe::ONE,
        ymx: Fe::ONE,
        t2d: Fe::ZERO,
    };

    /// Loads a stored table entry (`(y+x)‖(y−x)‖(2·d·t)`, 5 little-endian
    /// 51-bit limbs each, canonical residues).
    #[inline(always)]
    fn from_entry(e: &[u64; 15]) -> Niels {
        Niels {
            ypx: Fe([e[0], e[1], e[2], e[3], e[4]]),
            ymx: Fe([e[5], e[6], e[7], e[8], e[9]]),
            t2d: Fe([e[10], e[11], e[12], e[13], e[14]]),
        }
    }

    /// `a` when `mask` is all-ones, `b` when it is zero (same mask contract
    /// as [`Fe::select`]).
    #[inline(always)]
    fn select(a: &Niels, b: &Niels, mask: u64) -> Niels {
        Niels {
            ypx: Fe::select(&a.ypx, &b.ypx, mask),
            ymx: Fe::select(&a.ymx, &b.ymx, mask),
            t2d: Fe::select(&a.t2d, &b.t2d, mask),
        }
    }

    /// Constant-time gather of the entry with magnitude `|d|` from one
    /// table window, negated when `d < 0`; `d = 0` yields the identity.
    /// Scans all 8 entries with one barriered equality mask each (no
    /// secret-indexed memory access), then applies the sign with one
    /// barriered mask (swap `y+x`/`y−x`, negate `2dt`).
    #[inline]
    fn gather(window: &[[u64; 15]; 8], d: i8) -> Niels {
        let (mag, neg) = signed_digit(d);
        let mut sel = Niels::IDENTITY;
        for (j, entry) in window.iter().enumerate() {
            let cand = Niels::from_entry(entry);
            sel = Niels::select(&cand, &sel, eq_mask(j as u64 + 1, mag));
        }
        Fe::cswap(&mut sel.ypx, &mut sel.ymx, neg);
        sel.t2d = Fe::select(&sel.t2d.neg(), &sel.t2d, neg);
        sel
    }
}

/// Recodes a 256-bit little-endian scalar into 65 signed radix-16 digits:
/// `d[0..64] ∈ [−8, 8)` and a carry digit `d[64] ∈ {0, 1}`, with
/// `scalar = Σ d[i]·16^i` exactly (no reduction, no assumption on the top
/// bit). Constant time: a fixed carry chain of plain arithmetic, no
/// comparisons. The digits are secret; callers wipe them.
fn radix16_signed(scalar: &[u8; 32]) -> [i8; 65] {
    let mut d = [0i8; 65];
    for (i, &b) in scalar.iter().enumerate() {
        d[2 * i] = (b & 15) as i8;
        d[2 * i + 1] = (b >> 4) as i8;
    }
    let mut carry = 0i8;
    for digit in d.iter_mut().take(64) {
        // v ∈ [0, 16]; carry out iff v ≥ 8; the digit becomes v − 16·carry.
        let v = *digit + carry;
        carry = (v + 8) >> 4;
        *digit = v - (carry << 4);
    }
    d[64] = carry;
    d
}

/// Constant-time fixed-base multiplication `[scalar]·B` via the
/// precomputed signed radix-16 table [`ED25519_BASE_TABLE`]:
/// `[k]B = Σᵢ [dᵢ · 16^i]B + [d₆₄ · 2^256]B` over the signed digits
/// `dᵢ ∈ [−8, 8)` of the little-endian scalar ([`radix16_signed`]), so
/// there are **no doublings** - 65 unconditional mixed additions, each
/// operand fetched by [`Niels::gather`] (a masked scan of the window's 8
/// stored points plus a masked negation; no secret-indexed memory
/// access). A zero digit adds the identity, a uniform no-op under the
/// complete formulas, so the schedule depends only on the (public)
/// scalar width. Any 256-bit scalar is consumed exactly (the recoding
/// carry is the 65th digit). The scalar bytes are treated as secret.
pub(crate) fn mul_base(scalar: &crate::ec::x25519::ClampedScalar) -> Point {
    mul_base_bytes(scalar.bytes())
}

// The arithmetic oracle also exercises full-width inputs, including a carry digit.
fn mul_base_bytes(scalar: &[u8; 32]) -> Point {
    let mut digits = radix16_signed(scalar);
    #[cfg(target_arch = "x86_64")]
    if let Some(isa) = super::backend() {
        let out = super::ifma::mul_base(isa, &digits);
        digits.zeroize();
        return out;
    }
    let out = mul_base_portable(&digits);
    digits.zeroize();
    out
}

/// The portable body of the comb [`mul_base`], from the recoded
/// (secret) digits; the caller wipes them.
fn mul_base_portable(digits: &[i8; 65]) -> Point {
    let mut acc = Point::IDENTITY;
    for (window, &d) in ED25519_BASE_TABLE.iter().zip(digits.iter()) {
        acc = acc.add_niels(&Niels::gather(window, d));
    }
    // The carry digit selects [2^256]B or the identity.
    let top = Niels::select(
        &Niels::from_entry(&ED25519_BASE_2_256),
        &Niels::IDENTITY,
        mask_from_bit(digits[64] as u64),
    );
    acc.add_niels(&top)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::Uint;
    use crate::ct::ConstantTimeEq;

    /// The base point `B` (`y = 4/5`, even `x`), with `t = x·y`. Checked
    /// against the curve equation by `base_point_is_on_the_curve`.
    const BASE: Point = Point {
        x: Fe([
            0x62d608f25d51a,
            0x412a4b4f6592a,
            0x75b7171a4b31d,
            0x1ff60527118fe,
            0x216936d3cd6e5,
        ]),
        y: Fe([
            0x6666666666658,
            0x4cccccccccccc,
            0x1999999999999,
            0x3333333333333,
            0x6666666666666,
        ]),
        z: Fe::ONE,
        t: Fe([
            0x68ab3a5b7dda3,
            0x00eea2a5eadbb,
            0x2af8df483c27e,
            0x332b375274732,
            0x67875f0fd78b7,
        ]),
    };

    /// The addition formula with every sum and difference fully reduced and
    /// nothing precomputed: an oracle for the comb and its tables.
    fn ref_add(p: &Point, q: &Point) -> Point {
        let a = p.y.sub(&p.x).mul(&q.y.sub(&q.x));
        let b = p.y.add(&p.x).mul(&q.y.add(&q.x));
        let c = p.t.mul(&Fe::D2).mul(&q.t);
        let d = p.z.add(&p.z).mul(&q.z);
        let (e, f, g, h) = (b.sub(&a), d.sub(&c), d.add(&c), b.add(&a));
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    /// The doubling (dbl-2008-hwcd), fully reduced likewise.
    fn ref_double(p: &Point) -> Point {
        let a = p.x.sq();
        let b = p.y.sq();
        let zz = p.z.sq();
        let c = zz.add(&zz);
        let d = a.neg();
        let e = p.x.add(&p.y).sq().sub(&a).sub(&b);
        let (g, h) = (d.add(&b), d.sub(&b));
        let f = g.sub(&c);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    /// `[s]B` by binary double-and-add over all 256 bits.
    fn ref_mul_base(s: &[u8; 32]) -> Point {
        let mut acc = Point::IDENTITY;
        for i in (0..256).rev() {
            acc = ref_double(&acc);
            if (s[i / 8] >> (i % 8)) & 1 == 1 {
                acc = ref_add(&acc, &BASE);
            }
        }
        acc
    }

    /// `got` is the same point as `want`, keeps the invariant `T·Z = X·Y`, and
    /// has reduced limbs.
    fn assert_same(got: &Point, want: &Point, what: &str) {
        let equal = |a: Fe, b: Fe| bool::from(a.ct_eq(&b));
        for c in [got.x, got.y, got.z, got.t] {
            assert!(
                c.0.iter().all(|&l| l < (1u64 << 51) + (1u64 << 13)),
                "{what}: unreduced limb"
            );
        }
        assert!(!equal(got.z, Fe::ZERO), "{what}: Z is zero");
        assert!(equal(got.x.mul(&want.z), want.x.mul(&got.z)), "{what}: x");
        assert!(equal(got.y.mul(&want.z), want.y.mul(&got.z)), "{what}: y");
        assert!(equal(got.t.mul(&got.z), got.x.mul(&got.y)), "{what}: T");
    }

    /// The scalars both comb tests run over: the extremes, the group order and
    /// its neighbours, every digit at the ends of its range, and random ones.
    fn scalars(seed: &[u8]) -> [[u8; 32]; 64] {
        use crate::rng::RngCore;
        let order = Uint::<4>::from_be_hex_const(
            "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
        );
        let mut out = [[0u8; 32]; 64];
        out[1][0] = 1;
        out[2][0] = 2;
        order.write_le_bytes(&mut out[3]);
        order.wrapping_sub(&Uint::ONE).write_le_bytes(&mut out[4]);
        order.wrapping_add(&Uint::ONE).write_le_bytes(&mut out[5]);
        out[6][31] = 0x80;
        out[7] = [0xff; 32];
        out[8] = [0x88; 32]; // every digit −8 or −7
        out[9] = [0x77; 32]; // every digit 7
        let mut rng = crate::test_util::drbg(seed, b"nonce");
        for s in &mut out[10..] {
            rng.try_fill_bytes(s).unwrap();
        }
        out
    }

    /// `B` has `y = 4/5`, an even `x` and satisfies the curve equation, which
    /// together leave no other point.
    #[test]
    fn base_point_is_on_the_curve() {
        let equal = |a: Fe, b: Fe| bool::from(a.ct_eq(&b));
        assert!(equal(BASE.y.mul(&Fe::from_u64(5)), Fe::from_u64(4)), "y");
        assert_eq!(BASE.x.to_bytes()[0] & 1, 0, "x is even");
        assert!(equal(BASE.x.mul(&BASE.y), BASE.t), "t");
        // −x² + y² = 1 + d·x²·y², doubled so that it reads `2d`.
        let (xx, yy) = (BASE.x.sq(), BASE.y.sq());
        let left = yy.sub(&xx);
        let right = Fe::from_u64(2).add(&Fe::D2.mul(&xx.mul(&yy)));
        assert!(equal(left.add(&left), right), "curve equation");
    }

    /// Re-derives every entry of the embedded tables from the group law, so
    /// they are verified on every test run rather than trusted. The check is
    /// inversion-free: the stored Niels values match the computed extended
    /// `(X : Y : Z : T)` iff `(y+x)·Z = Y + X`, `(y−x)·Z = Y − X` and
    /// `(2dt)·Z² = 2d·X·Y`. Every stored value must also be canonical.
    #[test]
    fn base_table_matches_computed() {
        let equal = |a: Fe, b: Fe| bool::from(a.ct_eq(&b));
        let check = |entry: &[u64; 15], acc: &Point| {
            let n = Niels::from_entry(entry);
            assert!(equal(n.ypx.mul(&acc.z), acc.y.add(&acc.x)), "y+x");
            assert!(equal(n.ymx.mul(&acc.z), acc.y.sub(&acc.x)), "y−x");
            assert!(
                equal(n.t2d.mul(&acc.z.sq()), Fe::D2.mul(&acc.x.mul(&acc.y))),
                "2dt"
            );
            for v in [n.ypx, n.ymx, n.t2d] {
                assert_eq!(Fe::from_bytes(&v.to_bytes()).0, v.0, "non-canonical entry");
            }
        };
        let mut base = BASE;
        for window in &ED25519_BASE_TABLE {
            let mut acc = base;
            for (j, entry) in window.iter().enumerate() {
                if j > 0 {
                    acc = ref_add(&acc, &base);
                }
                check(entry, &acc);
            }
            for _ in 0..4 {
                base = ref_double(&base);
            }
        }
        // After 64 windows `base` is [16^64]B = [2^256]B.
        check(&ED25519_BASE_2_256, &base);
    }

    /// The signed recoding reproduces every scalar exactly, with digits in
    /// `[−8, 8)` and the carry digit in `{0, 1}` - on the edge scalars and
    /// random ones.
    #[test]
    fn radix16_signed_round_trips() {
        use crate::rng::RngCore;
        let check = |s: &[u8; 32]| {
            let d = radix16_signed(s);
            assert!(d[..64].iter().all(|&x| (-8..8).contains(&x)));
            assert!(d[64] == 0 || d[64] == 1);
            // Σ d[i]·16^i as a 264-bit little-endian integer, built from the
            // top digit down (Horner), must equal the scalar.
            let mut acc = Uint::<5>::ZERO;
            for &x in d.iter().rev() {
                // acc = acc·16 + x (x may be negative: add 16 then subtract).
                let sixteen = Uint::<5>::from_u64(16);
                let (lo, _) = acc.mul_wide(&sixteen);
                acc = lo;
                if x >= 0 {
                    acc = acc.wrapping_add(&Uint::<5>::from_u64(x as u64));
                } else {
                    acc = acc.wrapping_sub(&Uint::<5>::from_u64((-x) as u64));
                }
            }
            let mut want = [0u8; 40];
            want[..32].copy_from_slice(s);
            assert_eq!(acc, Uint::<5>::from_le_bytes(&want), "recoding of {s:02x?}");
        };
        check(&[0u8; 32]);
        check(&[0xffu8; 32]);
        check(&[0x80u8; 32]);
        check(&[0x88u8; 32]);
        check(&[0x78u8; 32]);
        let mut rng = crate::test_util::drbg(b"radix16-signed", b"nonce");
        for _ in 0..200 {
            let mut s = [0u8; 32];
            rng.try_fill_bytes(&mut s).unwrap();
            check(&s);
        }
    }

    /// The comb, through whichever backend this machine picks and through the
    /// portable one, against double-and-add with the reference formulas.
    #[test]
    fn mul_base_matches_reference() {
        for s in &scalars(b"edwards25519-comb-reference") {
            let want = ref_mul_base(s);
            assert_same(&mul_base_bytes(s), &want, "dispatched");
            assert_same(&mul_base_portable(&radix16_signed(s)), &want, "portable");
        }
    }

    /// The AVX-512 IFMA comb against the portable one.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ifma_mul_base_matches_portable() {
        let isa = crate::cpu::Avx512IfmaVl::get();
        crate::cpu::report_kernel(
            "edwards25519",
            &"avx512-ifma comb vs portable",
            isa.is_some(),
        );
        let Some(isa) = isa else { return };
        for s in &scalars(b"edwards25519-comb-ifma") {
            let digits = radix16_signed(s);
            assert_same(
                &super::super::ifma::mul_base(isa, &digits),
                &mul_base_portable(&digits),
                "ifma",
            );
        }
    }

    /// Regenerates the fixed-base table source
    /// (`src/ec/curve25519/base_table.rs`). Run with:
    /// `brokkr test -p straumr-crypto gen_ed25519_base_table -- --ignored --nocapture`,
    /// paste the emitted `static`s between the file's header comment and
    /// EOF, and run `brokkr fmt`. The non-ignored `base_table_matches_computed`
    /// test keeps the pasted constants honest on every test run.
    #[test]
    #[ignore = "table generator; emits Rust source on stdout"]
    #[allow(
        clippy::print_stdout,
        reason = "the generated Rust source is the output"
    )]
    fn gen_ed25519_base_table() {
        use std::{print, println};
        // Affine Niels (y+x, y−x, 2d·x·y) as canonical plain residues,
        // printed as 51-bit limbs (fully reduced via the to/from bytes
        // round-trip).
        let niels = |p: &Point| -> [u64; 15] {
            let zinv = p.z.invert();
            let x = Fe::from_bytes(&p.x.mul(&zinv).to_bytes());
            let y = Fe::from_bytes(&p.y.mul(&zinv).to_bytes());
            let ypx = Fe::from_bytes(&y.add(&x).to_bytes());
            let ymx = Fe::from_bytes(&y.sub(&x).to_bytes());
            let t2d = Fe::from_bytes(&x.mul(&y).mul(&Fe::D2).to_bytes());
            let mut out = [0u64; 15];
            out[..5].copy_from_slice(&ypx.0);
            out[5..10].copy_from_slice(&ymx.0);
            out[10..].copy_from_slice(&t2d.0);
            out
        };
        let print_entry = |e: &[u64; 15]| {
            print!("        [");
            for l in e {
                print!("0x{l:013x}, ");
            }
            println!("],");
        };
        // base = [16^i]B for the current window i.
        let mut base = BASE;
        println!("pub(crate) static ED25519_BASE_TABLE: [[[u64; 15]; 8]; 64] = [");
        for _ in 0..64 {
            println!("    [");
            let mut acc = base;
            for j in 1..=8u32 {
                if j > 1 {
                    acc = ref_add(&acc, &base);
                }
                print_entry(&niels(&acc));
            }
            println!("    ],");
            for _ in 0..4 {
                base = ref_double(&base);
            }
        }
        println!("];");
        println!();
        // base is now [16^64]B = [2^256]B.
        println!("pub(crate) static ED25519_BASE_2_256: [u64; 15] = [");
        print!("    ");
        for l in &niels(&base) {
            print!("0x{l:013x}, ");
        }
        println!();
        println!("];");
    }
}
