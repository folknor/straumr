use super::{Engine, Multiplier, Uint};
use crate::ct::ConstantTimeEq;
use crate::ec::curves::P256Params;
type P256 = Engine<P256Params, 4>;
type Integer = Uint<4>;
type Point = super::Point<P256Params, 4>;
fn opaque<T>(value: T) -> T {
    // opaque: keep repeated public arithmetic inside the measurement window.
    std::hint::black_box(value)
}

/// Fixed public operands for the arithmetic throughput instrument.
pub struct P256Work {
    curve: P256,
    first: Point,
    second: Point,
}

impl P256Work {
    /// Cross-check addition, doubling and the fixed-base path outside the window.
    pub fn checked() -> Option<Self> {
        let curve = P256::new();
        let first = curve.mul_generator(Multiplier::bits(&Integer::from_u64(7)));
        let second = curve.double(&first);
        let (x, y) = curve.to_affine(&curve.point_add(&first, &second))?;
        let (u, v) =
            curve.to_affine(&curve.mul_generator(Multiplier::bits(&Integer::from_u64(21))))?;
        if !x.ct_eq(&u).declassify()
            || !y.ct_eq(&v).declassify()
            || !curve
                .mul(&first.x, &first.x)
                .ct_eq(&curve.sqr(&first.x))
                .declassify()
        {
            return None;
        }
        Some(Self {
            curve,
            first,
            second,
        })
    }

    /// The barrier on the input prevents hoisting repeated public operations.
    pub fn multiply(&self) {
        opaque(self.curve.mul(opaque(&self.first.x), &self.second.y));
    }

    /// One field squaring.
    pub fn square(&self) {
        opaque(self.curve.sqr(opaque(&self.first.x)));
    }

    /// One complete projective point addition.
    pub fn add(&self) {
        opaque(self.curve.point_add(opaque(&self.first), &self.second));
    }

    /// One complete projective point doubling.
    pub fn double(&self) {
        opaque(self.curve.double(opaque(&self.first)));
    }
}

#[test]
fn public_arithmetic_operands_agree() {
    let work = P256Work::checked().unwrap();
    work.multiply();
    work.square();
    work.add();
    work.double();
}
