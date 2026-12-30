//! Fixed-base signed comb for P-384.
//!
//! Let H = [(n+1)/2]G, so 2H = G. At bit position i, represent bit b
//! by (2b - 1)·2^i H. The sum over all bits is [2k - (2^384 - 1)]H.
//! Adding CORRECTION = [2^384 - 1]H gives [k]G for every six-limb k.
//!
//! Each digit takes one bit per limb, at the same position. Row r stores
//! the signed sums of the six points [2^(64j + 8r)]H for j = 0..5, with
//! bit 5 set. Complementing the digit negates the sum. These points are
//! finite: the top weight exceeds the sum of all lower weights and the
//! sum of magnitudes is below n. All coordinates are already Montgomery.
//!
//! Eight passes reuse the same 24 KiB of rows. Doubling between passes
//! gives the selection in pass t the remaining weight 2^t.

use super::{CurveParams, Engine, Multiplier, Point};

use crate::ct::{Choice, ConditionallySelectable, ConstantTimeEq};
use crate::ec::curves::P384Params;
use crate::zeroize::{Zeroize, Zeroizing};
use table::{CORRECTION, ROWS};

mod table;
#[cfg(test)]
mod tests;

type Fe = super::Field<P384Params, 6>;

struct Affine {
    x: Fe,
    y: Fe,
}

impl Zeroize for Affine {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
    }
}

impl Affine {
    fn projective(&self) -> Point<P384Params, 6> {
        Point {
            x: self.x,
            y: self.y,
            z: P384Params::ONE_MONT,
        }
    }
}

fn digit(scalar: &Multiplier<'_, P384Params, 6>, pos: usize) -> usize {
    let mut d = 0;
    for (j, limb) in scalar.integer().as_limbs().iter().enumerate() {
        d |= ((limb >> pos) & 1) << j;
    }
    d as usize
}

impl Engine<P384Params, 6> {
    fn gather(&self, row: &[Affine; 32], d: usize) -> Affine {
        let negative = Choice::from_bit(((d >> 5) ^ 1) as u8);
        let index = (d ^ crate::ct::limb_mask(negative).word() as usize) & 31;
        let mut x = Zeroizing::new([0u64; 6]);
        let mut y = Zeroizing::new([0u64; 6]);
        for (j, q) in row.iter().enumerate() {
            let hit = crate::ct::limb_mask(j.ct_eq(&index));
            for i in 0..6 {
                x[i] |= q.x.as_limbs()[i] & hit.word();
                y[i] |= q.y.as_limbs()[i] & hit.word();
            }
        }
        let y = Zeroizing::new(Fe::from_limbs(*y));
        let neg_y = Zeroizing::new(self.sub(&Fe::ZERO, &y));
        Affine {
            x: Fe::from_limbs(*x),
            y: Fe::conditional_select(&neg_y, &y, negative),
        }
    }

    fn add_mixed(&self, p: &Point<P384Params, 6>, q: &Affine) -> Point<P384Params, 6> {
        self.add_complete(p, &q.x, &q.y, None)
    }

    fn comb(&self, scalar: Multiplier<'_, P384Params, 6>) -> Point<P384Params, 6> {
        let select =
            |r: usize, t: usize| Zeroizing::new(self.gather(&ROWS[r], digit(&scalar, 8 * r + t)));
        let mut acc = select(0, 7).projective();
        for t in (0..8).rev() {
            let first = if t == 7 {
                1
            } else {
                acc = self.double(&acc);
                0
            };
            for r in first..8 {
                acc = self.add_mixed(&acc, &select(r, t));
            }
        }
        acc
    }

    pub(in crate::ec) fn mul_base(
        &self,
        scalar: Multiplier<'_, P384Params, 6>,
    ) -> Point<P384Params, 6> {
        self.add_mixed(&Zeroizing::new(self.comb(scalar)), &CORRECTION)
    }
}
