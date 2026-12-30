//! Signed lazy butterflies and rounding, adapted from purecrypto's field
//! and reduce modules. Only a sum of Montgomery products can be inverted.
#![allow(
    clippy::cast_possible_truncation,
    reason = "low Montgomery words and masks, residues below Q and indices below 256"
)]

use super::{Params, Vec, Zeroize, Zeroizing};
use crate::ct::barrier::mask_from_bit;
pub(super) const N: usize = 256;
pub(super) const Q: i32 = 8_380_417;

pub(super) struct Poly(pub [i32; N]);
pub(super) struct Ntt(pub [i32; N]);
pub(super) struct Acc([i32; N]);

macro_rules! polynomial {
    ($t:ident) => {
        impl $t {
            pub(super) fn zero() -> Self {
                Self([0; N])
            }
        }
        impl Zeroize for $t {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }
    };
}
polynomial!(Poly);
polynomial!(Ntt);
polynomial!(Acc);

pub(super) fn vector<T: Zeroize>(count: usize, create: fn() -> T) -> Zeroizing<Vec<T>> {
    let mut v = Zeroizing::new(Vec::with_capacity(count));
    v.resize_with(count, create);
    v
}

// 1753^bitrev8(k) times R = 2^32, centered. Compute once at compile time.
static ZETA: [i32; N] = {
    let mut z = [0; N];
    let mut i = 0u8;
    loop {
        let mut x = (1i64 << 32) % Q as i64;
        let mut j = i;
        while j != 0 {
            x = x * 1753 % Q as i64;
            j -= 1;
        }
        z[i.reverse_bits() as usize] = if x > Q as i64 / 2 {
            x as i32 - Q
        } else {
            x as i32
        };
        if i == 255 {
            break;
        }
        i += 1;
    }
    z
};

// |ab| < q 2^31 gives |result| < q. Even two lazy forward transforms
// satisfy this since 81 q < 2^31. The low word is signed on purpose.
#[inline]
fn mont(a: i32, b: i32) -> i32 {
    let product = i64::from(a) * i64::from(b);
    let t = (product as i32).wrapping_mul(58_728_449);
    ((product - i64::from(t) * i64::from(Q)) >> 32) as i32
}

#[inline]
pub(super) fn mask(bit: bool) -> crate::ct::barrier::Mask {
    mask_from_bit(u64::from(bit))
}

// For |x| <= 8q an approximate division by 2^23 leaves |r| < q.
#[inline]
fn reduce(x: i32) -> i32 {
    x - ((x + (1 << 22)) >> 23) * Q
}

#[inline]
pub(super) fn canonical(x: i32) -> i32 {
    let r = reduce(x);
    r + (mask(r < 0).signed() & Q)
}

impl Ntt {
    // |input| < q. Each layer adds less than q to the bound.
    pub(super) fn transform(&mut self, input: &Poly) {
        self.0.copy_from_slice(&input.0);
        let mut k = 1;
        let mut len = N / 2;
        while len > 0 {
            for pair in self.0.chunks_exact_mut(2 * len) {
                let (lo, hi) = pair.split_at_mut(len);
                for (a, b) in lo.iter_mut().zip(hi) {
                    let t = mont(ZETA[k], *b);
                    *b = *a - t;
                    *a += t;
                }
                k += 1;
            }
            len /= 2;
        }
    }
}

impl Acc {
    // One row of at most seven products, with an optional eighth
    // subtraction for verification. Each product is scaled by R^-1.
    pub(super) fn add(&mut self, a: &Ntt, b: &Ntt) {
        for i in 0..N {
            self.0[i] += mont(a.0[i], b.0[i]);
        }
    }

    pub(super) fn invert(&mut self, out: &mut Poly) {
        for (x, input) in out.0.iter_mut().zip(&mut self.0) {
            *x = reduce(*input);
            *input = 0;
        }
        // The eight unreduced doublings stay below 256q < 2^31.
        let mut k = 255;
        let mut len = 1;
        while len < N {
            for pair in out.0.chunks_exact_mut(2 * len) {
                let (lo, hi) = pair.split_at_mut(len);
                for (a, b) in lo.iter_mut().zip(hi) {
                    let t = *a;
                    *a += *b;
                    *b = mont(-ZETA[k], t - *b);
                }
                k -= 1;
            }
            len *= 2;
        }
        // 41978 = R^2 / 256 mod q. Return centered coefficients.
        for x in &mut out.0 {
            let v = canonical(mont(41978, *x));
            *x = v - (mask(v > Q / 2).signed() & Q);
        }
    }
}

pub(super) fn power2round(r: i32) -> (i32, i32) {
    let high = (r + super::LOW_OFFSET - 1) >> super::ROUND_BITS;
    (high, r - (high << super::ROUND_BITS))
}

impl Params {
    // Inputs to rounding are always canonical. The two reciprocal
    // multipliers implement nearest division with ties rounded down.
    pub(super) fn high(self, r: i32) -> i32 {
        let x = (r + 127) >> 7;
        match self.gamma2 {
            super::Gamma2::Div32 => ((x * 1025 + (1 << 21)) >> 22) & 15,
            super::Gamma2::Div88 => {
                let h = (x * 11275 + (1 << 23)) >> 24;
                h & mask(h < 44).signed()
            }
        }
    }
    pub(super) fn decompose(self, r: i32) -> (i32, i32) {
        let hi = self.high(r);
        let lo = r - hi * 2 * self.gamma2.value();
        (hi, lo - (mask(lo > Q / 2).signed() & Q))
    }
    // Verification only. The hint, coefficient and result are public.
    pub(super) fn use_hint(self, r: i32, h: i32) -> i32 {
        let (hi, lo) = self.decompose(r);
        if h == 0 {
            return hi;
        }
        let modulus = (Q - 1) / (2 * self.gamma2.value());
        (hi + if lo > 0 { 1 } else { modulus - 1 }) % modulus
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn products() {
        assert_eq!([ZETA[1], ZETA[2], ZETA[255]], [25847, -2608894, 1976782]);
        let a = Poly(core::array::from_fn(|i| (i32::from(i as u8) * 98317) % Q));
        let b = Poly(core::array::from_fn(|i| -(i32::from(i as u8) * 84319) % Q));
        let mut x = Ntt::zero();
        let mut y = Ntt::zero();
        x.transform(&a);
        y.transform(&b);
        let mut acc = Acc::zero();
        let mut out = Poly::zero();
        for terms in [1, 8] {
            for j in 0..terms {
                if j == 7 {
                    for v in &mut y.0 {
                        *v = -*v;
                    }
                }
                acc.add(&x, &y);
            }
            acc.invert(&mut out);
            for i in 0..N {
                let mut expected = 0i64;
                for j in 0..N {
                    expected += i64::from(a.0[j])
                        * i64::from(b.0[(i + N - j) % N])
                        * if j <= i { 1 } else { -1 };
                }
                assert_eq!(
                    i64::from(canonical(out.0[i])),
                    (expected * if terms == 1 { 1 } else { 6 }).rem_euclid(i64::from(Q))
                );
            }
        }
    }

    #[test]
    #[ignore = "exhaustive FIPS 204 rounding identities"]
    fn all_coefficients() {
        for &set in super::super::ParameterSet::ALL {
            let p = set.params();
            let g = p.gamma2.value();
            let high = |x: i32| ((x + g - 1) / (2 * g)) % ((Q - 1) / (2 * g));
            for r in 0..Q {
                let lo = (r + 4095) % 8192 - 4095;
                assert_eq!(power2round(r), ((r - lo) / 8192, lo));
                let mut low = (r + g - 1) % (2 * g) - g + 1;
                if r >= Q - g {
                    low = r - Q;
                }
                assert_eq!(p.decompose(r), (high(r), low));
                assert_eq!(p.use_hint(r, 0), high(r));
                assert_eq!(
                    p.use_hint(r, 1),
                    high((r + if low > 0 { 2 * g } else { Q - 2 * g }) % Q)
                );
            }
        }
    }
}
