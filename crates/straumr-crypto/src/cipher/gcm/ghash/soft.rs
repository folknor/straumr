//! GHASH in polynomial order, with bit zero the constant term. As in
//! Poly1305 we require constant-time widening multiplication at the native
//! word size. The bit-at-a-time implementation is an independent test oracle.

#[cfg(test)]
mod oracle;
#[cfg(test)]
pub(in crate::cipher) use oracle::bitwise;

#[derive(Clone)]
pub(in crate::cipher::gcm) struct Key(u128);
impl Key {
    pub(in crate::cipher::gcm) fn new(h: u128) -> Self {
        Self(h.reverse_bits())
    }
    pub(in crate::cipher::gcm) fn multiply(&self, x: u128) -> u128 {
        product(x.reverse_bits(), self.0, multiply64).reverse_bits()
    }
}
impl straumr_base::wipe::Zeroize for Key {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// Each operand is split by exponent modulo four. In each of the sixteen
// products coefficients are four bits apart and at most fifteen, so an
// integer product gives their parity in the low bit of each nibble.
// Combine products with the same offset modulo four by XOR.
macro_rules! lanes {
    ($x:ident, $y:ident, $wide:ty) => {{
        let m = <$wide>::MAX / 15;
        let x = <$wide>::from($x);
        let y = <$wide>::from($y);
        let [a, b, c, d] = [x & m, x & (m << 1), x & (m << 2), x & (m << 3)];
        let [e, f, g, h] = [y & m, y & (m << 1), y & (m << 2), y & (m << 3)];
        (((a * e) ^ (b * h) ^ (c * g) ^ (d * f)) & m)
            ^ (((a * f) ^ (b * e) ^ (c * h) ^ (d * g)) & (m << 1))
            ^ (((a * g) ^ (b * f) ^ (c * e) ^ (d * h)) & (m << 2))
            ^ (((a * h) ^ (b * g) ^ (c * f) ^ (d * e)) & (m << 3))
    }};
}

#[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
#[inline]
fn multiply64(x: u64, y: u64) -> u128 {
    // Sixteen terms can carry into the next coefficient. Remove one
    // bit per lane and add its contribution separately.
    let low = x & (u64::MAX >> 4);
    let mut z = lanes!(low, y, u128);
    for i in 60..64 {
        let mask = crate::ct::barrier::mask_from_bit((x >> i) & 1);
        z ^= (u128::from(y) << i) & mask.wide();
    }
    z
}

#[cfg(not(any(target_arch = "x86_64", target_pointer_width = "64")))]
use narrow as multiply64;

#[cfg(any(test, not(any(target_arch = "x86_64", target_pointer_width = "64"))))]
#[inline]
fn narrow(x: u64, y: u64) -> u128 {
    // At most eight terms per coefficient at this width.
    let mul = |a: u32, b: u32| lanes!(a, b, u64);
    let (a, b) = (x as u32, (x >> 32) as u32);
    let (c, d) = (y as u32, (y >> 32) as u32);
    let lo = mul(a, c);
    let hi = mul(b, d);
    let mid = mul(a ^ b, c ^ d) ^ lo ^ hi;
    u128::from(lo) ^ (u128::from(mid) << 32) ^ (u128::from(hi) << 64)
}

#[inline]
fn product(x: u128, y: u128, mul: impl Fn(u64, u64) -> u128) -> u128 {
    let (a, b) = (x as u64, (x >> 64) as u64);
    let (c, d) = (y as u64, (y >> 64) as u64);
    let lo = mul(a, c);
    let hi = mul(b, d);
    let mid = mul(a ^ b, c ^ d) ^ lo ^ hi;
    let lo = lo ^ (mid << 64);
    let hi = hi ^ (mid >> 64);
    // x^128 = x^7 + x^2 + x + 1. The first fold can spill at most
    // seven bits. Folding those a second time cannot spill.
    let spill = (hi >> 121) ^ (hi >> 126) ^ (hi >> 127);
    let fold = hi ^ spill;
    lo ^ fold ^ (fold << 7) ^ (fold << 2) ^ (fold << 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_widths_match_bitwise() {
        let check = |x: u128, y: u128| {
            let want = bitwise(x, y);
            assert_eq!(Key::new(y).multiply(x), want);
            assert_eq!(
                product(x.reverse_bits(), y.reverse_bits(), narrow).reverse_bits(),
                want
            );
        };
        for x in [0, 1, u128::MAX, u128::MAX / 15, 1 << 127] {
            for y in [0, 1, u128::MAX, u128::MAX / 15, 1 << 127] {
                check(x, y);
            }
        }
        for i in 0..128 {
            for j in 0..128 {
                check(1 << i, 1 << j);
            }
        }
        let mut stream = straumr_test_support::random::Stream::seeded(0x6789);
        let mut word = || (u128::from(stream.word()) << 64) | u128::from(stream.word());
        for _ in 0..20_000 {
            check(word(), word());
        }
    }

    #[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
    #[test]
    fn peeled_bits_use_shared_masks() {
        for x in [0, u128::MAX] {
            assert_eq!(
                crate::ct::barrier::count_masks(|| {
                    assert_eq!(Key::new(1 << 127).multiply(x), x);
                }),
                12
            );
        }
    }
}
