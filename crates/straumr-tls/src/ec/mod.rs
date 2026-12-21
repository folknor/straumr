//! P-256, P-384 and P-521 arithmetic, Ed25519 signatures and X25519 key exchange.
//! Use [BoxedEcdsaPrivateKey] and [CurveId] for runtime selection.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
pub mod boxed;
mod boxed_curve;
mod curve25519;
pub mod curves;
#[cfg(test)]
mod ecdh;
mod ecdsa;
pub mod ed25519;
mod p256;
mod p256_field;
mod p256_gtable;
pub(crate) mod registry;
mod weierstrass;
pub mod x25519;

pub use boxed::{
    BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, BoxedEcdsaPublicKey, BoxedEcdsaSignature,
};
pub use boxed_curve::BoxedCurve;
pub use curves::CurveId;
pub use ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};
/// Limbs of the widest prime field any curve here uses (P-521), the bound
/// every fixed-size curve buffer and the field inversion are sized by.
pub(crate) use weierstrass::MAX_LIMBS as MAX_FIELD_LIMBS;
pub use x25519::{X25519PrivateKey, X25519PublicKey};

/// Decodes a big-endian hex string of fixed-width curve constants into a
/// [`Uint`](crate::bignum::Uint). The crate's one hex decoder for curve
/// constants.
///
/// # Panics
///
/// On a non-hex digit, an odd length, or more than `LIMBS * 8` bytes. The
/// callers are `const` items, so a typo in a curve constant is a compile
/// error, not a wrong curve.
pub(crate) const fn uint_from_be_hex<const LIMBS: usize>(hex: &str) -> crate::bignum::Uint<LIMBS> {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("curve constant: non-hex digit"),
        }
    }
    let h = hex.as_bytes();
    assert!(h.len().is_multiple_of(2), "curve constant: odd hex length");
    let n = h.len() / 2;
    assert!(n <= LIMBS * 8, "curve constant: wider than the Uint");
    // Decode into a stack buffer as wide as the widest field (P-521's nine
    // limbs); `from_be_bytes` left-pads into the `Uint<LIMBS>`.
    let mut bytes = [0u8; MAX_FIELD_LIMBS * 8];
    assert!(
        n <= bytes.len(),
        "curve constant: wider than the decode buffer"
    );
    let mut i = 0;
    while i < n {
        bytes[i] = (nibble(h[2 * i]) << 4) | nibble(h[2 * i + 1]);
        i += 1;
    }
    crate::bignum::Uint::from_be_bytes(bytes.split_at(n).0)
}

/// Reduces any 256-bit `v` modulo a 256-bit modulus `n > 2²⁵⁵` (constant
/// time).
///
/// The modulus has its top bit set, so `v < 2²⁵⁶ < 2n` and one masked conditional
/// subtraction is the whole reduction. That replaces the 256-step bit-serial
/// [`Uint::reduce`](crate::bignum::Uint::reduce) on hashes, nonces and
/// x-coordinates.
#[inline]
pub(crate) fn reduce_256(
    v: &crate::bignum::Uint<4>,
    n: &crate::bignum::Uint<4>,
) -> crate::bignum::Uint<4> {
    use crate::ct::{Choice, ConditionallySelectable};
    debug_assert!(
        n.as_limbs()[3] >> 63 == 1,
        "reduce_256: n must exceed 2^255"
    );
    let (d, borrow) = v.sbb(n, 0);
    crate::bignum::Uint::conditional_select(&d, v, Choice::from((borrow ^ 1) as u8))
}

/// Errors from elliptic-curve operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A scalar or coordinate was out of range, or a point was invalid / the
    /// identity where it must not be.
    InvalidInput,
    /// A signature failed verification.
    Verification,
    /// An encoded point or signature was malformed.
    Malformed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidInput => f.write_str("invalid elliptic-curve input"),
            Error::Verification => f.write_str("ECDSA signature verification failed"),
            Error::Malformed => f.write_str("malformed elliptic-curve encoding"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::reduce_256;
    use crate::bignum::Uint;

    /// `reduce_256` must agree with the bit-serial long division for both
    /// test moduli, on edge values and a deterministic random sweep.
    #[test]
    fn reduce_256_matches_long_division() {
        let orders: [Uint<4>; 2] = [
            // P-256 n
            super::uint_from_be_hex(
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            ),
            // secp256k1 n: not a supported curve, just a second 256-bit
            // modulus with its top bit set
            super::uint_from_be_hex(
                "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            ),
        ];
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for n in &orders {
            let one = Uint::<4>::ONE;
            let edges = [
                Uint::ZERO,
                one,
                n.wrapping_sub(&one),
                *n,
                n.wrapping_add(&one),
                Uint::from_limbs([u64::MAX; 4]),
            ];
            for v in &edges {
                assert_eq!(reduce_256(v, n), v.reduce(n), "edge {v:?}");
            }
            for _ in 0..10_000 {
                let v = Uint::from_limbs([next(), next(), next(), next()]);
                assert_eq!(reduce_256(&v, n), v.reduce(n), "input {v:?}");
            }
        }
    }
}
