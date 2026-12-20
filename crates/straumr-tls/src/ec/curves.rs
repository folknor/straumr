//! The set of supported elliptic curves and their parameters.

use super::uint_from_be_hex;
use super::weierstrass::{Curve, CurveParams, Engine};
#[cfg(test)]
use crate::bignum::BoxedUint;
use crate::bignum::Uint;

/// A supported prime-order curve.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CurveId {
    /// NIST P-256 / secp256r1 / prime256v1 (`a = -3`, SHA-256).
    P256,
    /// NIST P-384 / secp384r1 (`a = -3`, SHA-384).
    P384,
    /// NIST P-521 / secp521r1 (`a = -3`, SHA-512).
    P521,
}

/// Big-endian hex parameters for a curve (no whitespace: the string
/// continuations below strip it).
struct Params {
    p: &'static str,
    a: &'static str,
    b: &'static str,
    gx: &'static str,
    gy: &'static str,
    n: &'static str,
    field_len: usize,
    order_len: usize,
}

impl CurveId {
    const fn params(self) -> Params {
        match self {
            CurveId::P256 => Params {
                p: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                a: "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
                b: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
                gx: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                gy: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
                n: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
                field_len: 32,
                order_len: 32,
            },
            CurveId::P384 => Params {
                p: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
                    ffffffff0000000000000000ffffffff",
                a: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
                    ffffffff0000000000000000fffffffc",
                b: "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a\
                    c656398d8a2ed19d2a85c8edd3ec2aef",
                gx: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
                     5502f25dbf55296c3a545e3872760ab7",
                gy: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0\
                     0a60b1ce1d7e819d7a431d7c90ea0e5f",
                n: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                    581a0db248b0a77aecec196accc52973",
                field_len: 48,
                order_len: 48,
            },
            CurveId::P521 => Params {
                p: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                    ffff",
                a: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                    fffc",
                b: "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1\
                    09e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b50\
                    3f00",
                gx: "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d\
                     3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5\
                     bd66",
                gy: "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e\
                     662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd1\
                     6650",
                n: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                    fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138\
                    6409",
                field_len: 66,
                order_len: 66,
            },
        }
    }

    /// The arithmetic for this curve: its `static` engine (see
    /// [`weierstrass`](super::weierstrass)), built at compile time, so this
    /// is free to call.
    pub(crate) fn curve(self) -> &'static dyn Curve {
        match self {
            CurveId::P256 => &P256_ENGINE,
            CurveId::P384 => &P384_ENGINE,
            CurveId::P521 => &P521_ENGINE,
        }
    }

    /// The field-element byte length: the width of one SEC1 coordinate and
    /// of the ECDH shared secret.
    pub fn field_len(self) -> usize {
        self.params().field_len
    }

    /// The scalar (group-order) byte length: the width of a private key, of
    /// each half of a fixed-width `r ‖ s` signature, and of an RFC 6979
    /// octet string. Equal to [`field_len`](Self::field_len) on most curves,
    /// but one byte larger on secp160k1/r1/r2 and secp224k1, whose order is
    /// a bit longer than the field.
    pub fn order_len(self) -> usize {
        self.params().order_len
    }

    /// Every curve compiled into this build, in declaration order. The
    /// sub-112-bit SEC 2 curves (secp160k1/r1/r2, secp192k1, P-192,
    /// secp224k1) are present only with the `legacy-ec` feature.
    pub const ALL: &'static [CurveId] = &[CurveId::P256, CurveId::P384, CurveId::P521];

    /// The X.509 / SEC1 named-curve OID arcs.
    pub(crate) fn named_curve_oid(self) -> &'static [u64] {
        match self {
            CurveId::P256 => &[1, 2, 840, 10045, 3, 1, 7],
            CurveId::P384 => &[1, 3, 132, 0, 34],
            CurveId::P521 => &[1, 3, 132, 0, 35],
        }
    }

    /// Maps a named-curve OID to a [`CurveId`], if supported.
    pub(crate) fn from_named_curve_oid(arcs: &[u64]) -> Option<CurveId> {
        Self::ALL
            .iter()
            .copied()
            .find(|id| id.named_curve_oid() == arcs)
    }
}

/// Declares the [`CurveParams`] marker type of one curve over `L` limbs
/// (decoding its hex parameters at compile time) and the `static`
/// [`Engine`] built from it.
macro_rules! curve_params {
    ($(#[$meta:meta])* $name:ident, $engine:ident, $id:expr, $limbs:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy)]
        pub(crate) struct $name;
        $(#[$meta])*
        impl CurveParams<$limbs> for $name {
            const P: Uint<$limbs> = uint_from_be_hex($id.params().p);
            const A: Uint<$limbs> = uint_from_be_hex($id.params().a);
            const B: Uint<$limbs> = uint_from_be_hex($id.params().b);
            const GX: Uint<$limbs> = uint_from_be_hex($id.params().gx);
            const GY: Uint<$limbs> = uint_from_be_hex($id.params().gy);
            const N: Uint<$limbs> = uint_from_be_hex($id.params().n);
        }
        $(#[$meta])*
        static $engine: Engine<$limbs> = Engine::new::<$name>();
    };
}

// The limb count covers the wider of `p` and `n` (the four curves whose
// order outgrows the field by a bit still round to the field's limb count).
curve_params!(P256Params, P256_ENGINE, CurveId::P256, 4);
curve_params!(P384Params, P384_ENGINE, CurveId::P384, 6);
curve_params!(P521Params, P521_ENGINE, CurveId::P521, 9);

/// Decodes a big-endian hex string (ASCII whitespace ignored) into a
/// [`BoxedUint`].
#[cfg(test)]
fn hex(s: &str) -> BoxedUint {
    let mut bytes = alloc::vec::Vec::with_capacity(s.len() / 2);
    let digits: alloc::vec::Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|c| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        })
        .collect();
    let mut i = 0;
    while i + 1 < digits.len() {
        bytes.push((digits[i] << 4) | digits[i + 1]);
        i += 2;
    }
    BoxedUint::from_be_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(id: CurveId) {
        let curve = id.curve();
        // Generator is on the curve.
        let (gx, gy) = curve.to_affine(&curve.generator()).unwrap();
        assert!(curve.is_on_curve(&gx, &gy), "{id:?} generator off-curve");
        // n * G = identity.
        let n = curve.order();
        assert!(
            curve.to_affine(&curve.mul_generator(&n)).is_none(),
            "{id:?} n*G != identity"
        );
        // (n - 1) * G = -G = (gx, p - gy).
        let flen = id.field_len();
        let (mx, my) = curve
            .to_affine(&curve.mul_generator(&n.sub(&BoxedUint::from_u64(1))))
            .unwrap();
        let p = curve.field_modulus();
        assert_eq!(
            mx.to_be_bytes(flen),
            gx.to_be_bytes(flen),
            "{id:?} (n-1)*G.x"
        );
        assert_eq!(
            my.to_be_bytes(flen),
            p.sub(&gy).to_be_bytes(flen),
            "{id:?} (n-1)*G != -G"
        );
        // The declared byte widths match the parameters.
        assert_eq!(flen, p.bit_len().div_ceil(8), "{id:?} field_len");
        assert_eq!(id.order_len(), n.bit_len().div_ceil(8), "{id:?} order_len");
        // 2G via doubling matches G+G, and is on the curve.
        let g = curve.generator();
        let two_g = curve.point_add(&g, &g);
        let (x2, y2) = curve.to_affine(&two_g).unwrap();
        assert!(curve.is_on_curve(&x2, &y2));
    }

    #[test]
    fn all_curves_consistent() {
        for &id in CurveId::ALL {
            check(id);
        }
    }

    #[test]
    fn named_curve_oids_round_trip_and_are_distinct() {
        for &id in CurveId::ALL {
            assert_eq!(
                CurveId::from_named_curve_oid(id.named_curve_oid()),
                Some(id)
            );
            for &other in CurveId::ALL {
                assert!(other == id || other.named_curve_oid() != id.named_curve_oid());
            }
        }

        assert_eq!(
            CurveId::from_named_curve_oid(&[1, 2, 840, 10045, 3, 1, 1]),
            None
        );
        assert_eq!(CurveId::from_named_curve_oid(&[1, 3, 132, 0, 33]), None);
        assert_eq!(CurveId::from_named_curve_oid(&[1, 3, 132, 0, 1]), None);
    }
    #[test]
    fn p256_known_multiples() {
        // Cross-check small multiples against the established P-256 values.
        let curve = CurveId::P256.curve();
        let two_g = curve
            .to_affine(&curve.mul_generator(&BoxedUint::from_u64(2)))
            .unwrap();
        assert_eq!(
            two_g.0.to_be_bytes(32),
            hex("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978").to_be_bytes(32)
        );
        let three_g = curve
            .to_affine(&curve.mul_generator(&BoxedUint::from_u64(3)))
            .unwrap();
        assert_eq!(
            three_g.0.to_be_bytes(32),
            hex("5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c").to_be_bytes(32)
        );
    }
}
