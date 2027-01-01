//! The set of supported elliptic curves and their parameters.

use super::values::{Affine, SecretScalar, Signature};
use super::weierstrass::{CurveParams, Engine, Entry, Field};

mod p256;
pub(super) mod p256_field;
mod p384;
mod p521;
#[cfg(test)]
use crate::bignum::BoxedUint;
use crate::bignum::Uint;

/// A supported prime-order curve.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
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
pub(super) struct Params {
    pub(super) p: &'static str,
    pub(super) a: &'static str,
    pub(super) b: &'static str,
    pub(super) gx: &'static str,
    pub(super) gy: &'static str,
    pub(super) n: &'static str,
}

impl CurveId {
    /// Preferred ECDSA digest for signing on this curve. Which
    /// other pairings a verifier permits is not decided here.
    pub const fn natural_hash(self) -> crate::hash::HashId {
        use crate::hash::HashId;
        match self {
            Self::P256 => HashId::Sha256,
            Self::P384 => HashId::Sha384,
            Self::P521 => HashId::Sha512,
        }
    }

    pub(super) const fn params(self) -> Params {
        match self {
            CurveId::P256 => Params {
                p: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                a: "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
                b: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
                gx: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                gy: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
                n: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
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
            },
        }
    }

    /// The field-element byte length: the width of one SEC1 coordinate and
    /// of the ECDH shared secret.
    pub const fn field_len(self) -> usize {
        self.params().p.len() / 2
    }

    /// The scalar (group-order) byte length: the width of a private key, of
    /// each half of a fixed-width `r ‖ s` signature, and of an RFC 6979
    /// octet string. Equal to [`field_len`](Self::field_len) on every
    /// supported curve, but kept apart because the two are different
    /// quantities.
    pub const fn order_len(self) -> usize {
        self.params().n.len() / 2
    }

    /// Every supported curve, in declaration order.
    pub const ALL: &'static [CurveId] = &[CurveId::P256, CurveId::P384, CurveId::P521];

    /// Its `namedCurve` identifier (RFC 5480 §2.1.1), from
    /// [`crate::algorithm_oid`].
    pub(crate) fn named_curve_oid(self) -> crate::der::Oid<'static> {
        use crate::algorithm_oid;
        match self {
            CurveId::P256 => algorithm_oid::PRIME256V1,
            CurveId::P384 => algorithm_oid::SECP384R1,
            CurveId::P521 => algorithm_oid::SECP521R1,
        }
    }

    /// Maps a named-curve OID to a [`CurveId`], if supported.
    pub(crate) fn from_named_curve_oid(oid: crate::der::Oid<'_>) -> Option<CurveId> {
        Self::ALL
            .iter()
            .copied()
            .find(|id| id.named_curve_oid() == oid)
    }
}

/// Declares the [`CurveParams`] marker type of one curve over `L` limbs
/// (decoding its hex parameters at compile time).
macro_rules! curve_params {
    ($(#[$meta:meta])* $name:ident, $id:expr, $limbs:literal, $table:ident $(, $field:ident)?) => {
        $(#[$meta])*
        #[derive(Clone, Copy)]
        pub(crate) struct $name;
        $(#[$meta])*
        impl CurveParams<$limbs> for $name {
            const P: Uint<$limbs> = Uint::from_be_hex_const($id.params().p);
            const A: Uint<$limbs> = Uint::from_be_hex_const($id.params().a);
            const B: Uint<$limbs> = Uint::from_be_hex_const($id.params().b);
            #[cfg(test)]
            const GX: Uint<$limbs> = Uint::from_be_hex_const($id.params().gx);
            #[cfg(test)]
            const GY: Uint<$limbs> = Uint::from_be_hex_const($id.params().gy);
            const N: Uint<$limbs> = Uint::from_be_hex_const($id.params().n);

            const WIDTH: usize = $table::WIDTH;
            const TABLE: &'static [Entry<Self, $limbs>] = &$table::TABLE;
            const TOP: Entry<Self, $limbs> = $table::TOP;

            $(
                #[inline(always)]
                fn mul(a: &$field::Fe, b: &$field::Fe) -> $field::Fe { $field::mul(a, b) }
                #[inline(always)]
                fn square(a: &$field::Fe) -> $field::Fe { $field::square(a) }
                #[inline(always)]
                fn add(a: &$field::Fe, b: &$field::Fe) -> $field::Fe { $field::add(a, b) }
                #[inline(always)]
                fn sub(a: &$field::Fe, b: &$field::Fe) -> $field::Fe { $field::sub(a, b) }
                #[inline(always)]
                fn mul_small(a: &$field::Fe, k: u64) -> $field::Fe { $field::mul_small(a, k) }
                fn negate(y: &$field::Fe) -> $field::Fe { $field::negate(y) }
                fn encode(x: &Uint<$limbs>) -> $field::Fe { $field::to_mont(x) }
                fn decode(x: &$field::Fe) -> Uint<$limbs> { $field::from_mont(x) }
                fn invert(x: &$field::Fe) -> $field::Fe { $field::invert(x) }
            )?
        }
        const _: () = {
            // For B = 16 and B = 2^WIDTH, n/B + 2B < n follows
            // from n >= 256 and 16 <= B <= 64. See jac_madd.
            assert!($name::N.adc(&Uint::from_u64(63), 0).1 == 0);
            assert!($name::N_BITS >= 9 && $name::WIDTH >= 4 && $name::WIDTH <= 6);
            assert!($name::TABLE.len() == $name::N_BITS.div_ceil($name::WIDTH) << ($name::WIDTH - 1));
            assert!(core::mem::size_of::<Engine<$name, $limbs>>() == 0);
            assert!($id.field_len() == $name::P_BITS.div_ceil(8));
            assert!($id.order_len() == $name::N_BITS.div_ceil(8));
        };
    };
}

// Each limb count covers both the field modulus and the group order.
curve_params!(P256Params, CurveId::P256, 4, p256, p256_field);
curve_params!(P384Params, CurveId::P384, 6, p384);
curve_params!(P521Params, CurveId::P521, 9, p521);

pub(super) static P256_ENGINE: Engine<P256Params, 4> = Engine::new();
pub(super) static P384_ENGINE: Engine<P384Params, 6> = Engine::new();
pub(super) static P521_ENGINE: Engine<P521Params, 9> = Engine::new();

/// Declares an enum that has a value of one kind for the curve it is on. All of
/// them come from here, so that they agree on the parameters and limbs of a [`CurveId`], and
/// [`on_curve`] has the backend for each.
macro_rules! value_on_a_curve {
    ($($(#[$meta:meta])* $name:ident($value:ident);)*) => {$(
        $(#[$meta])*
        #[derive(Clone)]
        pub(super) enum $name {
            P256($value<P256Params, 4>),
            P384($value<P384Params, 6>),
            P521($value<P521Params, 9>),
        }

        impl $name {
            pub(super) const fn curve(&self) -> CurveId {
                match self {
                    Self::P256(_) => CurveId::P256,
                    Self::P384(_) => CurveId::P384,
                    Self::P521(_) => CurveId::P521,
                }
            }
        }
    )*};
}

value_on_a_curve! {
    /// The point of a public key.
    #[derive(PartialEq, Eq)]
    PointOn(Affine);
    /// The scalar of a private key.
    SecretOn(SecretScalar);
    /// An ECDSA signature.
    #[derive(PartialEq, Eq)]
    SignatureOn(Signature);
}

/// One selection per key operation. The body is monomorphized with the parameters, the limb
/// count and, as `$c`, the backend of the curve.
///
/// - `make curve => Enum, value`: a value for the curve that a [`CurveId`] names.
/// - `with Enum(value), |v| ...`: something done with a value, whatever its curve.
/// - `with Enum(value) => Out, |c, v| ...`: a value of another kind on the same curve.
/// - `both A(a), B(b), |c, v, w| ..., else other`: an operation on two values, which there
///   is only if they are on the same curve.
macro_rules! on_curve {
    (make $id:expr => $out:ident, $made:expr) => {
        match $id {
            CurveId::P256 => $out::P256($made),
            CurveId::P384 => $out::P384($made),
            CurveId::P521 => $out::P521($made),
        }
    };
    (with $in:ident($value:expr), |$v:ident| $op:expr) => {
        match $value {
            $in::P256($v) => $op,
            $in::P384($v) => $op,
            $in::P521($v) => $op,
        }
    };
    (with $in:ident($value:expr) => $out:ident, |$c:ident, $v:ident| $op:expr) => {
        match $value {
            $in::P256($v) => {
                let $c = &$crate::ec::curves::P256_ENGINE;
                $out::P256($op)
            }
            $in::P384($v) => {
                let $c = &$crate::ec::curves::P384_ENGINE;
                $out::P384($op)
            }
            $in::P521($v) => {
                let $c = &$crate::ec::curves::P521_ENGINE;
                $out::P521($op)
            }
        }
    };
    (both $a:ident($x:expr), $b:ident($y:expr), |$c:ident, $v:ident, $w:ident| $op:expr, else $other:expr) => {
        // No arm for whatever is left, so that a new curve cannot fall into `else`.
        match $x {
            $a::P256($v) => {
                let $c = &$crate::ec::curves::P256_ENGINE;
                if let $b::P256($w) = $y { $op } else { $other }
            }
            $a::P384($v) => {
                let $c = &$crate::ec::curves::P384_ENGINE;
                if let $b::P384($w) = $y { $op } else { $other }
            }
            $a::P521($v) => {
                let $c = &$crate::ec::curves::P521_ENGINE;
                if let $b::P521($w) = $y { $op } else { $other }
            }
        }
    };
}
pub(super) use on_curve;

/// Exercise the group operations over each field and generator table.
#[cfg(test)]
macro_rules! for_each_engine {
    ($check:ident $(, $arg:expr)*) => {
        for &id in $crate::ec::curves::CurveId::ALL {
            use $crate::ec::curves::{CurveId, P256_ENGINE, P384_ENGINE, P521_ENGINE};
            match id {
                CurveId::P256 => $check(id, &P256_ENGINE $(, $arg)*),
                CurveId::P384 => $check(id, &P384_ENGINE $(, $arg)*),
                CurveId::P521 => $check(id, &P521_ENGINE $(, $arg)*),
            }
        }
    };
}
#[cfg(test)]
pub(super) use for_each_engine;

/// Decodes a big-endian hex string (ASCII whitespace ignored) into a
/// [`BoxedUint`].
#[cfg(test)]
pub(super) fn hex(s: &str) -> BoxedUint {
    BoxedUint::from_be_bytes(&straumr_test_support::from_hex_vec(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::values::Multiplier;
    use crate::ec::weierstrass::widen;

    fn check<C: CurveParams<L>, const L: usize>(id: CurveId, curve: &Engine<C, L>) {
        // Generator is on the curve.
        let (gx, gy) = curve.to_affine(&curve.generator()).unwrap();
        assert!(curve.is_on_curve(&gx, &gy), "{id:?} generator off-curve");
        // n * G = identity.
        let n = C::N;
        assert!(
            curve
                .to_affine(&curve.mul_generator(Multiplier::bits(&n)))
                .is_none(),
            "{id:?} n*G != identity"
        );
        // (n - 1) * G = -G = (gx, p - gy).
        let flen = id.field_len();
        let (mx, my) = curve
            .to_affine(&curve.mul_generator(Multiplier::bits(&n.wrapping_sub(&Uint::ONE))))
            .unwrap();
        let p = C::P;
        assert_eq!(
            widen(&mx).to_be_bytes(flen).unwrap(),
            widen(&gx).to_be_bytes(flen).unwrap(),
            "{id:?} (n-1)*G.x"
        );
        assert_eq!(
            widen(&my).to_be_bytes(flen).unwrap(),
            widen(&p).sub(&widen(&gy)).to_be_bytes(flen).unwrap(),
            "{id:?} (n-1)*G != -G"
        );
        // 2G via doubling matches G+G, and is on the curve.
        let g = curve.generator();
        let two_g = curve.point_add(&g, &g);
        let (x2, y2) = curve.to_affine(&two_g).unwrap();
        assert_eq!(curve.to_affine(&curve.double(&g)), Some((x2, y2)));
        assert!(curve.is_on_curve(&x2, &y2));
    }

    #[test]
    fn all_curves_consistent() {
        for_each_engine!(check);
    }

    /// The constants that the engines compute with, against the parameters
    /// decoded at run time by other code.
    #[test]
    fn engine_constants_match_the_parameters() {
        for_each_engine!(check);

        fn check<C: CurveParams<L>, const L: usize>(id: CurveId, _: &Engine<C, L>) {
            let params = id.params();
            for (constant, text, name) in [
                (C::P, params.p, "p"),
                (C::A, params.a, "a"),
                (C::B, params.b, "b"),
                (C::GX, params.gx, "gx"),
                (C::GY, params.gy, "gy"),
                (C::N, params.n, "n"),
            ] {
                assert_eq!(widen(&constant), hex(text), "{id:?} {name}");
            }
            assert_eq!(C::P_BITS, hex(params.p).bit_len(), "{id:?} bits of p");
            assert_eq!(C::N_BITS, hex(params.n).bit_len(), "{id:?} bits of n");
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
            CurveId::from_named_curve_oid(crate::oid!(1, 2, 840, 10045, 3, 1, 1)),
            None
        );
        assert_eq!(
            CurveId::from_named_curve_oid(crate::oid!(1, 3, 132, 0, 33)),
            None
        );
        assert_eq!(
            CurveId::from_named_curve_oid(crate::oid!(1, 3, 132, 0, 1)),
            None
        );
    }
    #[test]
    fn p256_known_multiples() {
        use straumr_test_support::from_hex;

        // Cross-check small multiples against the established P-256 values.
        let curve = &P256_ENGINE;
        let two_g = curve
            .to_affine(&curve.mul_generator(Multiplier::bits(&Uint::from_u64(2))))
            .unwrap();
        assert_eq!(
            widen(&two_g.0).to_be_bytes(32).unwrap(),
            from_hex::<32>("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978")
        );
        let three_g = curve
            .to_affine(&curve.mul_generator(Multiplier::bits(&Uint::from_u64(3))))
            .unwrap();
        assert_eq!(
            widen(&three_g.0).to_be_bytes(32).unwrap(),
            from_hex::<32>("5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c")
        );
    }
}
