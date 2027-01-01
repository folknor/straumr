//! The numbers and points that keys and signatures are made of. Their fields are private
//! to this module, so whoever has one relies on what its type says and checks nothing again.

use super::Error;

use super::weierstrass::{CurveParams, Engine, MAX_LIMBS};
use crate::bignum::Uint;
use crate::ct::{Choice, ConstantTimeEq, ConstantTimeLess, declassify_mut};
use crate::rng::{CryptoRng, DrawError};
use crate::secret::SecretBytes;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;
use straumr_base::wipe::Zeroizing;

/// Geometry only. The coordinates still need to be checked on their curve.
#[derive(Clone, Copy)]
pub(super) enum Sec1Point<'a> {
    Compressed { odd: bool, x: &'a [u8] },
    Uncompressed { x: &'a [u8], y: &'a [u8] },
}
impl<'a> Sec1Point<'a> {
    const UNCOMPRESSED: u8 = 4;
    const fn full_len(width: usize) -> usize {
        1 + 2 * width
    }
    pub(super) fn split(bytes: &'a [u8], width: usize) -> Result<Self, Error> {
        match bytes {
            [tag @ (2 | 3), x @ ..] if x.len() == width => {
                Ok(Self::Compressed { odd: *tag == 3, x })
            }
            [Self::UNCOMPRESSED, xy @ ..] if bytes.len() == Self::full_len(width) => {
                let (x, y) = xy.split_at(width);
                Ok(Self::Uncompressed { x, y })
            }
            [] | [2..=4, ..] => Err(Error::PointLength),
            _ => Err(Error::PointTag),
        }
    }
    /// Takes the uncompressed form alone, and looks at the length before the form.
    pub(super) fn uncompressed(bytes: &'a [u8], width: usize) -> Result<Self, Error> {
        if bytes.len() != Self::full_len(width) {
            return Err(Error::PointLength);
        }
        // At this length a compressed tag is also a form error.
        match Self::split(bytes, width) {
            Ok(point @ Self::Uncompressed { .. }) => Ok(point),
            _ => Err(Error::PointTag),
        }
    }
}
impl super::CurveId {
    /// Encoded length of an uncompressed SEC 1 point on this curve.
    pub const fn uncompressed_point_len(self) -> usize {
        Sec1Point::full_len(self.field_len())
    }
}

/// Octets of the widest [`Uint`] here.
pub(super) const MAX_BYTES: usize = MAX_LIMBS * 8;

/// `v` big-endian, at the end of the buffer. A `Uint` encodes whole limbs, while SEC 1 and
/// RFC 6979 use just the octets of the modulus, 66 of the 72 on P-521. The caller
/// cuts off the front.
pub(super) fn octets<const L: usize>(v: &Uint<L>) -> Zeroizing<[u8; MAX_BYTES]> {
    let mut buf = Zeroizing::new([0; MAX_BYTES]);
    v.write_be_bytes(&mut buf[MAX_BYTES - 8 * L..]);
    buf
}

/// `1 <= v < n`. Both bounds are looked at, whatever the first one says.
fn in_range<C: CurveParams<L>, const L: usize>(v: &Uint<L>) -> Choice {
    !v.is_zero() & v.ct_lt(&C::N)
}

/// Reads big-endian octets of any number into `value` and says whether they are a scalar.
/// The time depends on the number of octets alone, so they may be secret. The caller
/// releases that one verdict.
fn read<C: CurveParams<L>, const L: usize>(value: &mut Uint<L>, octets: &[u8]) -> Choice {
    let (excess, low) = octets.split_at(octets.len().saturating_sub(8 * L));
    value.read_be_bytes(low);
    let excess = excess.iter().fold(0u8, |all, octet| all | octet);
    excess.ct_eq(&0) & in_range::<C, L>(value)
}

/// Full-width input to a group ladder. Unlike a residue modulo n this
/// includes zero and the values at and above the order.
pub(super) struct Multiplier<'a, C, const L: usize> {
    integer: &'a Uint<L>,
    curve: PhantomData<C>,
}
impl<C, const L: usize> Copy for Multiplier<'_, C, L> {}
impl<C, const L: usize> Clone for Multiplier<'_, C, L> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<'a, C, const L: usize> Multiplier<'a, C, L> {
    pub(super) fn bits(integer: &'a Uint<L>) -> Self {
        Self {
            integer,
            curve: PhantomData,
        }
    }
    pub(super) fn integer(self) -> &'a Uint<L> {
        self.integer
    }
}

/// A plain residue modulo C::N, including zero.
pub(super) struct Order<C, const L: usize>(Zeroizing<Uint<L>>, PhantomData<C>);
impl<C, const L: usize> Order<C, L> {
    pub(super) fn reduced(x: Uint<L>) -> Self {
        Self(Zeroizing::new(x), PhantomData)
    }
    pub(super) fn integer(&self) -> &Uint<L> {
        &self.0
    }
    pub(super) fn into_integer(self) -> Zeroizing<Uint<L>> {
        self.0
    }
    pub(super) fn multiplier(&self) -> Multiplier<'_, C, L> {
        Multiplier::bits(self.integer())
    }
}

/// A number in `[1, n-1]`, where `n` is the order of the curve `C`.
///
/// It wipes itself, whether it is secret or half of a signature. That says nothing about
/// whether it may be shown, so there is neither `Debug` nor `==`. To wipe it earlier
/// would leave a zero, so that is not offered.
pub(super) struct Scalar<C, const L: usize> {
    value: Order<C, L>,
}

impl<C: CurveParams<L>, const L: usize> Scalar<C, L> {
    /// `None` for zero and for the order and above. Only that is released.
    pub(super) fn new(value: Zeroizing<Uint<L>>) -> Option<Self> {
        in_range::<C, L>(&value).declassify().then(|| Self {
            value: Order(value, PhantomData),
        })
    }

    /// The same for big-endian octets of any number.
    pub(super) fn from_be_bytes(octets: &[u8]) -> Option<Self> {
        let mut value = Zeroizing::new(Uint::ZERO);
        read::<C, L>(&mut value, octets).declassify().then(|| Self {
            value: Order(value, PhantomData),
        })
    }

    pub(super) fn value(&self) -> &Uint<L> {
        self.value.integer()
    }
    pub(super) fn residue(&self) -> &Order<C, L> {
        &self.value
    }

    /// Big-endian, as wide as the order.
    pub(super) fn to_be_bytes(&self) -> SecretBytes {
        let mut out = Zeroizing::new(vec![0; C::N_BITS.div_ceil(8)]);
        self.value().write_low_be_bytes(&mut out);
        SecretBytes::new(out)
    }

    /// This number times the generator.
    pub(super) fn times_generator(&self, c: &Engine<C, L>) -> Product<C, L> {
        let point = Zeroizing::new(c.mul_generator(self.residue().multiplier()));
        Product::finite(c.to_affine(&point))
    }

    /// Writes the x-coordinate of the shared point, as wide as the field.
    pub(super) fn ecdh(&self, c: &Engine<C, L>, peer: &Affine<C, L>, out: &mut [u8]) {
        assert_eq!(out.len(), C::P_BITS.div_ceil(8), "the width of the field");
        self.times(c, peer).x().write_low_be_bytes(out);
    }

    /// This number times `point`.
    pub(super) fn times(&self, c: &Engine<C, L>, point: &Affine<C, L>) -> Product<C, L> {
        let result =
            Zeroizing::new(c.scalar_mul(self.residue().multiplier(), &c.lift_affine(point)));
        Product::finite(c.to_affine(&result))
    }
}

impl<C, const L: usize> Clone for Scalar<C, L> {
    fn clone(&self) -> Self {
        Self {
            value: Order(self.value.0.clone(), PhantomData),
        }
    }
}

/// The scalar of a private key. It has an allocation of its own from the start, so moving
/// the key leaves no copy behind.
pub(super) struct SecretScalar<C, const L: usize>(Box<Scalar<C, L>>);

impl<C, const L: usize> SecretScalar<C, L> {
    /// The allocation that a constructor below fills before anybody gets it. Until then it
    /// holds a zero, which no `Scalar` is otherwise, so nothing may be computed with it.
    fn unfilled() -> Self {
        Self(Box::new(Scalar {
            value: Order::reduced(Uint::ZERO),
        }))
    }
}

impl<C: CurveParams<L>, const L: usize> SecretScalar<C, L> {
    /// [`Scalar::from_be_bytes`], decoded in place.
    pub(super) fn from_be_bytes(octets: &[u8]) -> Option<Self> {
        let mut key = Self::unfilled();
        read::<C, L>(&mut key.0.value.0, octets)
            .declassify()
            .then_some(key)
    }

    /// A uniformly random one.
    pub(super) fn try_generate<R: CryptoRng>(rng: &mut R) -> Result<Self, DrawError> {
        crate::rng::sample::draw(C::N_BITS, rng, Self::from_be_bytes)
    }

    /// The public key of this private one, and with it the only product that is released.
    pub(super) fn public_point(&self, c: &Engine<C, L>) -> Affine<C, L> {
        self.times_generator(c).release()
    }
}

impl<C, const L: usize> Clone for SecretScalar<C, L> {
    fn clone(&self) -> Self {
        let mut copy = Self::unfilled();
        *copy.0.value.0 = *self.0.value.0;
        copy
    }
}

impl<C, const L: usize> core::ops::Deref for SecretScalar<C, L> {
    type Target = Scalar<C, L>;
    fn deref(&self) -> &Scalar<C, L> {
        &self.0
    }
}

/// A public point on the curve `C`, which is not the identity. The coordinates are plain
/// residues.
pub(super) struct Affine<C, const L: usize> {
    x: Uint<L>,
    y: Uint<L>,
    curve: PhantomData<C>,
}

impl<C: CurveParams<L>, const L: usize> Affine<C, L> {
    /// Reads either SEC 1 form of a point.
    /// [`Error::InvalidPoint`] for coordinates that are no point of the curve.
    pub(super) fn from_sec1(point: Sec1Point<'_>) -> Result<Self, Error> {
        let engine = Engine::<C, L>::new();
        let (x, y) = match point {
            Sec1Point::Compressed { x, odd } => engine
                .decompress(&Uint::from_be_bytes(x), odd)
                .ok_or(Error::InvalidPoint)?,
            Sec1Point::Uncompressed { x, y } => {
                let x = Uint::from_be_bytes(x);
                let y = Uint::from_be_bytes(y);
                if !engine.is_on_curve(&x, &y) {
                    return Err(Error::InvalidPoint);
                }
                (x, y)
            }
        };
        Ok(Self {
            x,
            y,
            curve: PhantomData,
        })
    }

    #[cfg(test)]
    pub(super) fn checked(x: Uint<L>, y: Uint<L>) -> Self {
        assert!(Engine::<C, L>::new().is_on_curve(&x, &y));
        Self {
            x,
            y,
            curve: PhantomData,
        }
    }
    pub(super) fn compressed_sec1(&self) -> Vec<u8> {
        let mut out = vec![0; 1 + C::P_BITS.div_ceil(8)];
        out[0] = 2 | u8::from(self.y.is_odd().declassify());
        self.x.write_low_be_bytes(&mut out[1..]);
        out
    }
    /// The uncompressed SEC 1 form.
    pub(super) fn to_sec1(&self) -> Vec<u8> {
        let len = C::P_BITS.div_ceil(8);
        let mut out = vec![Sec1Point::UNCOMPRESSED; Sec1Point::full_len(len)];
        let (x, y) = out[1..].split_at_mut(len);
        self.x.write_low_be_bytes(x);
        self.y.write_low_be_bytes(y);
        out
    }

    pub(super) fn x(&self) -> &Uint<L> {
        &self.x
    }

    pub(super) fn y(&self) -> &Uint<L> {
        &self.y
    }
}

impl<C, const L: usize> PartialEq for Affine<C, L> {
    fn eq(&self, other: &Self) -> bool {
        self.x == other.x && self.y == other.y
    }
}
impl<C, const L: usize> Eq for Affine<C, L> {}

impl<C, const L: usize> Clone for Affine<C, L> {
    fn clone(&self) -> Self {
        Self {
            x: self.x,
            y: self.y,
            curve: PhantomData,
        }
    }
}

/// What a scalar times a point is, as secret as the scalar.
pub(super) struct Product<C, const L: usize> {
    at: Zeroizing<[Uint<L>; 2]>,
    curve: PhantomData<C>,
}

impl<C, const L: usize> Product<C, L> {
    /// The scalar is in `[1, n-1]` and the point on a curve of prime order `n` and not the
    /// identity, as their types say. So no peer can make the product the identity.
    pub(super) fn finite(point: Option<(Uint<L>, Uint<L>)>) -> Self {
        Self {
            at: Zeroizing::new(
                point
                    .expect("a scalar in [1, n-1] times a point is finite")
                    .into(),
            ),
            curve: PhantomData,
        }
    }

    /// The first coordinate, still secret.
    pub(super) fn x(&self) -> &Uint<L> {
        &self.at[0]
    }

    /// Makes it public. Private, since the products of a signature and of an agreement are
    /// not to be.
    fn release(mut self) -> Affine<C, L> {
        let [x, y] = &mut *self.at;
        declassify_mut(x);
        declassify_mut(y);
        Affine {
            x: *x,
            y: *y,
            curve: PhantomData,
        }
    }
}

/// Both halves of an ECDSA signature. They are public.
pub(super) struct Signature<C, const L: usize> {
    r: Scalar<C, L>,
    s: Scalar<C, L>,
}

impl<C: CurveParams<L>, const L: usize> Signature<C, L> {
    /// Makes public what signing has computed.
    pub(super) fn finish(mut r: Scalar<C, L>, mut s: Scalar<C, L>) -> Self {
        declassify_mut(&mut *r.value.0);
        declassify_mut(&mut *s.value.0);
        Self { r, s }
    }

    /// `None` if either half is no scalar of the curve.
    pub(super) fn from_be_bytes(r: &[u8], s: &[u8]) -> Option<Self> {
        Some(Self {
            r: Scalar::from_be_bytes(r)?,
            s: Scalar::from_be_bytes(s)?,
        })
    }

    /// Public signature components, each as wide as the order.
    pub(super) fn halves(&self) -> [Vec<u8>; 2] {
        [self.r(), self.s()].map(|scalar| {
            let mut bytes = vec![0; C::N_BITS.div_ceil(8)];
            scalar.value().write_low_be_bytes(&mut bytes);
            bytes
        })
    }

    pub(super) fn r(&self) -> &Scalar<C, L> {
        &self.r
    }

    pub(super) fn s(&self) -> &Scalar<C, L> {
        &self.s
    }
}

impl<C, const L: usize> Clone for Signature<C, L> {
    fn clone(&self) -> Self {
        Self {
            r: self.r.clone(),
            s: self.s.clone(),
        }
    }
}

impl<C, const L: usize> PartialEq for Signature<C, L> {
    fn eq(&self, other: &Self) -> bool {
        *self.r.value.0 == *other.r.value.0 && *self.s.value.0 == *other.s.value.0
    }
}

impl<C, const L: usize> Eq for Signature<C, L> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::curves::{CurveId, for_each_engine};

    /// Every width of the same number is the same scalar, and nothing in the octets that do
    /// not fit is overlooked, wherever it is.
    #[test]
    fn a_scalar_is_read_from_any_number_of_octets() {
        for_each_engine!(check);

        fn check<C: CurveParams<L>, const L: usize>(id: CurveId, _: &Engine<C, L>) {
            let read = |octets: &[u8]| {
                let secret = SecretScalar::<C, L>::from_be_bytes(octets);
                let public = Scalar::<C, L>::from_be_bytes(octets);
                assert_eq!(secret.is_some(), public.is_some(), "{id:?} {octets:x?}");
                secret.map(|scalar| {
                    assert_eq!(scalar.value(), public.unwrap().value());
                    assert_eq!(scalar.value(), scalar.clone().value());
                    *scalar.value()
                })
            };
            let max = C::N.wrapping_sub(&Uint::ONE);
            let mut wide = vec![0; 8 * L];
            max.write_be_bytes(&mut wide);
            let mut order = wide.clone();
            C::N.write_be_bytes(&mut order);
            for excess in [0, 1, 7, 8, 9, 40] {
                let padded = |octets: &[u8]| [&vec![0; excess][..], octets].concat();
                assert_eq!(read(&padded(&wide)), Some(max), "{id:?} {excess}");
                assert_eq!(read(&padded(&[3])), Some(Uint::from_u64(3)));
                assert_eq!(read(&padded(&order)), None, "{id:?} {excess}");
                assert_eq!(read(&vec![0; excess]), None, "{id:?} {excess}");
                for at in 0..excess {
                    let mut above = padded(&wide);
                    above[at] = 1;
                    assert_eq!(read(&above), None, "{id:?} {excess} {at}");
                }
            }
        }
    }
}
