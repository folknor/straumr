//! [`BoxedCurve`]: the curve a runtime-curve key lives on - one of the named
//! [`CurveId`]s, or (with the `ec-custom` feature) a prime-field
//! short-Weierstrass curve built from its explicit parameters.
//!
//! A custom curve runs on the same stack engine as the named ones
//! (`weierstrass::Engine`), built at run time instead of compile time, so
//! its scalar multiplications are the same constant-time fixed-window
//! ladder over the complete Renes-Costello-Batina formulas. Those formulas
//! are complete on any subgroup of odd order, which is all a key ever
//! touches: on a curve with cofactor `h > 1`, every point that enters as a
//! public key is checked to lie in the order-`n` subgroup.

use super::Error;
use super::curves::CurveId;
use super::weierstrass::Curve;

use super::weierstrass::MAX_LIMBS;
use crate::bignum::BoxedUint;
use alloc::vec::Vec;

/// The curve of a runtime-curve key: a named [`CurveId`], or a custom curve
/// from [`from_params`][from_params] (`ec-custom` feature).
///
/// Every `Boxed*` constructor that takes a curve accepts `impl
/// Into<BoxedCurve>`, so a [`CurveId`] can be passed directly. Cloning is
/// cheap (a custom curve is reference-counted).
#[cfg_attr(any(), doc = "", doc = "[from_params]: BoxedCurve::from_params")]
#[cfg_attr(not(any()), doc = "", doc = "[from_params]: BoxedCurve")]
#[derive(Clone)]
pub struct BoxedCurve(Repr);

#[derive(Clone)]
enum Repr {
    Named(CurveId),
}

impl From<CurveId> for BoxedCurve {
    fn from(id: CurveId) -> Self {
        BoxedCurve(Repr::Named(id))
    }
}

impl From<&BoxedCurve> for BoxedCurve {
    fn from(curve: &BoxedCurve) -> Self {
        curve.clone()
    }
}

impl PartialEq for BoxedCurve {
    /// Named curves compare by name, custom curves by their parameters.
    /// [`from_params`][from_params] maps the parameters of a named
    /// curve to that name, so the two never describe the same curve.
    #[cfg_attr(any(), doc = "", doc = "[from_params]: BoxedCurve::from_params")]
    #[cfg_attr(not(any()), doc = "", doc = "[from_params]: BoxedCurve")]
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Repr::Named(a), Repr::Named(b)) => a == b,
        }
    }
}

impl Eq for BoxedCurve {}

impl PartialEq<CurveId> for BoxedCurve {
    fn eq(&self, other: &CurveId) -> bool {
        self.id() == Some(*other)
    }
}

impl core::fmt::Debug for BoxedCurve {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.0 {
            Repr::Named(id) => id.fmt(f),
        }
    }
}

impl BoxedCurve {
    /// The named curve, or `None` for a custom one.
    pub fn id(&self) -> Option<CurveId> {
        match &self.0 {
            Repr::Named(id) => Some(*id),
        }
    }

    /// The field-element byte length (see [`CurveId::field_len`]).
    pub fn field_len(&self) -> usize {
        match &self.0 {
            Repr::Named(id) => id.field_len(),
        }
    }

    /// The scalar (group-order) byte length (see [`CurveId::order_len`]).
    pub fn order_len(&self) -> usize {
        match &self.0 {
            Repr::Named(id) => id.order_len(),
        }
    }

    /// The field modulus `p`.
    pub fn p(&self) -> BoxedUint {
        self.curve().field_modulus()
    }

    /// The coefficients `(a, b)` of `y² = x³ + a·x + b`.
    pub fn coefficients(&self) -> (BoxedUint, BoxedUint) {
        self.curve().coefficients()
    }

    /// The generator's affine coordinates `(x, y)`.
    pub fn generator(&self) -> (BoxedUint, BoxedUint) {
        self.curve().generator_affine()
    }

    /// The (prime) order `n` of the generator.
    pub fn order(&self) -> BoxedUint {
        self.curve().order()
    }

    /// The cofactor `h = #E(F_p) / n` (1 on every named curve).
    pub fn cofactor(&self) -> BoxedUint {
        match &self.0 {
            Repr::Named(_) => BoxedUint::from_u64(1),
        }
    }

    /// Whether the cofactor is 1, i.e. every point on the curve is in the
    /// generator's group (no subgroup check needed on import, and an
    /// x-coordinate is below `2n`).
    pub(crate) fn cofactor_is_one(&self) -> bool {
        match &self.0 {
            Repr::Named(_) => true,
        }
    }

    /// The arithmetic for this curve.
    pub(crate) fn curve(&self) -> &dyn Curve {
        match &self.0 {
            Repr::Named(id) => id.curve(),
        }
    }

    /// Whether the on-curve public point `(x, y)` may be used as a key:
    /// always on a cofactor-1 curve, otherwise iff it lies in the order-`n`
    /// subgroup (a point with a small-order component would leak the
    /// private scalar modulo that order through ECDH, and breaks the
    /// completeness of the point formulas).
    pub(crate) fn accepts_point(&self, x: &BoxedUint, y: &BoxedUint) -> bool {
        let _ = (x, y);
        true
    }

    /// `x mod n` for a field element `x < p` (an affine x-coordinate on its
    /// way to becoming the ECDSA `r`): one masked subtraction when the
    /// cofactor is 1 (`p < 2n`), a long division otherwise, whose schedule
    /// depends only on the (public) widths. Constant time in `x` either way.
    pub(crate) fn x_mod_n(&self, x: &BoxedUint, n: &BoxedUint) -> BoxedUint {
        if self.cofactor_is_one() {
            super::boxed::reduce_once(x, n)
        } else {
            x.reduce(n)
        }
    }
}

// Reached from `from_params` and `from_der` only.

impl BoxedCurve {
    /// The named curve with exactly these parameters, if any: `Some(Ok)`
    /// for a match with `h = 1`, `Some(Err)` for a match with any other
    /// cofactor (a named curve's cofactor is 1), `None` otherwise.
    fn match_named(
        p: &BoxedUint,
        a: &BoxedUint,
        b: &BoxedUint,
        gx: &BoxedUint,
        gy: &BoxedUint,
        n: &BoxedUint,
        h: &BoxedUint,
    ) -> Option<Result<Self, Error>> {
        let id = CurveId::ALL.iter().copied().find(|id| {
            let c = id.curve();
            c.field_modulus() == *p
                && c.coefficients() == (a.clone(), b.clone())
                && c.generator_affine() == (gx.clone(), gy.clone())
                && c.order() == *n
        })?;
        Some(if *h == BoxedUint::from_u64(1) {
            Ok(id.into())
        } else {
            Err(Error::InvalidInput)
        })
    }
}

/// `prime-field` (`1.2.840.10045.1.1`), the X9.62 `FieldID` type of a curve
/// over `F_p`.
const PRIME_FIELD_OID: &[u64] = &[1, 2, 840, 10045, 1, 1];

/// `ECParameters` (RFC 5480 §2.1.1 / SEC 1 v2 §C.2): the curve field of an
/// EC key's `AlgorithmIdentifier` and of a SEC1 `ECPrivateKey`.
impl BoxedCurve {
    /// Encodes the curve as a DER `ECParameters`: the `namedCurve` OID for
    /// a named curve, the `specifiedCurve` (SEC 1 `SpecifiedECDomain`,
    /// version 1, no seed, uncompressed base point, cofactor included) for
    /// a custom one - the form OpenSSL writes with `-param_enc explicit`.
    pub fn to_der(&self) -> Vec<u8> {
        match &self.0 {
            Repr::Named(id) => crate::der::oid_tlv(id.named_curve_oid()),
        }
    }

    /// Parses a DER `ECParameters`: a `namedCurve` OID this crate knows, or
    /// a `specifiedCurve` over a prime field (versions 1-3; the optional
    /// seed is ignored; the base point must be uncompressed). Explicit
    /// parameters equal to a named curve's yield that [`CurveId`] in every
    /// build; any other explicit curve needs the `ec-custom` feature and
    /// passes the [`from_params`][from_params] validation. A missing
    /// cofactor is recovered as `round((p + 1) / n)`, which Hasse's bound
    /// makes exact once `n > 4√p`.
    ///
    /// The widths are bounded as the parameters are read, before any
    /// arithmetic: `p` and `n` to 576 bits, `a` and `b` to the width of
    /// `p`, the cofactor to half of it (plus slack). Anything wider is
    /// [`Error::InvalidInput`], at the cost of a length comparison.
    ///
    /// Returns [`Error::Malformed`] for a structural error, an unknown OID
    /// or `implicitCurve`, and [`Error::InvalidInput`] for parameters that
    /// fail validation (or need `ec-custom`).
    #[cfg_attr(any(), doc = "", doc = "[from_params]: BoxedCurve::from_params")]
    #[cfg_attr(not(any()), doc = "", doc = "[from_params]: BoxedCurve")]
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        use crate::der::{Reader, parse_oid, tag};
        let mal = |_| Error::Malformed;
        let mut r = Reader::new(der);
        if r.peek_tag() == Some(tag::OID) {
            let arcs = parse_oid(r.read_oid().map_err(mal)?).map_err(mal)?;
            r.finish().map_err(mal)?;
            return CurveId::from_named_curve_oid(&arcs)
                .map(Self::from)
                .ok_or(Error::Malformed);
        }
        let mut seq = r.read_sequence().map_err(mal)?;
        r.finish().map_err(mal)?;
        let version = seq.read_unsigned_integer_bytes().map_err(mal)?;
        if !matches!(version, [1..=3]) {
            return Err(Error::Malformed);
        }
        let mut field = seq.read_sequence().map_err(mal)?;
        let field_type = parse_oid(field.read_oid().map_err(mal)?).map_err(mal)?;
        if field_type.as_slice() != PRIME_FIELD_OID {
            return Err(Error::Malformed);
        }
        // Every width is bounded as it is read, before any `BoxedUint` is
        // built from it: the arithmetic below (and in `from_params`) is
        // quadratic in these widths, and the DER carries whatever length an
        // attacker likes.
        let p = bounded_uint(field.read_unsigned_integer_bytes().map_err(mal)?, MAX_BITS)?;
        field.finish().map_err(mal)?;
        let flen = p.bit_len().div_ceil(8);
        let mut curve = seq.read_sequence().map_err(mal)?;
        let a = bounded_uint(curve.read_octet_string().map_err(mal)?, p.bit_len())?;
        let b = bounded_uint(curve.read_octet_string().map_err(mal)?, p.bit_len())?;
        if curve.peek_tag() == Some(tag::BIT_STRING) {
            curve.read_any().map_err(mal)?; // seed
        }
        curve.finish().map_err(mal)?;
        let base = seq.read_octet_string().map_err(mal)?;
        let (gx, gy) = match base {
            [0x04, xy @ ..] if xy.len() == 2 * flen => (
                BoxedUint::from_be_bytes(&xy[..flen]),
                BoxedUint::from_be_bytes(&xy[flen..]),
            ),
            _ => return Err(Error::Malformed),
        };
        let n = bounded_uint(seq.read_unsigned_integer_bytes().map_err(mal)?, MAX_BITS)?;
        let h = if seq.peek_tag() == Some(tag::INTEGER) {
            bounded_uint(
                seq.read_unsigned_integer_bytes().map_err(mal)?,
                max_cofactor_bits(p.bit_len()),
            )?
        } else {
            if n.is_zero() {
                return Err(Error::InvalidInput);
            }
            p.add(&BoxedUint::from_u64(1))
                .add(&n.shr_bits(1))
                .divrem(&n)
                .0
        };
        seq.finish().map_err(mal)?;

        Self::match_named(&p, &a, &b, &gx, &gy, &n, &h).unwrap_or(Err(Error::InvalidInput))
    }
}

/// The widest field (and order) a curve may have: the engine's widest limb
/// width. `from_der` applies it in every build, before it does arithmetic on
/// explicit parameters.
///
const MAX_BITS: usize = 64 * MAX_LIMBS;

/// The widest cofactor a curve over a `p_bits`-bit field can have. With
/// `n > 4√p` (which `from_params` requires), Hasse's `h·n ≤ p + 1 + 2√p`
/// gives `h < √p`, i.e. at most `⌈p_bits / 2⌉` bits; the bound leaves a
/// little slack and is only there to keep `h` out of the quadratic
/// arithmetic until the exact Hasse check has run.
///
fn max_cofactor_bits(p_bits: usize) -> usize {
    p_bits / 2 + 2
}

/// The integer of the big-endian `bytes`, or [`Error::InvalidInput`] if it
/// is wider than `max_bits`. Leading zero octets (a DER sign octet, octet
/// string padding) are dropped by a linear scan and the width is checked
/// before the `BoxedUint` is built, so neither an oversized value nor an
/// oversized limb vector ever reaches the bignum arithmetic.
fn bounded_uint(bytes: &[u8], max_bits: usize) -> Result<BoxedUint, Error> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let magnitude = &bytes[start..];
    let bits = match magnitude.first() {
        Some(top) => 8 * magnitude.len() - top.leading_zeros() as usize,
        None => 0,
    };
    if bits > max_bits {
        return Err(Error::InvalidInput);
    }
    Ok(BoxedUint::from_be_bytes(magnitude))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::BoxedEcdsaPrivateKey;

    /// OpenSSL 3.5 `ecparam -param_enc explicit` output for curves without
    /// a `CurveId` (and two with one: wtls12 is P-224, prime256v1 P-256).
    macro_rules! params {
        ($($name:literal),* $(,)?) => {
            [$(($name, include_bytes!(concat!("../../testdata/ec-explicit/params-", $name, ".der")) as &[u8])),*]
        };
    }
    const PARAMS: [(&str, &[u8]); 24] = params![
        "secp112r1",
        "secp112r2",
        "secp128r1",
        "secp128r2",
        "prime192v2",
        "prime192v3",
        "prime239v1",
        "prime239v2",
        "prime239v3",
        "wtls6",
        "wtls7",
        "wtls8",
        "wtls9",
        "wtls12",
        "brainpoolP160r1",
        "brainpoolP160t1",
        "brainpoolP192r1",
        "brainpoolP192t1",
        "brainpoolP224t1",
        "brainpoolP256t1",
        "brainpoolP320t1",
        "brainpoolP384t1",
        "brainpoolP512t1",
        "prime256v1",
    ];

    /// Explicit parameters equal to a named curve's map to that curve in
    /// every build, `ec-custom` or not.
    #[test]
    fn explicit_named_parameters_map_to_curve_id() {
        let p256 = BoxedCurve::from_der(PARAMS[23].1).unwrap();
        assert_eq!(p256.id(), Some(CurveId::P256));
        let p224 = BoxedCurve::from_der(PARAMS[13].1).unwrap();
        assert_eq!(p224.id(), Some(CurveId::P224));
        // A key OpenSSL wrote with explicit P-256 parameters loads as a
        // P-256 key, and re-encodes with the named-curve OID.
        let key = BoxedEcdsaPrivateKey::from_sec1_pem(include_str!(
            "../../testdata/ec-explicit/key-prime256v1-explicit.pem"
        ))
        .unwrap();
        assert_eq!(key.curve(), CurveId::P256);
        let der = key.to_sec1_der();
        assert_eq!(
            BoxedEcdsaPrivateKey::from_sec1_der(&der).unwrap().curve(),
            CurveId::P256
        );
        // Without `ec-custom`, any other explicit curve is refused.
        assert_eq!(
            BoxedCurve::from_der(PARAMS[0].1).err(),
            Some(Error::InvalidInput)
        );
    }

    /// A `specifiedCurve` over `p` with order `n` (both given as values;
    /// `a = b = 0`, `G = (0, 0)` at the field width) and the cofactor
    /// INTEGER body `h`, if any. Structurally valid, so only the size
    /// checks can refuse it early.
    fn specified_curve_raw(p: &[u8], n: &[u8], h: Option<&[u8]>) -> Vec<u8> {
        use crate::der::{encode_integer, encode_octet_string, encode_sequence, oid_tlv};
        let flen = p.len();
        let mut base = alloc::vec![0x04];
        base.resize(1 + 2 * flen, 0);
        let mut body = [
            encode_integer(&[1]),
            encode_sequence(&[oid_tlv(PRIME_FIELD_OID), encode_integer(p)].concat()),
            encode_sequence(
                &[
                    encode_octet_string(&alloc::vec![0; flen]),
                    encode_octet_string(&alloc::vec![0; flen]),
                ]
                .concat(),
            ),
            encode_octet_string(&base),
            encode_integer(n),
        ]
        .concat();
        if let Some(h) = h {
            body.extend_from_slice(&encode_integer(h));
        }
        encode_sequence(&body)
    }

    /// The width check sits in front of the `BoxedUint` constructor, so an
    /// oversized INTEGER or OCTET STRING never becomes a bignum at all.
    #[test]
    fn bounded_uint_checks_width_before_construction() {
        assert_eq!(
            bounded_uint(&[0xff; 73], MAX_BITS).err(),
            Some(Error::InvalidInput)
        );
        assert_eq!(
            bounded_uint(&[0x01; 64 * 1024], MAX_BITS).err(),
            Some(Error::InvalidInput)
        );
        // Exactly at the bound, with and without a sign octet / padding.
        let max = bounded_uint(&[0xff; 72], MAX_BITS).unwrap();
        assert_eq!(max.bit_len(), MAX_BITS);
        let mut padded = alloc::vec![0u8; 64 * 1024];
        padded.extend_from_slice(&[0xff; 72]);
        let same = bounded_uint(&padded, MAX_BITS).unwrap();
        assert_eq!(same, max);
        // The padding is dropped, not carried as zero limbs.
        assert_eq!(same.limbs(), max.limbs());
        assert_eq!(bounded_uint(&[], 0).unwrap().bit_len(), 0);
        assert_eq!(bounded_uint(&[0, 0], 0).unwrap().bit_len(), 0);
        assert_eq!(bounded_uint(&[1], 0).err(), Some(Error::InvalidInput));
    }

    /// A specifiedCurve with a 64 KiB `p` and `n` and no cofactor used to
    /// run a 64 KiB × 64 KiB bit-serial division (to recover `h`) before any
    /// size check - minutes of CPU; it is now refused on the widths alone,
    /// in every build (a regression shows up as this test hanging).
    #[test]
    fn oversized_explicit_parameters_are_rejected_before_arithmetic() {
        let big = alloc::vec![0x7f; 64 * 1024];
        let small = [0x7f; 32];
        // Oversized p (the field width then makes a, b, G oversized too).
        let der = specified_curve_raw(&big, &big, None);
        assert_eq!(BoxedCurve::from_der(&der).err(), Some(Error::InvalidInput));
        // Oversized n alone, with and without a cofactor.
        let der = specified_curve_raw(&small, &big, None);
        assert_eq!(BoxedCurve::from_der(&der).err(), Some(Error::InvalidInput));
        let der = specified_curve_raw(&small, &big, Some(&[1]));
        assert_eq!(BoxedCurve::from_der(&der).err(), Some(Error::InvalidInput));
        // Oversized a (an OCTET STRING wider than the field).
        let mut der = specified_curve_raw(&small, &small, Some(&[1]));
        let at = der
            .windows(34)
            .position(|w| w[..2] == [0x04, 0x20] && w[2..] == [0; 32]);
        der[at.unwrap() + 2] = 0xff;
        assert_eq!(BoxedCurve::from_der(&der).err(), Some(Error::InvalidInput));
    }
}
