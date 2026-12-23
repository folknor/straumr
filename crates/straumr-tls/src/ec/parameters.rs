//! Only named curves are supported. Explicit parameters must match one exactly.

use super::Error;
use super::curves::CurveId;
use super::weierstrass::MAX_LIMBS;
use alloc::vec::Vec;

type Parameter = crate::bignum::Uint<MAX_LIMBS>;

/// `prime-field` (`1.2.840.10045.1.1`), the X9.62 `FieldID` type of a curve
/// over `F_p`.
const PRIME_FIELD_OID: &[u64] = &[1, 2, 840, 10045, 1, 1];

/// `ECParameters` (RFC 5480 §2.1.1 / SEC 1 v2 §C.2): the curve field of an
/// EC key's `AlgorithmIdentifier` and of a SEC1 `ECPrivateKey`.
impl CurveId {
    /// Encodes ECParameters using the named curve OID.
    pub fn to_ec_parameters_der(self) -> Vec<u8> {
        crate::der::oid_tlv(self.named_curve_oid())
    }

    /// Parses a DER `ECParameters`: a `namedCurve` OID this crate knows, or
    /// a `specifiedCurve` over a prime field (versions 1-3). Coefficients
    /// are compared by value, whatever their number of leading zero octets.
    /// The base point must be uncompressed.
    /// Versions 2 and 3 require a seed. Its BIT STRING encoding is checked
    /// but its value is ignored when matching a named curve.
    /// Every supported curve has cofactor one. If present it must agree.
    /// Field and order widths are bounded before constructing bignums.
    ///
    /// Returns [`Error::Malformed`] for a structural error, an unknown OID
    /// or `implicitCurve`, and [`Error::InvalidInput`] for parameters that
    /// fail validation or do not match a named curve.
    pub fn from_ec_parameters_der(der: &[u8]) -> Result<Self, Error> {
        use crate::der::{Reader, parse_oid, tag};
        let mal = |_| Error::Malformed;
        let mut r = Reader::new(der);
        if r.peek_tag() == Some(tag::OID) {
            let arcs = parse_oid(r.read_oid().map_err(mal)?).map_err(mal)?;
            r.finish().map_err(mal)?;
            return CurveId::from_named_curve_oid(&arcs).ok_or(Error::Malformed);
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
        // Bound all input widths before constructing bignums.
        let p = bounded_uint(field.read_unsigned_integer_bytes().map_err(mal)?, MAX_BITS)?;
        field.finish().map_err(mal)?;
        let flen = p.bit_len().div_ceil(8);
        let mut curve = seq.read_sequence().map_err(mal)?;
        // SEC 1 §§C.1, 2.3.5 encode FieldElement at a fixed octet width, but
        // OpenSSL before 1.1.1 left out leading zeros, and b of P-521 has
        // one. Both must equal a named curve's in the end, so the width of
        // the encoding is not checked.
        let a = bounded_uint(curve.read_octet_string().map_err(mal)?, p.bit_len())?;
        let b = bounded_uint(curve.read_octet_string().map_err(mal)?, p.bit_len())?;
        if curve.peek_tag() == Some(tag::BIT_STRING) {
            // A seed may end partway through an octet. DER requires the
            // unused low bits to be zero (X.690 §§8.6, 11.2).
            match curve.read_tlv(tag::BIT_STRING).map_err(mal)? {
                [0, ..] => {}
                [unused @ 1..=7, .., last] if last & ((1u8 << unused) - 1) == 0 => {}
                _ => return Err(Error::Malformed),
            }
        } else if version != [1] {
            // SEC 1 §C.2 requires curve.seed for ecdpVer2 and ecdpVer3.
            return Err(Error::Malformed);
        }
        curve.finish().map_err(mal)?;
        let base = seq.read_octet_string().map_err(mal)?;
        let (gx, gy) = match base {
            [0x04, xy @ ..] if xy.len() == 2 * flen => (
                Parameter::from_be_bytes(&xy[..flen]),
                Parameter::from_be_bytes(&xy[flen..]),
            ),
            _ => return Err(Error::Malformed),
        };
        let n = bounded_uint(seq.read_unsigned_integer_bytes().map_err(mal)?, MAX_BITS)?;
        if seq.peek_tag() == Some(tag::INTEGER)
            && seq.read_unsigned_integer_bytes().map_err(mal)? != [1]
        {
            return Err(Error::InvalidInput);
        }
        seq.finish().map_err(mal)?;
        TABLE
            .iter()
            .position(|candidate| *candidate == [p, a, b, gx, gy, n])
            .map(|i| Self::ALL[i])
            .ok_or(Error::InvalidInput)
    }
}

// Decode the named constants at compile time, once for each curve.
const fn parameters(id: CurveId) -> [Parameter; 6] {
    let c = id.params();
    [
        Parameter::from_be_hex_const(c.p),
        Parameter::from_be_hex_const(c.a),
        Parameter::from_be_hex_const(c.b),
        Parameter::from_be_hex_const(c.gx),
        Parameter::from_be_hex_const(c.gy),
        Parameter::from_be_hex_const(c.n),
    ]
}
const TABLE: [[Parameter; 6]; CurveId::ALL.len()] = {
    let mut t = [[Parameter::ZERO; 6]; CurveId::ALL.len()];
    let mut i = 0;
    while i < CurveId::ALL.len() {
        t[i] = parameters(CurveId::ALL[i]);
        i += 1;
    }
    t
};

const MAX_BITS: usize = 64 * MAX_LIMBS;

/// The integer of the big-endian `bytes`, or [`Error::InvalidInput`] if it
/// is wider than `max_bits`. Strip leading zero octets and check the bit
/// width before building a `Parameter`.
fn bounded_uint(bytes: &[u8], max_bits: usize) -> Result<Parameter, Error> {
    let (magnitude, bits) = crate::der::unsigned_magnitude(bytes);
    if bits > max_bits {
        return Err(Error::InvalidInput);
    }
    Ok(Parameter::from_be_bytes(magnitude))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::BoxedEcdsaPrivateKey;

    /// OpenSSL 3.5 `ecparam -param_enc explicit` output for curves without
    /// a `CurveId`, plus prime256v1 (P-256).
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
    /// this build.
    #[test]
    fn explicit_named_parameters_map_to_curve_id() {
        let p256 = CurveId::from_ec_parameters_der(PARAMS[23].1).unwrap();
        assert_eq!(p256, CurveId::P256);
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
        for (name, der) in &PARAMS[..23] {
            assert_eq!(
                CurveId::from_ec_parameters_der(der),
                Err(Error::InvalidInput),
                "{name}"
            );
        }
        for &curve in CurveId::ALL {
            assert_eq!(
                CurveId::from_ec_parameters_der(&curve.to_ec_parameters_der()),
                Ok(curve)
            );
        }
        let mut bad = PARAMS[23].1.to_vec();
        assert!(bad.ends_with(&[2, 1, 1]));
        let mut omitted = bad.clone();
        omitted.truncate(omitted.len() - 3);
        assert_eq!(omitted[1], 0x81);
        omitted[2] -= 3;
        assert_eq!(CurveId::from_ec_parameters_der(&omitted), Ok(CurveId::P256));
        *bad.last_mut().unwrap() = 2;
        assert_eq!(
            CurveId::from_ec_parameters_der(&bad),
            Err(Error::InvalidInput)
        );
    }

    fn explicit_p521(version: u8, b: &[u8], seed: Option<&[u8]>) -> Vec<u8> {
        use crate::der::{
            encode_integer, encode_octet_string, encode_sequence, encode_tlv, oid_tlv, tag,
        };
        use crate::test_util::from_hex_vec as hex;
        let c = CurveId::P521.params();
        let field =
            encode_sequence(&[oid_tlv(PRIME_FIELD_OID), encode_integer(&hex(c.p))].concat());
        let mut curve = encode_octet_string(&hex(c.a));
        curve.extend(encode_octet_string(b));
        if let Some(bits) = seed {
            curve.extend(encode_tlv(tag::BIT_STRING, bits));
        }
        let base = [alloc::vec![4], hex(c.gx), hex(c.gy)].concat();
        encode_sequence(
            &[
                encode_integer(&[version]),
                field,
                encode_sequence(&curve),
                encode_octet_string(&base),
                encode_integer(&hex(c.n)),
            ]
            .concat(),
        )
    }

    /// OpenSSL before 1.1.1 wrote b of P-521 without its leading zero.
    #[test]
    fn explicit_coefficients_are_compared_by_value() {
        let b = crate::test_util::from_hex_vec(CurveId::P521.params().b);
        assert_eq!(b[0], 0);
        let parse = |b: &[u8]| CurveId::from_ec_parameters_der(&explicit_p521(1, b, None));
        assert_eq!(parse(&b), Ok(CurveId::P521));
        assert_eq!(parse(&b[1..]), Ok(CurveId::P521));
        assert_eq!(parse(&[&[0][..], &b].concat()), Ok(CurveId::P521));
        // Only leading zeros are free: any other value is another curve.
        for other in [&b[2..], &b[..b.len() - 1], &[]] {
            assert_eq!(parse(other), Err(Error::InvalidInput), "{other:x?}");
        }
        let wider = [&[1][..], &b[1..]].concat();
        assert_eq!(parse(&wider), Err(Error::InvalidInput));
    }

    #[test]
    fn explicit_seed_is_a_der_bit_string() {
        let b = crate::test_util::from_hex_vec(CurveId::P521.params().b);
        let parse =
            |seed: &[u8]| CurveId::from_ec_parameters_der(&explicit_p521(1, &b, Some(seed)));
        assert_eq!(parse(&[3, 0xf8]), Ok(CurveId::P521));
        for bad in [&[][..], &[1], &[8, 0], &[3, 0xf9]] {
            assert_eq!(parse(bad), Err(Error::Malformed), "{bad:?}");
        }
    }

    #[test]
    fn explicit_versions_two_and_three_require_a_seed() {
        let b = crate::test_util::from_hex_vec(CurveId::P521.params().b);
        for version in [2, 3] {
            let parse = |seed| CurveId::from_ec_parameters_der(&explicit_p521(version, &b, seed));
            assert_eq!(parse(Some(&[0, 42])), Ok(CurveId::P521));
            assert_eq!(parse(None), Err(Error::Malformed));
        }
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

    /// The width check sits in front of the `Parameter` constructor, so an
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
        assert_eq!(same.as_limbs().len(), MAX_LIMBS);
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
        assert_eq!(
            CurveId::from_ec_parameters_der(&der).err(),
            Some(Error::InvalidInput)
        );
        // Oversized n alone, with and without a cofactor.
        let der = specified_curve_raw(&small, &big, None);
        assert_eq!(
            CurveId::from_ec_parameters_der(&der).err(),
            Some(Error::InvalidInput)
        );
        let der = specified_curve_raw(&small, &big, Some(&[1]));
        assert_eq!(
            CurveId::from_ec_parameters_der(&der).err(),
            Some(Error::InvalidInput)
        );
        // Oversized a (an OCTET STRING wider than the field).
        let mut der = specified_curve_raw(&small, &small, Some(&[1]));
        let at = der
            .windows(34)
            .position(|w| w[..2] == [0x04, 0x20] && w[2..] == [0; 32]);
        der[at.unwrap() + 2] = 0xff;
        assert_eq!(
            CurveId::from_ec_parameters_der(&der).err(),
            Some(Error::InvalidInput)
        );
    }
}
