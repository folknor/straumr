//! Only named curves are supported. Explicit parameters must match one exactly.

use super::Error;
use super::curves::CurveId;
use super::weierstrass::MAX_LIMBS;
use crate::algorithm_oid;
use alloc::vec::Vec;

/// Which ECParameters grammar the surrounding key permits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcParameterFormat {
    /// RFC 5480 requires a named curve.
    NamedOnly,
    /// SEC 1 can specify a known curve explicitly.
    NamedOrExplicit,
}
type Parameter = crate::bignum::Uint<MAX_LIMBS>;

/// `ECParameters` (RFC 5480 §2.1.1 / SEC 1 v2 §C.2): the curve field of an
/// EC key's `AlgorithmIdentifier` and of a SEC1 `ECPrivateKey`.
impl CurveId {
    /// Encodes ECParameters using the named curve OID.
    pub fn to_ec_parameters_der(self) -> Vec<u8> {
        crate::der::encode_oid(self.named_curve_oid())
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
    /// Returns [`Error::Der`] for what is not valid DER,
    /// [`Error::UnsupportedCurve`] for a curve that is none of [`CurveId::ALL`]
    /// and for `implicitCurve`, which does not say which one it is, and
    /// [`Error::Malformed`] for what breaks another rule: a version or base point
    /// of another form, a missing seed, a coefficient wider than the field, or
    /// one of these curves with another cofactor.
    pub fn from_ec_parameters_der(format: EcParameterFormat, der: &[u8]) -> Result<Self, Error> {
        Self::read_parameters(format, crate::der::Reader::key(der))
    }

    pub(crate) fn read_parameters(
        format: EcParameterFormat,
        mut r: crate::der::Reader<'_>,
    ) -> Result<Self, Error> {
        use crate::der::tag;
        if format == EcParameterFormat::NamedOnly && r.peek_tag() == Some(tag::SEQUENCE) {
            return Err(Error::UnsupportedCurve);
        }
        if format == EcParameterFormat::NamedOnly || r.peek_tag() == Some(tag::OID) {
            let oid = r.read_oid()?;
            r.finish()?;
            return CurveId::from_named_curve_oid(oid).ok_or(Error::UnsupportedCurve);
        }
        if r.peek_tag() == Some(tag::NULL) {
            r.read_null()?;
            r.finish()?;
            return Err(Error::UnsupportedCurve);
        }
        let mut seq = r.read_sequence()?;
        r.finish()?;
        let version = seq.read_unsigned_integer()?.body();
        if !matches!(version, [1..=3]) {
            return Err(Error::Malformed);
        }
        let mut field = seq.read_sequence()?;
        let field_type = field.read_oid()?;
        if field_type != algorithm_oid::PRIME_FIELD {
            // What describes a curve over such a field has another type, and nobody here
            // reads that.
            return Err(Error::UnsupportedCurve);
        }
        // Bound all input widths before constructing bignums.
        let p = bounded_uint(field.read_unsigned_integer()?.body(), MAX_BITS)
            .ok_or(Error::UnsupportedCurve)?;
        field.finish()?;
        let flen = p.bit_len().div_ceil(8);
        let mut curve = seq.read_sequence()?;
        // SEC 1 §§C.1, 2.3.5 encode FieldElement at a fixed octet width, but
        // OpenSSL before 1.1.1 left out leading zeros, and b of P-521 has
        // one. Both must equal a named curve's in the end, so the width of
        // the encoding is not checked.
        let mut coefficient = || {
            let bytes = curve.read_octet_string()?;
            bounded_uint(bytes, p.bit_len()).ok_or(Error::Malformed)
        };
        let (a, b) = (coefficient()?, coefficient()?);
        if curve.peek_tag() == Some(tag::BIT_STRING) {
            // A seed may end partway through an octet. DER requires the
            // unused low bits to be zero (X.690 §§8.6, 11.2).
            let seed = curve.read_tlv(tag::BIT_STRING)?;
            if !crate::der::is_canonical_bit_string(seed) {
                return Err(crate::der::Error::Malformed.into());
            }
        } else if version != [1] {
            // SEC 1 §C.2 requires curve.seed for ecdpVer2 and ecdpVer3.
            return Err(Error::Malformed);
        }
        curve.finish()?;
        let base = seq.read_octet_string()?;
        let super::values::Sec1Point::Uncompressed { x, y } =
            super::values::Sec1Point::split(base, flen)?
        else {
            return Err(Error::Malformed);
        };
        let (gx, gy) = (Parameter::from_be_bytes(x), Parameter::from_be_bytes(y));
        let n = bounded_uint(seq.read_unsigned_integer()?.body(), MAX_BITS)
            .ok_or(Error::UnsupportedCurve)?;
        let cofactor = (seq.peek_tag() == Some(tag::INTEGER))
            .then(|| {
                seq.read_unsigned_integer()
                    .map(crate::der::UnsignedInteger::body)
            })
            .transpose()?;
        seq.finish()?;
        let curve = TABLE
            .iter()
            .position(|candidate| *candidate == [p, a, b, gx, gy, n])
            .map(|i| Self::ALL[i])
            .ok_or(Error::UnsupportedCurve)?;
        match cofactor {
            None | Some([1]) => Ok(curve),
            Some(_) => Err(Error::Malformed),
        }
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

/// The integer of the big-endian `bytes`, or `None` if it
/// is wider than `max_bits`. Strip leading zero octets and check the bit
/// width before building a `Parameter`.
fn bounded_uint(bytes: &[u8], max_bits: usize) -> Option<Parameter> {
    let (magnitude, bits) = crate::der::unsigned_magnitude(bytes);
    (bits <= max_bits).then(|| Parameter::from_be_bytes(magnitude))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::EcdsaPrivateKey;
    use crate::test_util::EXPLICIT_P256;
    use alloc::borrow::ToOwned;

    /// OpenSSL 3.5 `ecparam -param_enc explicit` output for curves without
    /// a `CurveId`.
    macro_rules! params {
        ($name:literal) => {
            (
                $name,
                // embedded: each curve name selects its matching explicit parameter fixture.
                include_bytes!(concat!("../../testdata/ec-explicit/params-", $name, ".der"))
                    as &[u8],
            )
        };
    }
    const UNSUPPORTED: &[(&str, &[u8])] = &[
        params!("secp112r1"),
        params!("secp112r2"),
        params!("secp128r1"),
        params!("secp128r2"),
        params!("prime192v2"),
        params!("prime192v3"),
        params!("prime239v1"),
        params!("prime239v2"),
        params!("prime239v3"),
        params!("wtls6"),
        params!("wtls7"),
        params!("wtls8"),
        params!("wtls9"),
        params!("wtls12"),
        params!("brainpoolP160r1"),
        params!("brainpoolP160t1"),
        params!("brainpoolP192r1"),
        params!("brainpoolP192t1"),
        params!("brainpoolP224t1"),
        params!("brainpoolP256t1"),
        params!("brainpoolP320t1"),
        params!("brainpoolP384t1"),
        params!("brainpoolP512t1"),
    ];

    #[test]
    fn explicit_parameter_inventory() {
        // Compare sorted lists so a repeated fixture fails too.
        let mut used = UNSUPPORTED
            .iter()
            .map(|&(name, _)| name)
            .collect::<Vec<_>>();
        used.sort_unstable();
        // P-256 lives with the shared fixtures. The gate pins both directories.
        let directory =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ec-explicit");
        let mut local = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter_map(|file| {
                file.strip_prefix("params-")
                    .map(|name| name.strip_suffix(".der").unwrap().to_owned())
            })
            .collect::<Vec<_>>();
        local.sort_unstable();
        assert_eq!(used, local);
    }

    /// Explicit parameters equal to a named curve's map to that curve in
    /// this build.
    #[test]
    fn explicit_named_parameters_map_to_curve_id() {
        let p256 = CurveId::from_ec_parameters_der(
            crate::ec::EcParameterFormat::NamedOrExplicit,
            EXPLICIT_P256,
        )
        .unwrap();
        assert_eq!(p256, CurveId::P256);
        // A key OpenSSL wrote with explicit P-256 parameters loads as a
        // P-256 key, and re-encodes with the named-curve OID.
        let key = crate::keys::PrivateKeyReadOptions::new()
            .pem_format(crate::keys::PrivateFormat::Sec1)
            .read_pem_as::<EcdsaPrivateKey>(include_str!(
                "../../testdata/ec-explicit/key-prime256v1-explicit.pem"
            ))
            .unwrap();
        assert_eq!(key.curve(), CurveId::P256);
        let der = key.to_sec1_der();
        assert_eq!(
            EcdsaPrivateKey::from_sec1_der(&der).unwrap().curve(),
            CurveId::P256
        );
        for (name, der) in UNSUPPORTED {
            assert_eq!(
                CurveId::from_ec_parameters_der(crate::ec::EcParameterFormat::NamedOrExplicit, der),
                Err(Error::UnsupportedCurve),
                "{name}"
            );
        }
        for &curve in CurveId::ALL {
            assert_eq!(
                CurveId::from_ec_parameters_der(
                    crate::ec::EcParameterFormat::NamedOrExplicit,
                    &curve.to_ec_parameters_der()
                ),
                Ok(curve)
            );
        }
        let mut bad = EXPLICIT_P256.to_vec();
        assert!(bad.ends_with(&[2, 1, 1]));
        let mut omitted = bad.clone();
        omitted.truncate(omitted.len() - 3);
        assert_eq!(omitted[1], 0x81);
        omitted[2] -= 3;
        assert_eq!(
            CurveId::from_ec_parameters_der(
                crate::ec::EcParameterFormat::NamedOrExplicit,
                &omitted
            ),
            Ok(CurveId::P256)
        );
        *bad.last_mut().unwrap() = 2;
        assert_eq!(
            CurveId::from_ec_parameters_der(crate::ec::EcParameterFormat::NamedOrExplicit, &bad),
            Err(Error::Malformed)
        );
    }

    /// Whoever has a key on another curve is told so, whichever way the file says it and
    /// whatever kind of key it is. Damage is still damage.
    #[test]
    fn a_curve_that_is_not_here_is_called_unsupported() {
        use crate::der::{
            algorithm_identifier, encode_bit_string, encode_context, encode_integer,
            encode_octet_string, encode_oid, encode_sequence,
        };
        use crate::keys::{AnyPublicKey, PrivateKeyError, PrivateKeyReadOptions, PublicKeyError};
        let sec1 = |parameters: Option<&[u8]>| {
            let parameters = parameters.map_or_else(Vec::new, encode_context::<0>);
            let head = [encode_integer(&[1]), encode_octet_string(&[7; 32])].concat();
            encode_sequence(&[head, parameters].concat())
        };
        let pkcs8 = |algorithm: Vec<u8>, key: Vec<u8>| {
            encode_sequence(&[encode_integer(&[0]), algorithm, encode_octet_string(&key)].concat())
        };
        let ec = |parameters: &[u8]| {
            algorithm_identifier(
                algorithm_oid::EC_PUBLIC_KEY,
                crate::der::Parameters::element(parameters).expect("one encoded parameter"),
            )
        };
        let public = |parameters: &[u8]| {
            let key = encode_bit_string(&[4; 65]);
            AnyPublicKey::from_spki_der(&encode_sequence(&[ec(parameters), key].concat()))
        };

        let named = [
            crate::oid!(1, 3, 132, 0, 10),
            crate::oid!(1, 3, 132, 0, 33),
            crate::oid!(1, 2, 156, 10197, 1, 301),
            crate::oid!(1, 3, 36, 3, 3, 2, 8, 1, 1, 7),
            crate::oid!(1, 2, 840, 10045, 3, 1, 1),
            // No standard has this one.
            crate::oid!(1, 3, 132, 0, 99, 7),
        ]
        .map(encode_oid);
        let binary = {
            let field = encode_sequence(&encode_oid(crate::oid!(1, 2, 840, 10045, 1, 2)));
            encode_sequence(&[encode_integer(&[1]), field].concat())
        };
        // The cofactor of such a curve is nobody's business either.
        let cofactor = specified_curve_raw(&[0x7f; 32], &[0x7f; 32], Some(&[4]));
        let explicit = UNSUPPORTED.iter().map(|(_, der)| *der);
        let explicit = explicit.chain([&binary[..], &cofactor]);
        for parameters in named.iter().map(Vec::as_slice).chain(explicit) {
            let unsupported = Some(Error::UnsupportedCurve);
            let read = CurveId::from_ec_parameters_der(
                crate::ec::EcParameterFormat::NamedOrExplicit,
                parameters,
            );
            assert_eq!(read.err(), unsupported, "{parameters:02x?}");
            let read = EcdsaPrivateKey::from_sec1_der(&sec1(Some(parameters)));
            assert_eq!(read.err(), unsupported, "{parameters:02x?}");
            let der = pkcs8(ec(parameters), sec1(None));
            let read =
                crate::keys::PrivateKeyReadOptions::new().read_der_as::<EcdsaPrivateKey>(&der);
            assert_eq!(
                read.err(),
                Some(PrivateKeyError::UnsupportedAlgorithm),
                "{parameters:02x?}"
            );
            let read = PrivateKeyReadOptions::new()
                .read_der(&der)
                .map(|loaded| loaded.key);
            assert_eq!(
                read.err(),
                Some(PrivateKeyError::UnsupportedAlgorithm),
                "{parameters:02x?}"
            );
            if parameters.first() == Some(&crate::der::tag::OID) {
                assert!(
                    matches!(public(parameters),Err(PublicKeyError::UnknownCurve(id)) if crate::der::encode_oid(id.oid())==parameters)
                );
            } else {
                assert_eq!(
                    public(parameters).err(),
                    Some(PublicKeyError::UnsupportedAlgorithm)
                );
            }
        }
        let implicit = crate::der::encode_null();
        assert_eq!(
            CurveId::from_ec_parameters_der(
                crate::ec::EcParameterFormat::NamedOrExplicit,
                &implicit
            ),
            Err(Error::UnsupportedCurve)
        );
        // In a public key even a curve that is known has to be named.
        assert_eq!(
            public(EXPLICIT_P256).err(),
            Some(PublicKeyError::UnsupportedAlgorithm)
        );

        use crate::der::Fault;
        use crate::der::{Error as DerError, tag};
        for (damaged, cause) in [
            (
                &[][..],
                DerError::invalid(0, tag::SEQUENCE, Fault::Truncated),
            ),
            (&[5, 1, 0], DerError::invalid(0, tag::NULL, Fault::Contents)),
            (&[5, 0, 5, 0], DerError::trailing(2)),
            (
                &[6, 1, 0x80],
                DerError::invalid(0, tag::OID, Fault::Contents),
            ),
            (
                &[2, 1, 1],
                DerError::invalid(0, tag::SEQUENCE, Fault::UnexpectedTag(tag::INTEGER)),
            ),
        ] {
            assert_eq!(
                CurveId::from_ec_parameters_der(
                    crate::ec::EcParameterFormat::NamedOrExplicit,
                    damaged
                ),
                Err(Error::Der(cause)),
                "{damaged:02x?}"
            );
        }
    }

    fn explicit_p521(version: u8, b: &[u8], seed: Option<&[u8]>) -> Vec<u8> {
        use crate::der::{
            encode_integer, encode_octet_string, encode_oid, encode_sequence, encode_tlv, tag,
        };
        use straumr_test_base::from_hex_vec as hex;
        let c = CurveId::P521.params();
        let field = encode_sequence(
            &[
                encode_oid(algorithm_oid::PRIME_FIELD),
                encode_integer(&hex(c.p)),
            ]
            .concat(),
        );
        let mut curve = encode_octet_string(&hex(c.a));
        curve.extend(encode_octet_string(b));
        if let Some(bits) = seed {
            curve.extend(encode_tlv(tag::Tag::BIT_STRING, bits));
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
        let b = straumr_test_base::from_hex_vec(CurveId::P521.params().b);
        assert_eq!(b[0], 0);
        let parse = |b: &[u8]| {
            CurveId::from_ec_parameters_der(
                crate::ec::EcParameterFormat::NamedOrExplicit,
                &explicit_p521(1, b, None),
            )
        };
        assert_eq!(parse(&b), Ok(CurveId::P521));
        assert_eq!(parse(&b[1..]), Ok(CurveId::P521));
        assert_eq!(parse(&[&[0][..], &b].concat()), Ok(CurveId::P521));
        // Only leading zeros are free: any other value is another curve.
        for other in [&b[2..], &b[..b.len() - 1], &[]] {
            assert_eq!(parse(other), Err(Error::UnsupportedCurve), "{other:x?}");
        }
        // As wide as the prime is another curve too, and wider is no element of its field.
        for (top, error) in [(1, Error::UnsupportedCurve), (2, Error::Malformed)] {
            let other = [&[top][..], &b[1..]].concat();
            assert_eq!(parse(&other), Err(error), "{top}");
        }
    }

    #[test]
    fn explicit_seed_is_a_der_bit_string() {
        let b = straumr_test_base::from_hex_vec(CurveId::P521.params().b);
        let parse = |seed: &[u8]| {
            CurveId::from_ec_parameters_der(
                crate::ec::EcParameterFormat::NamedOrExplicit,
                &explicit_p521(1, &b, Some(seed)),
            )
        };
        assert_eq!(parse(&[3, 0xf8]), Ok(CurveId::P521));
        for bad in [&[][..], &[1], &[8, 0], &[3, 0xf9]] {
            let refused = Err(Error::Der(crate::der::Error::Malformed));
            assert_eq!(parse(bad), refused, "{bad:?}");
        }
    }

    #[test]
    fn explicit_versions_two_and_three_require_a_seed() {
        let b = straumr_test_base::from_hex_vec(CurveId::P521.params().b);
        for version in [2, 3] {
            let parse = |seed| {
                CurveId::from_ec_parameters_der(
                    crate::ec::EcParameterFormat::NamedOrExplicit,
                    &explicit_p521(version, &b, seed),
                )
            };
            assert_eq!(parse(Some(&[0, 42])), Ok(CurveId::P521));
            assert_eq!(parse(None), Err(Error::Malformed));
        }
    }

    /// A `specifiedCurve` over `p` with order `n` (both given as values;
    /// `a = b = 0`, `G = (0, 0)` at the field width) and the cofactor
    /// INTEGER body `h`, if any. Structurally valid, so only the size
    /// checks can refuse it early.
    fn specified_curve_raw(p: &[u8], n: &[u8], h: Option<&[u8]>) -> Vec<u8> {
        use crate::der::{encode_integer, encode_octet_string, encode_oid, encode_sequence};
        let flen = p.len();
        let mut base = alloc::vec![0x04];
        base.resize(1 + 2 * flen, 0);
        let mut body = [
            encode_integer(&[1]),
            encode_sequence(&[encode_oid(algorithm_oid::PRIME_FIELD), encode_integer(p)].concat()),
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
        assert_eq!(bounded_uint(&[0xff; 73], MAX_BITS), None);
        assert_eq!(bounded_uint(&[0x01; 64 * 1024], MAX_BITS), None);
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
        assert_eq!(bounded_uint(&[1], 0), None);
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
            CurveId::from_ec_parameters_der(crate::ec::EcParameterFormat::NamedOrExplicit, &der)
                .err(),
            Some(Error::UnsupportedCurve)
        );
        // Oversized n alone, with and without a cofactor.
        for cofactor in [None, Some(&[1][..])] {
            let der = specified_curve_raw(&small, &big, cofactor);
            assert_eq!(
                CurveId::from_ec_parameters_der(
                    crate::ec::EcParameterFormat::NamedOrExplicit,
                    &der
                )
                .err(),
                Some(Error::UnsupportedCurve)
            );
        }
        // Oversized a (an OCTET STRING wider than the field).
        let mut der = specified_curve_raw(&small, &small, Some(&[1]));
        let at = der
            .windows(34)
            .position(|w| w[..2] == [0x04, 0x20] && w[2..] == [0; 32]);
        der[at.unwrap() + 2] = 0xff;
        assert_eq!(
            CurveId::from_ec_parameters_der(crate::ec::EcParameterFormat::NamedOrExplicit, &der)
                .err(),
            Some(Error::Malformed)
        );
    }
}
