//! Algorithm-agnostic public keys and PKIX `SubjectPublicKeyInfo` (SPKI)
//! import/export.

use alloc::string::String;
use alloc::vec::Vec;

use super::{Codec, Fixed};
use super::{PssParamsError, PssRestriction, PssRule, SubjectPublicKeyInfo};
use crate::der::{PemLabel, encode_bit_string, encode_sequence, pem_decode, pem_encode};
use crate::ec::{CurveId, EcPublicKey, X25519PublicKey};
use crate::rsa::PssParams;
use crate::rsa::{ModulusSizes, RsaPublicKey};
#[cfg(test)]
use crate::{algorithm_oid, der::algorithm_identifier};

const SPKI_LABEL: PemLabel = PemLabel::PublicKey;

/// An unrecognized public identifier. Inspect it explicitly. Diagnostics
/// never format arcs supplied by the peer.
#[derive(Clone, PartialEq, Eq)]
pub struct UnknownOid(alloc::sync::Arc<crate::der::OidBuf>);
impl From<crate::der::Oid<'_>> for UnknownOid {
    fn from(oid: crate::der::Oid<'_>) -> Self {
        Self(alloc::sync::Arc::new(oid.into()))
    }
}
impl UnknownOid {
    /// The identifier as read, including arcs of arbitrary size.
    pub fn oid(&self) -> crate::der::Oid<'_> {
        self.0.as_oid()
    }
}
impl core::fmt::Debug for UnknownOid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnknownOid").finish_non_exhaustive()
    }
}

/// Why a public key cannot be read or used.
///
/// Closed on purpose, unlike most errors here: whoever says what a certificate is refused
/// for has to have an answer for each of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyError {
    /// It is not valid DER, or there is no PEM block of a public key.
    Der(crate::der::Error),
    /// The RSA key is not well formed, or outside the limits that were asked for.
    Rsa(crate::rsa::Error),
    /// The point of the elliptic curve key is malformed or not on the curve.
    Ec(crate::ec::Error),
    /// The ML-DSA public key is invalid for the named parameter set.
    MlDsa(crate::mldsa::Error),
    /// A key of a kind, on a curve or with PSS parameters that are not supported, or one
    /// that cannot be used for what was asked.
    UnsupportedAlgorithm,
    /// The SPKI algorithm is unknown.
    UnknownAlgorithm(UnknownOid),
    /// The named elliptic curve is unknown.
    UnknownCurve(UnknownOid),
    /// Unsupported hash or mask algorithm in PSS parameters.
    PssAlgorithm,
    /// The parameters that an RSASSA-PSS key is restricted to break this rule.
    PssParameters(PssRule),
    /// The X25519 key does not have 32 octets.
    X25519Length,
}

impl From<PssParamsError> for PublicKeyError {
    fn from(error: PssParamsError) -> Self {
        match error {
            PssParamsError::Der(cause) => Self::Der(cause),
            PssParamsError::UnsupportedAlgorithm => Self::PssAlgorithm,
            PssParamsError::Rule(rule) => Self::PssParameters(rule),
        }
    }
}

impl core::fmt::Display for PublicKeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Der(_) => "the public key cannot be read",
            Self::Rsa(_) => "the RSA public key cannot be used",
            Self::Ec(_) => "the elliptic curve public key cannot be used",
            Self::MlDsa(_) => "the ML-DSA public key cannot be used",
            Self::PssAlgorithm => "unsupported RSA-PSS hash or mask algorithm",
            Self::UnknownAlgorithm(_) => "unknown public key algorithm",
            Self::UnknownCurve(_) => "unknown named public key curve",
            Self::UnsupportedAlgorithm => "public key algorithm or parameters not supported",
            Self::PssParameters(rule) => {
                return write!(f, "the RSASSA-PSS parameters of the public key {rule}");
            }
            Self::X25519Length => "the X25519 public key does not have 32 octets",
        })
    }
}

impl core::error::Error for PublicKeyError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::Rsa(cause) => Some(cause),
            Self::Ec(cause) => Some(cause),
            Self::MlDsa(cause) => Some(cause),
            Self::PssAlgorithm
            | Self::UnknownAlgorithm(_)
            | Self::UnknownCurve(_)
            | Self::UnsupportedAlgorithm
            | Self::PssParameters(_)
            | Self::X25519Length => None,
        }
    }
}
impl straumr_base::QuotesNobody for PublicKeyError {}

/// A public key whose algorithm is determined at runtime - the form recovered
/// from a certificate or a PKIX SPKI document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyPublicKey {
    /// An RSA public key (runtime-sized) certified as `rsaEncryption`.
    Rsa(RsaPublicKey),
    /// An RSA public key certified as `id-RSASSA-PSS` (RFC 4055 §1.2): the
    /// key may only be used with RSASSA-PSS, never PKCS#1 v1.5 or RSA
    /// encryption, and only with parameters that the [`PssRestriction`]
    /// permits. A key without a restriction may also be used with the SHAKE
    /// forms of RFC 8702. It re-encodes as `id-RSASSA-PSS`, with
    /// parameters if it had any.
    RsaPss(RsaPublicKey, PssRestriction),
    /// An ECDSA public key on one of the supported curves.
    Ecdsa(EcPublicKey),
    /// An X25519 key-agreement public key.
    X25519(X25519PublicKey),
    /// An RFC 9881 ML-DSA verification key.
    MlDsa(crate::mldsa::MlDsaPublicKey),
}

impl AnyPublicKey {
    /// Encodes the key as a PKIX `SubjectPublicKeyInfo` DER structure.
    pub fn to_spki_der(&self) -> Vec<u8> {
        let algorithm = match self {
            Self::Rsa(_) => Fixed::Rsa.fixed(),
            Self::RsaPss(_, restriction) => Codec::pss(*restriction),
            Self::Ecdsa(k) => Codec::ec(k.curve()),
            Self::X25519(_) => Fixed::X25519.fixed(),
            Self::MlDsa(k) => Fixed::MlDsa(k.parameter_set()).fixed(),
        };
        spki(algorithm.into_bytes(), &self.bits())
    }
    /// Keeps what each verification with the key would work out again, for a key that verifies
    /// many signatures, such as that of an authority. Only ML-DSA has such work, see
    /// [`MlDsaPublicKey::for_reuse`] for the memory it takes, and when. Other keys stay as they are.
    #[must_use]
    pub fn for_reuse(self) -> Self {
        match self {
            Self::MlDsa(k) => Self::MlDsa(k.for_reuse()),
            Self::Rsa(_) | Self::RsaPss(..) | Self::Ecdsa(_) | Self::X25519(_) => self,
        }
    }
    fn bits(&self) -> Vec<u8> {
        match self {
            Self::Rsa(k) | Self::RsaPss(k, _) => k.to_pkcs1_der(),
            Self::Ecdsa(k) => k.to_sec1(),
            Self::X25519(k) => k.as_bytes().to_vec(),
            Self::MlDsa(k) => k.as_bytes().to_vec(),
        }
    }
    pub(super) fn matches_bits(&self, bits: &[u8]) -> bool {
        bits == self.bits() || matches!(self, Self::Ecdsa(k) if bits == k.compressed_sec1())
    }

    /// Writes a PUBLIC KEY document.
    pub fn to_spki_pem(&self) -> String {
        pem_encode(SPKI_LABEL, &self.to_spki_der())
    }

    /// Parses a PKIX `SubjectPublicKeyInfo` DER structure.
    ///
    /// The `AlgorithmIdentifier.parameters` field is validated per
    /// algorithm (RFC 5280 §4.1.1.2 / §4.1.2.7, RFC 4055 §2.1, RFC 8410):
    ///
    /// * `rsaEncryption` - explicit NULL required.
    /// * `id-RSASSA-PSS` - parameters absent (an unrestricted PSS key) or
    ///   one strict `RSASSA-PSS-params` SEQUENCE naming a SHA-256/384/512
    ///   digest for both the hash and MGF1 (any other digest, including the
    ///   SHA-1 DER default, is [`PublicKeyError::PssAlgorithm`]); yields
    ///   [`AnyPublicKey::RsaPss`] with the [`PssRestriction`] preserved.
    /// * `id-ecPublicKey` - the OID of a named curve. A curve that this crate does not know is
    ///   [`PublicKeyError::UnknownCurve`]. Explicit parameters give [`PublicKeyError::UnsupportedAlgorithm`].
    /// * `id-X25519` and ML-DSA (RFC 9881) - no parameters.
    ///
    /// Any other algorithm, `id-Ed25519` among them, is
    /// [`PublicKeyError::UnknownAlgorithm`].
    pub fn from_spki_der(der: &[u8]) -> Result<Self, PublicKeyError> {
        Self::from_spki_der_with_rsa_sizes(der, ModulusSizes::DEFAULT)
    }

    /// Decode an RSA key of any size that is supported, for a caller applying its own
    /// strength policy. Admission must happen before authentication.
    pub fn parse_spki(der: &[u8]) -> Result<Self, PublicKeyError> {
        Self::from_spki_der_with_rsa_sizes(der, ModulusSizes::SUPPORTED)
    }

    /// [`from_spki_der`](Self::from_spki_der) with the modulus of an RSA key
    /// (`rsaEncryption` or `id-RSASSA-PSS`) among `sizes` instead of
    /// [`ModulusSizes::DEFAULT`]. [`ModulusSizes::SUPPORTED`] reads keys down to 256
    /// bits, for legacy / test material such as 512-bit certificates. Every
    /// other check is unchanged.
    ///
    /// Whether a key of that size is strong enough is then for the caller to
    /// decide. Verifying a signature with it demands no strength.
    pub fn from_spki_der_with_rsa_sizes(
        der: &[u8],
        sizes: ModulusSizes,
    ) -> Result<Self, PublicKeyError> {
        Self::decode(SubjectPublicKeyInfo::from_der(der)?, sizes)
    }
    fn decode(spki: SubjectPublicKeyInfo<'_>, sizes: ModulusSizes) -> Result<Self, PublicKeyError> {
        let rsa = || RsaPublicKey::read_pkcs1(spki.bits(), sizes);

        let (algorithm, key) = (spki.algorithm(), spki.key());
        let codec = Codec::of(algorithm.oid())
            .ok_or_else(|| PublicKeyError::UnknownAlgorithm(UnknownOid::from(algorithm.oid())))?;
        if let Codec::Fixed(fixed) = codec {
            fixed.check_fixed(algorithm)?;
        }
        match codec {
            Codec::Fixed(Fixed::Rsa) => Ok(Self::Rsa(rsa()?)),
            Codec::RsaPss => {
                // RFC 4055 §1.2: a key without parameters goes with any.
                let restriction = match algorithm.raw_parameters() {
                    None => PssRestriction::Unrestricted,
                    Some(_) => {
                        PssRestriction::Restricted(PssParams::from_algorithm(&algorithm)?.minimum())
                    }
                };
                Ok(AnyPublicKey::RsaPss(rsa()?, restriction))
            }
            Codec::Ec => {
                let mut field = algorithm.parameters();
                if field.peek_tag() == Some(crate::der::tag::SEQUENCE) {
                    return Err(PublicKeyError::UnsupportedAlgorithm);
                }
                let oid = field.read_oid()?;
                field.finish()?;
                let curve = CurveId::from_named_curve_oid(oid)
                    .ok_or_else(|| PublicKeyError::UnknownCurve(UnknownOid::from(oid)))?;
                Ok(Self::Ecdsa(EcPublicKey::from_sec1(curve, key)?))
            }
            Codec::Fixed(Fixed::MlDsa(set)) => {
                Ok(Self::MlDsa(MlDsaPublicKey::from_bytes(set, key)?))
            }
            Codec::Fixed(Fixed::X25519) => {
                let Ok(bytes) = <[u8; 32]>::try_from(key) else {
                    return Err(PublicKeyError::X25519Length);
                };
                Ok(AnyPublicKey::X25519(X25519PublicKey::from_bytes(bytes)))
            }
        }
    }

    /// Parses a PKIX PEM public key.
    pub fn from_spki_pem(pem: &str) -> Result<Self, PublicKeyError> {
        Self::from_spki_der(&pem_decode(pem, SPKI_LABEL)?)
    }

    /// [`from_spki_pem`](Self::from_spki_pem) with an RSA modulus among `sizes`, as
    /// [`from_spki_der_with_rsa_sizes`](Self::from_spki_der_with_rsa_sizes).
    pub fn from_spki_pem_with_rsa_sizes(
        pem: &str,
        sizes: ModulusSizes,
    ) -> Result<Self, PublicKeyError> {
        Self::from_spki_der_with_rsa_sizes(&pem_decode(pem, SPKI_LABEL)?, sizes)
    }
}

fn spki(algorithm: Vec<u8>, bits: &[u8]) -> Vec<u8> {
    encode_sequence(&[algorithm, encode_bit_string(bits)].concat())
}
impl EcPublicKey {
    /// Writes an SPKI using the compressed SEC 1 point.
    pub fn compressed_spki_der(&self) -> Vec<u8> {
        spki(
            Codec::ec(self.curve()).into_bytes(),
            &self.compressed_sec1(),
        )
    }
}
impl RsaPublicKey {
    /// Encodes the key as a PKCS#1 PEM document (`-----BEGIN RSA PUBLIC KEY-----`).
    pub fn to_pkcs1_pem(&self) -> String {
        pem_encode(PemLabel::RsaPublicKey, &self.to_pkcs1_der())
    }

    /// Decodes a PKCS#1 PEM public key.
    pub fn from_pkcs1_pem(pem: &str) -> Result<Self, PublicKeyError> {
        Self::from_pkcs1_pem_with_sizes(pem, ModulusSizes::DEFAULT)
    }

    /// [`from_pkcs1_pem`](Self::from_pkcs1_pem) with a modulus among `sizes`.
    pub fn from_pkcs1_pem_with_sizes(
        pem: &str,
        sizes: ModulusSizes,
    ) -> Result<Self, PublicKeyError> {
        Self::from_pkcs1_der_with_sizes(&pem_decode(pem, PemLabel::RsaPublicKey)?, sizes)
            .map_err(Into::into)
    }
}

use crate::mldsa::MlDsaPublicKey;
impl MlDsaPublicKey {
    /// Read an RFC 9881 SPKI, rejecting other identifiers before decoding their keys.
    pub fn from_spki_der(bytes: &[u8]) -> Result<Self, PublicKeyError> {
        let spki = SubjectPublicKeyInfo::from_der(bytes)?;
        let oid = spki.algorithm().oid();
        let codec = Codec::of(oid)
            .ok_or_else(|| PublicKeyError::UnknownAlgorithm(UnknownOid::from(oid)))?;
        if !matches!(codec, Codec::Fixed(Fixed::MlDsa(_))) {
            return Err(PublicKeyError::UnsupportedAlgorithm);
        }
        match AnyPublicKey::decode(spki, ModulusSizes::DEFAULT)? {
            AnyPublicKey::MlDsa(k) => Ok(k),
            _ => unreachable!("ML-DSA identifier"),
        }
    }
    /// RFC 9881 SPKI with absent parameters.
    pub fn to_spki_der(&self) -> Vec<u8> {
        spki(
            Fixed::MlDsa(self.parameter_set()).fixed().into_bytes(),
            self.as_bytes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::{Oid, Reader, encode_integer, encode_oid};
    use crate::ec::EcdsaPrivateKey;
    use crate::hash::HashId;
    use crate::test_util::rsa_test_key_a;

    #[test]
    fn unknown_oids_are_available_only_by_explicit_request() {
        let oid = Oid::from_body(&[42; 4096]).unwrap();
        for (alg, is_curve) in [
            (encode_oid(oid), false),
            (
                [encode_oid(algorithm_oid::EC_PUBLIC_KEY), encode_oid(oid)].concat(),
                true,
            ),
        ] {
            let der = spki(encode_sequence(&alg), &[]);
            let error = AnyPublicKey::from_spki_der(&der).unwrap_err();
            assert!(alloc::format!("{error:?} {error}").len() < 128);
            match error {
                PublicKeyError::UnknownAlgorithm(id) if !is_curve => assert_eq!(id.oid(), oid),
                PublicKeyError::UnknownCurve(id) if is_curve => assert_eq!(id.oid(), oid),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn public_named_curve_oids_match_curve_registry() {
        for (curve, oid) in [
            (CurveId::P256, algorithm_oid::PRIME256V1),
            (CurveId::P384, algorithm_oid::SECP384R1),
            (CurveId::P521, algorithm_oid::SECP521R1),
        ] {
            assert_eq!(curve.named_curve_oid(), oid);
        }
    }

    #[test]
    fn spki_keeps_size_and_encoding_errors_distinct() {
        let spki =
            |alg: Vec<u8>, bits: &[u8]| encode_sequence(&[alg, encode_bit_string(bits)].concat());
        let rsa = |key: &[u8]| {
            AnyPublicKey::from_spki_der(&spki(
                algorithm_identifier(algorithm_oid::RSA_ENCRYPTION, crate::der::Parameters::Null),
                key,
            ))
            .err()
        };
        let huge = encode_sequence(&[encode_integer(&[0xff; 2500]), encode_integer(&[3])].concat());
        assert_eq!(
            rsa(&huge),
            Some(PublicKeyError::Rsa(crate::rsa::Error::ModulusBits {
                bits: 20000,
                allowed: ModulusSizes::DEFAULT
            }))
        );
        assert!(matches!(
            rsa(&huge[..huge.len() - 1]),
            Some(PublicKeyError::Der(_))
        ));
        let ec = |point: &[u8]| {
            AnyPublicKey::from_spki_der(&spki(
                encode_sequence(
                    &[
                        encode_oid(algorithm_oid::EC_PUBLIC_KEY),
                        encode_oid(algorithm_oid::PRIME256V1),
                    ]
                    .concat(),
                ),
                point,
            ))
            .err()
        };
        let mut point = [0; 65];
        point[0] = 4;
        assert_eq!(
            ec(&point),
            Some(PublicKeyError::Ec(crate::ec::Error::InvalidPoint))
        );
        assert_eq!(
            ec(&point[..64]),
            Some(PublicKeyError::Ec(crate::ec::Error::PointLength))
        );
    }

    #[test]
    fn rsa_spki_roundtrip() {
        let pk = rsa_test_key_a().public_key().clone();
        let mut n = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n).unwrap();
        let mut e = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e).unwrap();
        let key = RsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n),
            crate::bignum::BoxedUint::from_be_bytes(&e),
        )
        .unwrap();
        let any = AnyPublicKey::Rsa(key);

        let pem = any.to_spki_pem();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        match AnyPublicKey::from_spki_pem(&pem).unwrap() {
            AnyPublicKey::Rsa(k) => assert_eq!(k.modulus().bit_len(), 2048),
            _ => panic!("expected RSA"),
        }
    }

    #[test]
    fn ec_spki_roundtrip() {
        for &curve in CurveId::ALL {
            let mut rng = crate::test_util::drbg(b"spki-ec", b"n");
            let sk = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            let der = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
            let AnyPublicKey::Ecdsa(parsed) = AnyPublicKey::from_spki_der(&der).unwrap() else {
                panic!("expected ECDSA");
            };
            assert_eq!(parsed.curve(), curve);
            assert_eq!(parsed.to_sec1(), sk.public_key().to_sec1());
            assert_eq!(AnyPublicKey::Ecdsa(parsed).to_spki_der(), der);
        }
    }

    // RFC 3279 §2.3.1 - rsaEncryption REQUIRES explicit NULL
    // parameters in the AlgorithmIdentifier. An SPKI that places an
    // ECParameters OID (or any other tag) where NULL belongs must be
    // rejected. id-X25519 likewise requires NO parameters; id-ecPublicKey
    // requires exactly the namedCurve OID and nothing trailing.
    #[test]
    fn spki_rsa_requires_null_params() {
        use crate::der::{encode_bit_string, encode_oid, encode_sequence};

        // Build a real RSA public-key BIT STRING from the test key.
        let pk = rsa_test_key_a().public_key().clone();
        let mut n_bytes = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n_bytes).unwrap();
        let mut e_bytes = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e_bytes).unwrap();
        let key = RsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n_bytes),
            crate::bignum::BoxedUint::from_be_bytes(&e_bytes),
        )
        .unwrap();
        let pkcs1 = key.to_pkcs1_der();
        let key_bits = encode_bit_string(&pkcs1);

        // (a) rsaEncryption with NULL params - sanity: parses fine.
        let algid_ok = encode_sequence(
            &[
                encode_oid(algorithm_oid::RSA_ENCRYPTION),
                crate::der::encode_null(),
            ]
            .concat(),
        );
        let spki_ok = encode_sequence(&[algid_ok, key_bits.clone()].concat());
        assert!(AnyPublicKey::from_spki_der(&spki_ok).is_ok());

        // (b) rsaEncryption with a non-NULL parameter (e.g. an OID where
        //     NULL belongs). Must be rejected.
        let algid_bad = encode_sequence(
            &[
                encode_oid(algorithm_oid::RSA_ENCRYPTION),
                encode_oid(algorithm_oid::PRIME256V1),
            ]
            .concat(),
        );
        let spki_bad = encode_sequence(&[algid_bad, key_bits.clone()].concat());
        assert!(AnyPublicKey::from_spki_der(&spki_bad).is_err());

        // (c) rsaEncryption with NO parameter at all (bare OID). Must be
        //     rejected - the NULL is mandatory.
        let algid_missing = encode_sequence(&encode_oid(algorithm_oid::RSA_ENCRYPTION));
        let spki_missing = encode_sequence(&[algid_missing, key_bits.clone()].concat());
        assert!(AnyPublicKey::from_spki_der(&spki_missing).is_err());

        // (d) rsaEncryption with NULL params followed by trailing junk
        //     inside the AlgorithmIdentifier SEQUENCE. Must be rejected.
        let algid_trailing = encode_sequence(
            &[
                encode_oid(algorithm_oid::RSA_ENCRYPTION),
                crate::der::encode_null(),
                crate::der::encode_tlv(crate::der::tag::Tag::fixed::<0x01>(), &[0x00]), // BOOLEAN false
            ]
            .concat(),
        );
        let spki_trailing = encode_sequence(&[algid_trailing, key_bits].concat());
        assert!(AnyPublicKey::from_spki_der(&spki_trailing).is_err());

        // (e) A byte after the outer SEQUENCE (Wycheproof ECDH tcId 421,
        //     "appending unused 0's to sequence"). Must be rejected.
        let spki_padded = [spki_ok.as_slice(), &[0x00]].concat();
        assert!(AnyPublicKey::from_spki_der(&spki_padded).is_err());
    }

    #[test]
    fn an_x25519_key_of_another_length_is_told_by_that() {
        use alloc::string::ToString;
        let read = |length| {
            let algorithm =
                algorithm_identifier(algorithm_oid::ID_X25519, crate::der::Parameters::Absent);
            let key = encode_bit_string(&alloc::vec![9; length]);
            AnyPublicKey::from_spki_der(&encode_sequence(&[algorithm, key].concat()))
        };
        assert!(matches!(read(32), Ok(AnyPublicKey::X25519(_))));
        for length in [0, 31, 33] {
            let error = read(length).err().unwrap();
            assert_eq!(error, PublicKeyError::X25519Length);
            assert_eq!(
                error.to_string(),
                "the X25519 public key does not have 32 octets"
            );
        }
    }

    fn test_rsa_key() -> RsaPublicKey {
        let pk = rsa_test_key_a().public_key().clone();
        let mut n = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n).unwrap();
        let mut e = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e).unwrap();
        RsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n),
            crate::bignum::BoxedUint::from_be_bytes(&e),
        )
        .unwrap()
    }

    /// An `id-RSASSA-PSS` SPKI (RFC 4055 §1.2) parses to `RsaPss` with the
    /// restriction preserved - unrestricted, or the exact parameter set -
    /// and re-encodes byte-for-byte, never as `rsaEncryption`. Digests other
    /// than SHA-2 (the SHA-1 DER default included) are refused at parse time;
    /// a `trailerField` other than 1 breaks a rule.
    #[test]
    fn rsa_pss_spki_roundtrip_preserves_restriction() {
        use crate::der::encode_null;
        let key = test_rsa_key();
        for restriction in [
            PssRestriction::Unrestricted,
            PssRestriction::for_hash(HashId::Sha256),
            PssRestriction::for_hash(HashId::Sha384),
            PssRestriction::for_hash(HashId::Sha512),
            PssRestriction::Restricted(
                PssParams::new(
                    crate::rsa::PssDigests {
                        message: HashId::Sha256,
                        mask: HashId::Sha384,
                    },
                    20,
                )
                .minimum(),
            ),
        ] {
            let any = AnyPublicKey::RsaPss(key.clone(), restriction);
            let der = any.to_spki_der();
            let parsed = AnyPublicKey::from_spki_der(&der).unwrap();
            match &parsed {
                AnyPublicKey::RsaPss(k, r) => {
                    assert_eq!(*r, restriction);
                    assert_eq!(k, &key);
                }
                other => panic!("expected RsaPss, got {other:?}"),
            }
            assert_eq!(parsed, any);
            assert_eq!(parsed.to_spki_der(), der, "{restriction:?}");
            // The key OID is `id-RSASSA-PSS`, not `rsaEncryption`.
            let mut r = Reader::new(&der);
            let mut spki = r.read_sequence().unwrap();
            let mut algid = spki.read_sequence().unwrap();
            assert_eq!(algid.read_oid().unwrap(), algorithm_oid::ID_RSASSA_PSS);
            // PEM round-trips the same way.
            let pem = any.to_spki_pem();
            assert!(matches!(
                AnyPublicKey::from_spki_pem(&pem).unwrap(),
                AnyPublicKey::RsaPss(_, r) if r == restriction
            ));
        }

        // Hand-built parameter blocks the parser must reject.
        use crate::pss_fixture::{params, spki};
        let spki_with = |fields: Vec<u8>| spki(&key.to_pkcs1_der(), &fields);
        let sha256 = algorithm_oid::ID_SHA256;
        // Empty params = every DEFAULT = SHA-1: unsupported.
        assert_eq!(
            AnyPublicKey::from_spki_der(&spki_with(encode_sequence(&[]))).err(),
            Some(PublicKeyError::PssAlgorithm)
        );
        // SHA-1 named explicitly, or a non-SHA-2 digest: unsupported.
        let sha1 = params(
            algorithm_oid::ID_SHA1,
            Some(algorithm_oid::ID_SHA1),
            None,
            None,
        );
        assert_eq!(
            AnyPublicKey::from_spki_der(&spki_with(sha1)).err(),
            Some(PublicKeyError::PssAlgorithm)
        );
        // Hash present but MGF absent (= MGF1-SHA-1 default): unsupported.
        let no_mgf = params(sha256, None, None, None);
        assert_eq!(
            AnyPublicKey::from_spki_der(&spki_with(no_mgf)).err(),
            Some(PublicKeyError::PssAlgorithm)
        );
        // trailerField 2 is not a value RFC 4055 allows.
        let bad_trailer = params(sha256, Some(sha256), Some(32), Some(2));
        assert_eq!(
            AnyPublicKey::from_spki_der(&spki_with(bad_trailer)).err(),
            Some(PublicKeyError::PssParameters(PssRule::TrailerField))
        );
        // Trailing junk after the params inside the AlgorithmIdentifier.
        let mut junk = params(sha256, Some(sha256), Some(32), None);
        junk.extend_from_slice(&encode_null());
        assert!(AnyPublicKey::from_spki_der(&spki_with(junk)).is_err());
    }
}
