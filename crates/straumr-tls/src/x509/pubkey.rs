//! Algorithm-agnostic public keys and PKIX `SubjectPublicKeyInfo` (SPKI)
//! import/export.

use alloc::string::String;
use alloc::vec::Vec;

use super::{Error, algorithm_identifier, oid};
use crate::der::{
    Reader, encode_bit_string, encode_context, encode_integer, encode_sequence, oid_tlv, parse_oid,
    pem_decode, pem_encode, tag,
};
use crate::ec::{BoxedEcPublicKey, CurveId, X25519PublicKey};
use crate::hash::HashId;
use crate::rsa::{BoxedRsaPublicKey, RsaPolicy};

const SPKI_LABEL: &str = "PUBLIC KEY";

impl HashId {
    /// The digest's `AlgorithmIdentifier` OID arcs.
    pub const fn oid(self) -> &'static [u64] {
        match self {
            HashId::Sha256 => oid::ID_SHA256,
            HashId::Sha384 => oid::ID_SHA384,
            HashId::Sha512 => oid::ID_SHA512,
        }
    }

    fn from_oid(arcs: &[u64]) -> Option<Self> {
        [Self::Sha256, Self::Sha384, Self::Sha512]
            .into_iter()
            .find(|hash| hash.oid() == arcs)
    }
}

/// The `RSASSA-PSS-params` (RFC 4055 §3.1) an `id-RSASSA-PSS` SPKI carries
/// when the issuer restricted the key to one parameter set.
///
/// The parser requires `trailer_field` to be 1, as RFC 4055 does, and `hash`
/// and `mgf1_hash` to be SHA-2 digests, not necessarily the same one.
///
/// The same structure describes the parameters of an `id-RSASSA-PSS`
/// *signature* `AlgorithmIdentifier`. There the salt length is the exact one,
/// and in a key it is the least that a signature may have (RFC 4055 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PssParams {
    /// `hashAlgorithm`.
    pub hash: HashId,
    /// The digest `maskGenAlgorithm` (always MGF1) is parameterised with.
    pub mgf1_hash: HashId,
    /// `saltLength`, in octets.
    pub salt_len: u32,
    /// `trailerField`; always 1 (`0xBC`).
    pub trailer_field: u8,
}

impl PssParams {
    /// The TLS 1.3 / X.509 profile for `hash`: MGF1 with the same digest and
    /// a salt as long as the digest output.
    pub fn for_hash(hash: HashId) -> Self {
        PssParams {
            hash,
            mgf1_hash: hash,
            salt_len: u32::try_from(hash.output_len()).expect("SHA-2 digest length fits u32"),
            trailer_field: 1,
        }
    }
}

/// The RFC 4055 §1.2 use restriction an `id-RSASSA-PSS` SPKI places on its
/// RSA key: "the key MUST only be used with RSASSA-PSS", and - when
/// `RSASSA-PSS-params` are present - only with parameters compatible with
/// them (§3.3: same digest, MGF1 digest and trailer field, a salt at least
/// as long).
///
/// Carried by [`AnyPublicKey::RsaPss`] so the restriction survives the
/// round trip through [`AnyPublicKey::to_spki_der`]: a PSS-restricted key
/// re-encodes as `id-RSASSA-PSS` (parameters included), never as
/// `rsaEncryption`, and therefore never verifies a PKCS#1 v1.5 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PssRestriction {
    /// Parameters absent: any RSASSA-PSS parameter set, never PKCS#1 v1.5.
    Unrestricted,
    /// These parameters: the digest, MGF1 digest and trailer field exactly,
    /// and at least this salt length ([`permits_params`](Self::permits_params)).
    Restricted(PssParams),
}

impl PssRestriction {
    /// The restriction that pins the key to the TLS 1.3 / X.509 profile for
    /// `hash` ([`PssParams::for_hash`]).
    pub fn for_hash(hash: HashId) -> Self {
        PssRestriction::Restricted(PssParams::for_hash(hash))
    }

    /// Whether a signature with the parameters [`PssParams::for_hash`] (MGF1
    /// over `hash`, salt = digest length) is permitted under this
    /// restriction, see [`permits_params`](Self::permits_params).
    pub fn permits(&self, hash: HashId) -> bool {
        self.permits_params(&PssParams::for_hash(hash))
    }

    /// Whether a signature made with `params` is compatible with this
    /// restriction, per RFC 4055 §3.3: always for an unrestricted key;
    /// for a restricted one the digest, the MGF1 digest and the trailer
    /// field must be the key's and the signature's salt must be at least as
    /// long as the key's.
    pub fn permits_params(&self, params: &PssParams) -> bool {
        match self {
            PssRestriction::Unrestricted => true,
            PssRestriction::Restricted(k) => {
                k.hash == params.hash
                    && k.mgf1_hash == params.mgf1_hash
                    && k.trailer_field == params.trailer_field
                    && params.salt_len >= k.salt_len
            }
        }
    }

    /// Decodes the `AlgorithmIdentifier.parameters` that follow the
    /// `id-RSASSA-PSS` OID: absent (unrestricted) or one strict
    /// `RSASSA-PSS-params` SEQUENCE. `algid` is left positioned after the
    /// parameters; the caller checks for trailing junk.
    ///
    /// DER `DEFAULT` handling is load-bearing: an *absent* field encodes the
    /// SHA-1 / MGF1-SHA-1 / saltLength 20 default, so an empty SEQUENCE is a
    /// SHA-1 restriction and rejected as unsupported like any other SHA-1
    /// one, and a written saltLength of 20 is not DER. A `trailerField` other
    /// than 1 is malformed. Its default may be written: RFC 4055 §3.1 has
    /// every verifier accept both.
    pub(crate) fn decode(algid: &mut Reader<'_>) -> Result<Self, Error> {
        if algid.is_empty() {
            return Ok(PssRestriction::Unrestricted);
        }
        let mut params = algid.read_sequence()?;
        // hashAlgorithm [0] EXPLICIT, DEFAULT sha1 - SHA-1 is unsupported,
        // so the field must be present.
        if params.peek_tag() != Some(tag::context(0)) {
            return Err(Error::UnsupportedAlgorithm);
        }
        let hash = decode_hash_algid(params.read_tlv(tag::context(0))?)?;
        // maskGenAlgorithm [1] EXPLICIT, DEFAULT mgf1SHA1 - same reasoning.
        if params.peek_tag() != Some(tag::context(1)) {
            return Err(Error::UnsupportedAlgorithm);
        }
        let body = params.read_tlv(tag::context(1))?;
        let mut mgf = Reader::only_sequence(body)?;
        if parse_oid(mgf.read_oid()?)?.as_slice() != oid::ID_MGF1 {
            return Err(Error::UnsupportedAlgorithm);
        }
        let mgf1_hash = decode_hash_algid(mgf.read_element()?)?;
        mgf.finish()?;
        // saltLength [2] EXPLICIT, DEFAULT 20.
        let salt_len = if params.peek_tag() == Some(tag::context(2)) {
            let body = params.read_tlv(tag::context(2))?;
            let mut r = Reader::new(body);
            let bytes = r.read_integer_bytes()?;
            r.finish()?;
            // No modulus has room for a salt whose length needs more bits.
            match crate::der::unsigned_u32(bytes)? {
                None | Some(20) => return Err(Error::Malformed),
                Some(len) => len,
            }
        } else {
            20
        };
        // trailerField [3] EXPLICIT, DEFAULT 1 - the only legal value.
        if params.peek_tag() == Some(tag::context(3)) {
            let body = params.read_tlv(tag::context(3))?;
            let mut r = Reader::new(body);
            let trailer = r.read_integer_bytes()?;
            r.finish()?;
            if trailer != [1] {
                return Err(Error::Malformed);
            }
        }
        params.finish()?;
        Ok(PssRestriction::Restricted(PssParams {
            hash,
            mgf1_hash,
            salt_len,
            trailer_field: 1,
        }))
    }

    /// Encodes the `AlgorithmIdentifier.parameters` for this restriction:
    /// nothing when unrestricted, else a DER `RSASSA-PSS-params` SEQUENCE
    /// (fields equal to their `DEFAULT` omitted, as DER requires; the digest
    /// `AlgorithmIdentifier`s carry absent parameters per RFC 4055 §2.1).
    pub(crate) fn encode_params(&self) -> Vec<u8> {
        match self {
            PssRestriction::Unrestricted => Vec::new(),
            PssRestriction::Restricted(p) => {
                let mut body = Vec::new();
                // hashAlgorithm: a `HashId` is never the SHA-1 default.
                let hash = encode_sequence(&oid_tlv(p.hash.oid()));
                body.extend_from_slice(&encode_context(0, &hash));
                let mgf1_hash = encode_sequence(&oid_tlv(p.mgf1_hash.oid()));
                let mgf = encode_sequence(&[oid_tlv(oid::ID_MGF1), mgf1_hash].concat());
                body.extend_from_slice(&encode_context(1, &mgf));
                if p.salt_len != 20 {
                    let salt = encode_integer(&p.salt_len.to_be_bytes());
                    body.extend_from_slice(&encode_context(2, &salt));
                }
                if p.trailer_field != 1 {
                    let trailer = encode_integer(&[p.trailer_field]);
                    body.extend_from_slice(&encode_context(3, &trailer));
                }
                encode_sequence(&body)
            }
        }
    }
}

/// Decodes one digest `AlgorithmIdentifier` (`SEQUENCE { OID, NULL
/// OPTIONAL }`, both encodings accepted per RFC 4055 §2.1) into a
/// [`HashId`], refusing any other digest as unsupported.
fn decode_hash_algid(der: &[u8]) -> Result<HashId, Error> {
    let mut h = Reader::only_sequence(der)?;
    let arcs = parse_oid(h.read_oid()?)?;
    if !h.is_empty() {
        h.read_null()?;
    }
    h.finish()?;
    HashId::from_oid(arcs.as_slice()).ok_or(Error::UnsupportedAlgorithm)
}

/// A public key whose algorithm is determined at runtime - the form recovered
/// from a certificate or a PKIX SPKI document.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum AnyPublicKey {
    /// An RSA public key (runtime-sized) certified as `rsaEncryption`.
    Rsa(BoxedRsaPublicKey),
    /// An RSA public key certified as `id-RSASSA-PSS` (RFC 4055 §1.2): the
    /// key may only be used with RSASSA-PSS, never PKCS#1 v1.5 or RSA
    /// encryption, and only with parameters that the [`PssRestriction`]
    /// permits. A key without a restriction may also be used with the SHAKE
    /// forms of RFC 8702. It re-encodes as `id-RSASSA-PSS`, with
    /// parameters if it had any.
    RsaPss(BoxedRsaPublicKey, PssRestriction),
    /// An ECDSA public key on one of the supported curves.
    Ecdsa(BoxedEcPublicKey),
    /// An X25519 key-agreement public key.
    X25519(X25519PublicKey),
    /// An RFC 9881 ML-DSA verification key.
    MlDsa(crate::mldsa::PublicKey),
}

impl BoxedEcPublicKey {
    fn spki_with_point(&self, point: &[u8]) -> Vec<u8> {
        let algid = encode_sequence(
            &[
                oid_tlv(oid::EC_PUBLIC_KEY),
                oid_tlv(self.curve().named_curve_oid()),
            ]
            .concat(),
        );
        encode_sequence(&[algid, encode_bit_string(point)].concat())
    }

    /// The second RFC 5480 representation accepted by the SPKI reader.
    pub(crate) fn compressed_spki_der(&self) -> Vec<u8> {
        let mut point = self.to_sec1();
        let width = self.curve().field_len();
        point[0] = 2 | (point[2 * width] & 1);
        point.truncate(1 + width);
        self.spki_with_point(&point)
    }
}

impl AnyPublicKey {
    /// RFC 9881 §5. A present KeyUsage already has at least one known bit
    /// by construction in the DER reader. Role checks still apply separately.
    pub(crate) fn forbidden_usage(&self, usage: super::KeyUsage) -> Option<super::KeyUsageBit> {
        use super::KeyUsageBit::*;
        if !matches!(self, Self::MlDsa(_)) {
            return None;
        }
        [
            KeyEncipherment,
            DataEncipherment,
            KeyAgreement,
            EncipherOnly,
            DecipherOnly,
        ]
        .into_iter()
        .find(|&bit| usage.is_set(bit))
    }

    /// Encodes the key as a PKIX `SubjectPublicKeyInfo` DER structure.
    pub fn to_spki_der(&self) -> Vec<u8> {
        match self {
            AnyPublicKey::Rsa(k) => {
                let algid = algorithm_identifier(oid::RSA_ENCRYPTION, true);
                encode_sequence(&[algid, encode_bit_string(&k.to_pkcs1_der())].concat())
            }
            // RFC 4055 §1.2: `id-RSASSA-PSS` with the parameters absent
            // (unrestricted) or the `RSASSA-PSS-params` the key is pinned
            // to - never re-encoded as `rsaEncryption`, which would drop the
            // restriction.
            AnyPublicKey::RsaPss(k, restriction) => {
                let algid = encode_sequence(
                    &[oid_tlv(oid::ID_RSASSA_PSS), restriction.encode_params()].concat(),
                );
                encode_sequence(&[algid, encode_bit_string(&k.to_pkcs1_der())].concat())
            }
            AnyPublicKey::Ecdsa(k) => k.spki_with_point(&k.to_sec1()),
            Self::MlDsa(k) => k.to_spki_der(),
            AnyPublicKey::X25519(k) => {
                // RFC 8410: AlgorithmIdentifier is the bare OID (no parameters).
                let algid = encode_sequence(&oid_tlv(oid::ID_X25519));
                encode_sequence(&[algid, encode_bit_string(k.as_bytes())].concat())
            }
        }
    }

    /// Encodes the key as a PKIX PEM document (`-----BEGIN PUBLIC KEY-----`).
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
    ///   SHA-1 DER default, is [`Error::UnsupportedAlgorithm`]); yields
    ///   [`AnyPublicKey::RsaPss`] with the [`PssRestriction`] preserved.
    /// * `id-ecPublicKey` - named-curve OID, then no trailing junk.
    /// * `id-X25519` and ML-DSA (RFC 9881) - no parameters.
    ///
    /// Any other algorithm, `id-Ed25519` among them, is
    /// [`Error::UnsupportedAlgorithm`].
    pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_spki_der_with_rsa_policy(der, &RsaPolicy::DEFAULT)
    }

    /// [`from_spki_der`](Self::from_spki_der) with an RSA key
    /// (`rsaEncryption` or `id-RSASSA-PSS`) held to `rsa` instead of
    /// [`RsaPolicy::DEFAULT`]. [`RsaPolicy::LEGACY`] reads keys down to 256
    /// bits, for legacy / test material such as 512-bit certificates. Every
    /// other check is unchanged.
    ///
    /// Whether a key of that size is strong enough is then for the caller to
    /// decide. Verifying a signature with it demands no strength.
    pub fn from_spki_der_with_rsa_policy(der: &[u8], rsa: &RsaPolicy) -> Result<Self, Error> {
        let policy = rsa;
        let rsa = |bits: &[u8]| BoxedRsaPublicKey::from_pkcs1_der_with_policy(bits, policy);
        // Nothing may follow the outer SEQUENCE: a trailing byte after a
        // well-formed SPKI is not DER (Wycheproof `InvalidAsn`).
        let mut spki = Reader::only_sequence(der)?;
        let mut algid = spki.read_sequence()?;
        let alg = parse_oid(algid.read_oid()?)?;

        if alg.as_slice() == oid::RSA_ENCRYPTION {
            // RFC 3279 §2.3.1: parameters MUST be NULL for rsaEncryption.
            algid.read_null()?;
            algid.finish()?;
            let key_bits = spki.read_bit_string()?;
            spki.finish()?;
            Ok(AnyPublicKey::Rsa(rsa(key_bits)?))
        } else if alg.as_slice() == oid::ID_RSASSA_PSS {
            // RFC 4055 §3.1: absent parameters or one RSASSA-PSS-params.
            let restriction = PssRestriction::decode(&mut algid)?;
            algid.finish()?;
            let key_bits = spki.read_bit_string()?;
            spki.finish()?;
            Ok(AnyPublicKey::RsaPss(rsa(key_bits)?, restriction))
        } else if alg.as_slice() == oid::EC_PUBLIC_KEY {
            let curve_arcs = parse_oid(algid.read_oid()?)?;
            // RFC 5480 §2.1.1: the only parameters we accept after the OID
            // are the namedCurve. Reject ECParameters trailers, implicitCA,
            // or any junk.
            algid.finish()?;

            let curve = CurveId::from_named_curve_oid(curve_arcs.as_slice())
                .ok_or(Error::UnsupportedAlgorithm)?;
            let key_bits = spki.read_bit_string()?;
            spki.finish()?;
            Ok(AnyPublicKey::Ecdsa(
                BoxedEcPublicKey::from_sec1(curve, key_bits).map_err(Error::Ec)?,
            ))
        } else if crate::mldsa::ParameterSet::from_oid(&alg).is_some() {
            Ok(Self::MlDsa(crate::mldsa::PublicKey::from_spki_der(der)?))
        } else if alg.as_slice() == oid::ID_X25519 {
            // RFC 8410 §3: AlgorithmIdentifier MUST be the bare OID - no
            // parameters at all.
            algid.finish()?;
            let key_bits = spki.read_bit_string()?;
            spki.finish()?;
            let bytes: [u8; 32] = key_bits.try_into().map_err(|_| Error::Malformed)?;
            Ok(AnyPublicKey::X25519(X25519PublicKey::from_bytes(bytes)))
        } else {
            Err(Error::UnsupportedAlgorithm)
        }
    }

    /// Parses a PKIX PEM public key.
    pub fn from_spki_pem(pem: &str) -> Result<Self, Error> {
        Self::from_spki_der(&pem_decode(pem, SPKI_LABEL)?)
    }

    /// [`from_spki_pem`](Self::from_spki_pem) under an RSA policy, as
    /// [`from_spki_der_with_rsa_policy`](Self::from_spki_der_with_rsa_policy).
    pub fn from_spki_pem_with_rsa_policy(pem: &str, rsa: &RsaPolicy) -> Result<Self, Error> {
        Self::from_spki_der_with_rsa_policy(&pem_decode(pem, SPKI_LABEL)?, rsa)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::BoxedEcdsaPrivateKey;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::test_util::rsa_test_key_a;

    #[test]
    fn public_named_curve_oids_match_curve_registry() {
        for (curve, arcs) in [
            (CurveId::P256, oid::PRIME256V1),
            (CurveId::P384, oid::SECP384R1),
            (CurveId::P521, oid::SECP521R1),
        ] {
            assert_eq!(curve.named_curve_oid(), arcs);
        }
    }

    #[test]
    fn spki_keeps_policy_and_encoding_errors_distinct() {
        let spki =
            |alg: Vec<u8>, bits: &[u8]| encode_sequence(&[alg, encode_bit_string(bits)].concat());
        let rsa = |key: &[u8]| {
            AnyPublicKey::from_spki_der(&spki(algorithm_identifier(oid::RSA_ENCRYPTION, true), key))
                .err()
        };
        let huge = encode_sequence(&[encode_integer(&[0xff; 2500]), encode_integer(&[3])].concat());
        assert_eq!(
            rsa(&huge),
            Some(Error::Rsa(crate::rsa::Error::ModulusBits {
                bits: 20000,
                policy: RsaPolicy::DEFAULT
            }))
        );
        assert!(matches!(
            rsa(&huge[..huge.len() - 1]),
            Some(Error::Rsa(crate::rsa::Error::Der(_)))
        ));
        let ec = |point: &[u8]| {
            AnyPublicKey::from_spki_der(&spki(
                encode_sequence(&[oid_tlv(oid::EC_PUBLIC_KEY), oid_tlv(oid::PRIME256V1)].concat()),
                point,
            ))
            .err()
        };
        let mut point = [0; 65];
        point[0] = 4;
        assert_eq!(ec(&point), Some(Error::Ec(crate::ec::Error::InvalidInput)));
        assert_eq!(
            ec(&point[..64]),
            Some(Error::Ec(crate::ec::Error::Malformed))
        );
    }

    #[test]
    fn rsa_spki_roundtrip() {
        let pk = rsa_test_key_a().public_key();
        let mut n = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n);
        let mut e = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e);
        let boxed = BoxedRsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n),
            crate::bignum::BoxedUint::from_be_bytes(&e),
        )
        .unwrap();
        let any = AnyPublicKey::Rsa(boxed);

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
            let mut rng = HmacDrbg::<Sha256>::fixed(b"spki-ec", b"n", &[]);
            let sk = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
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
        use crate::der::{encode_bit_string, encode_sequence, oid_tlv};

        // Build a real RSA public-key BIT STRING from the test key.
        let pk = rsa_test_key_a().public_key();
        let mut n_bytes = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n_bytes);
        let mut e_bytes = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e_bytes);
        let boxed = BoxedRsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n_bytes),
            crate::bignum::BoxedUint::from_be_bytes(&e_bytes),
        )
        .unwrap();
        let pkcs1 = boxed.to_pkcs1_der();
        let key_bits = encode_bit_string(&pkcs1);

        // (a) rsaEncryption with NULL params - sanity: parses fine.
        let algid_ok =
            encode_sequence(&[oid_tlv(oid::RSA_ENCRYPTION), crate::der::encode_null()].concat());
        let spki_ok = encode_sequence(&[algid_ok, key_bits.clone()].concat());
        assert!(AnyPublicKey::from_spki_der(&spki_ok).is_ok());

        // (b) rsaEncryption with a non-NULL parameter (e.g. an OID where
        //     NULL belongs). Must be rejected.
        let algid_bad =
            encode_sequence(&[oid_tlv(oid::RSA_ENCRYPTION), oid_tlv(oid::PRIME256V1)].concat());
        let spki_bad = encode_sequence(&[algid_bad, key_bits.clone()].concat());
        assert!(AnyPublicKey::from_spki_der(&spki_bad).is_err());

        // (c) rsaEncryption with NO parameter at all (bare OID). Must be
        //     rejected - the NULL is mandatory.
        let algid_missing = encode_sequence(&oid_tlv(oid::RSA_ENCRYPTION));
        let spki_missing = encode_sequence(&[algid_missing, key_bits.clone()].concat());
        assert!(AnyPublicKey::from_spki_der(&spki_missing).is_err());

        // (d) rsaEncryption with NULL params followed by trailing junk
        //     inside the AlgorithmIdentifier SEQUENCE. Must be rejected.
        let algid_trailing = encode_sequence(
            &[
                oid_tlv(oid::RSA_ENCRYPTION),
                crate::der::encode_null(),
                crate::der::encode_tlv(0x01, &[0x00]), // BOOLEAN false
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

    fn boxed_rsa_a() -> BoxedRsaPublicKey {
        let pk = rsa_test_key_a().public_key();
        let mut n = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n);
        let mut e = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e);
        BoxedRsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n),
            crate::bignum::BoxedUint::from_be_bytes(&e),
        )
        .unwrap()
    }

    /// An `id-RSASSA-PSS` SPKI (RFC 4055 §1.2) parses to `RsaPss` with the
    /// restriction preserved - unrestricted, or the exact parameter set -
    /// and re-encodes byte-for-byte, never as `rsaEncryption`. Digests other
    /// than SHA-2 (the SHA-1 DER default included) are refused at parse time;
    /// a `trailerField` other than 1 is malformed.
    #[test]
    fn rsa_pss_spki_roundtrip_preserves_restriction() {
        use crate::der::{encode_context, encode_integer, encode_null};
        let key = boxed_rsa_a();
        for restriction in [
            PssRestriction::Unrestricted,
            PssRestriction::for_hash(HashId::Sha256),
            PssRestriction::for_hash(HashId::Sha384),
            PssRestriction::for_hash(HashId::Sha512),
            PssRestriction::Restricted(PssParams {
                hash: HashId::Sha256,
                mgf1_hash: HashId::Sha384,
                salt_len: 20,
                trailer_field: 1,
            }),
        ] {
            let any = AnyPublicKey::RsaPss(key.clone(), restriction);
            let der = any.to_spki_der();
            let parsed = AnyPublicKey::from_spki_der(&der).unwrap();
            match &parsed {
                AnyPublicKey::RsaPss(k, r) => {
                    assert_eq!(*r, restriction);
                    assert_eq!(k.to_pkcs1_der(), key.to_pkcs1_der());
                }
                other => panic!("expected RsaPss, got {other:?}"),
            }
            assert_eq!(parsed.to_spki_der(), der, "{restriction:?}");
            // The key OID is `id-RSASSA-PSS`, not `rsaEncryption`.
            let mut r = Reader::new(&der);
            let mut spki = r.read_sequence().unwrap();
            let mut algid = spki.read_sequence().unwrap();
            assert_eq!(
                parse_oid(algid.read_oid().unwrap()).unwrap().as_slice(),
                oid::ID_RSASSA_PSS
            );
            // PEM round-trips the same way.
            let pem = any.to_spki_pem();
            assert!(matches!(
                AnyPublicKey::from_spki_pem(&pem).unwrap(),
                AnyPublicKey::RsaPss(_, r) if r == restriction
            ));
        }

        // Hand-built parameter blocks the parser must reject.
        let hash_algid = |h: &[u64]| encode_sequence(&[oid_tlv(h), encode_null()].concat());
        let mgf = |h: &[u64]| {
            encode_context(
                1,
                &encode_sequence(&[oid_tlv(oid::ID_MGF1), hash_algid(h)].concat()),
            )
        };
        let spki_with = |params: Vec<u8>| {
            let algid = encode_sequence(&[oid_tlv(oid::ID_RSASSA_PSS), params].concat());
            encode_sequence(&[algid, encode_bit_string(&key.to_pkcs1_der())].concat())
        };
        // Empty params = every DEFAULT = SHA-1: unsupported.
        assert_eq!(
            AnyPublicKey::from_spki_der(&spki_with(encode_sequence(&[]))).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        // SHA-1 named explicitly, or a non-SHA-2 digest: unsupported.
        let sha1 = encode_sequence(
            &[
                encode_context(0, &hash_algid(oid::ID_SHA1)),
                mgf(oid::ID_SHA1),
            ]
            .concat(),
        );
        assert_eq!(
            AnyPublicKey::from_spki_der(&spki_with(sha1)).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        // Hash present but MGF absent (= MGF1-SHA-1 default): unsupported.
        let no_mgf = encode_sequence(&encode_context(0, &hash_algid(oid::ID_SHA256)));
        assert_eq!(
            AnyPublicKey::from_spki_der(&spki_with(no_mgf)).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        // trailerField 2 is not a value RFC 4055 allows: malformed.
        let bad_trailer = encode_sequence(
            &[
                encode_context(0, &hash_algid(oid::ID_SHA256)),
                mgf(oid::ID_SHA256),
                encode_context(2, &encode_integer(&[32])),
                encode_context(3, &encode_integer(&[2])),
            ]
            .concat(),
        );
        assert_eq!(
            AnyPublicKey::from_spki_der(&spki_with(bad_trailer)).err(),
            Some(Error::Malformed)
        );
        // Trailing junk after the params inside the AlgorithmIdentifier.
        let mut junk = encode_sequence(
            &[
                encode_context(0, &hash_algid(oid::ID_SHA256)),
                mgf(oid::ID_SHA256),
                encode_context(2, &encode_integer(&[32])),
            ]
            .concat(),
        );
        junk.extend_from_slice(&encode_null());
        assert!(AnyPublicKey::from_spki_der(&spki_with(junk)).is_err());
    }
}
