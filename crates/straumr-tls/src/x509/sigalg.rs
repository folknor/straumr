//! The signature `AlgorithmIdentifier` of a certificate, CRL, OCSP response
//! or CSR: the OID *and* the parameters that travel with it.
//!
//! For every signature algorithm but RSASSA-PSS the parameters are either
//! absent or a `NULL` that carries no information, so the OID alone names
//! the algorithm. `id-RSASSA-PSS` is different: RFC 4055 §3.1 puts the
//! digest, the MGF1 digest and the salt length in an `RSASSA-PSS-params`
//! SEQUENCE inside the signature's `AlgorithmIdentifier`, and a verifier
//! that reads only the OID verifies under whatever profile it assumed. The
//! [`SignatureAlgorithmIdentifier`] carries those parameters so dispatch
//! ([`signature_registry::resolve`](crate::signature_registry::resolve()))
//! can pick the registry entry for the *signature's* digest and hand its
//! salt length to the verifier.

use straumr_crypto::algorithm_oid;

use super::{Error, oid};
use straumr_crypto::der::{Oid, Reader, tag};
use straumr_crypto::keys::PssParams;

/// The parameters a signature `AlgorithmIdentifier` carries, as far as they
/// affect verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SignatureParams {
    /// No parameters that affect verification: absent (ECDSA) or the `NULL` the PKCS#1 v1.5 OIDs carry.
    #[default]
    None,
    /// The `RSASSA-PSS-params` (RFC 4055 §3.1) following `id-RSASSA-PSS`:
    /// the digest, the MGF1 digest, the salt length and the trailer field
    /// the signature was made with.
    RsaPss(PssParams),
}

/// A signature `AlgorithmIdentifier` (RFC 5280 §4.1.1.2): the OID plus
/// [`SignatureParams`].
///
/// Built by the X.509 parsers ([`Certificate::signature_algorithm`],
/// [`CertificateRevocationList::signature_algorithm`],
/// [`OcspResponse::signature_algorithm`],
/// [`CertificationRequest::signature_algorithm`]) and consumed by
/// [`signature_registry::verify`] / [`signature_registry::resolve`]. Callers
/// that hold a bare OID for an algorithm without parameters use
/// [`from_oid`](Self::from_oid); an `id-RSASSA-PSS` identifier always needs
/// its parameters ([`rsa_pss`](Self::rsa_pss)) - RFC 4055 §3.1 requires
/// them on a signature, and their DER defaults (SHA-1, salt 20) are not
/// something this crate verifies.
///
/// [`Certificate::signature_algorithm`]: super::Certificate::signature_algorithm
/// [`CertificateRevocationList::signature_algorithm`]: super::CertificateRevocationList::signature_algorithm
/// [`OcspResponse::signature_algorithm`]: super::OcspResponse::signature_algorithm
/// [`CertificationRequest::signature_algorithm`]: super::CertificationRequest::signature_algorithm
/// [`signature_registry::verify`]: crate::signature_registry::verify()
/// [`signature_registry::resolve`]: crate::signature_registry::resolve()
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureAlgorithmIdentifier<'a> {
    oid: Oid<'a>,
    params: SignatureParams,
}

impl<'a> SignatureAlgorithmIdentifier<'a> {
    /// An identifier with no verification-relevant parameters - every
    /// algorithm but RSASSA-PSS. Building one for `id-RSASSA-PSS` is
    /// permitted but names the unsupported SHA-1 default profile, so no
    /// registry entry ever verifies under it.
    pub fn from_oid(oid: Oid<'a>) -> Self {
        Self::from_parts(oid, SignatureParams::None)
    }

    /// What [`from_der`](Self::from_der) gave before, for whoever keeps the parts.
    pub(crate) fn from_parts(oid: Oid<'a>, params: SignatureParams) -> Self {
        SignatureAlgorithmIdentifier { oid, params }
    }

    /// `id-RSASSA-PSS` with explicit `RSASSA-PSS-params`.
    pub fn rsa_pss(params: PssParams) -> Self {
        SignatureAlgorithmIdentifier {
            oid: algorithm_oid::ID_RSASSA_PSS,
            params: SignatureParams::RsaPss(params),
        }
    }

    /// Decodes one DER `AlgorithmIdentifier` TLV (`SEQUENCE { OID,
    /// parameters OPTIONAL }`).
    ///
    /// `id-RSASSA-PSS` parameters go through the strict RFC 4055 decoder
    /// shared with SPKIs ([`AnyPublicKey::from_spki_der`]): absent parameters
    /// (or an empty SEQUENCE, whose DER defaults are SHA-1 / MGF1-SHA-1 /
    /// salt 20), any digest other than SHA-256/384/512, or a MGF other than
    /// MGF1 is [`Error::UnsupportedAlgorithm`]; a `trailerField` other than
    /// 1 and a `saltLength` that writes its default out are
    /// [`Error::Malformed`] and trailing junk a DER error. The RFC 8702
    /// `id-RSASSA-PSS-SHAKE128` / `-SHAKE256` identifiers must carry no
    /// parameters at all (§3.1).
    ///
    /// The other identifiers carry nothing a verifier reads, but their
    /// grammar is still checked: a PKCS#1 v1.5 identifier (the pkcs-1 arc,
    /// `sha256WithRSAEncryption` and kin) takes `NULL` or nothing (RFC 4055
    /// §5, RFC 3279 §2.2.1); ECDSA (RFC 5758 §3.2), and EdDSA (RFC 8410 §3)
    /// MUST omit the field, so anything after the
    /// OID is a DER error. Two verifiers can then never read different
    /// parameters from the same bytes.
    ///
    /// [`AnyPublicKey::from_spki_der`]: straumr_crypto::keys::AnyPublicKey::from_spki_der
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut algid = Reader::only_sequence(der)?;
        let oid = algid.read_oid()?;
        let params = if oid == algorithm_oid::ID_RSASSA_PSS {
            // RFC 4055 §3.1: a signature AlgorithmIdentifier MUST carry
            // RSASSA-PSS-params; absent ones would mean the SHA-1
            // defaults, which the crate does not implement.
            if algid.is_empty() {
                return Err(Error::UnsupportedAlgorithm);
            }
            SignatureParams::RsaPss(PssParams::decode(&mut algid)?)
        } else {
            // All of pkcs-1 but RSASSA-PSS has a `NULL` or nothing, and only that has one.
            if is_directly_below(oid, oid::PKCS1_ARC) && algid.peek_tag() == Some(tag::NULL) {
                algid.read_null()?;
            }
            SignatureParams::None
        };
        // Everything an identifier may carry has been consumed by now.
        algid.finish()?;
        Ok(SignatureAlgorithmIdentifier { oid, params })
    }

    /// The algorithm OID.
    pub fn oid(&self) -> Oid<'a> {
        self.oid
    }

    /// The parameters.
    pub fn params(&self) -> SignatureParams {
        self.params
    }

    /// The `RSASSA-PSS-params`, when this is an `id-RSASSA-PSS` identifier
    /// that carries them.
    pub fn pss_params(&self) -> Option<&PssParams> {
        match &self.params {
            SignatureParams::RsaPss(p) => Some(p),
            SignatureParams::None => None,
        }
    }
}

/// Whether `oid` has one arc more than `parent`, of whatever size.
fn is_directly_below(oid: Oid<'_>, parent: Oid<'_>) -> bool {
    oid.below(parent)
        .and_then(<[u8]>::split_last)
        .is_some_and(|(_, before)| before.iter().all(|octet| octet & 0x80 != 0))
}

/// The OID of a DER `AlgorithmIdentifier` TLV, parameters ignored.
pub(crate) fn algid_oid(der: &[u8]) -> Result<Oid<'_>, Error> {
    let mut algid = Reader::only_sequence(der)?;
    Ok(algid.read_oid()?)
}

/// Whether the signature that this DER `AlgorithmIdentifier` names rests on MD2, MD4, MD5 or
/// SHA-1, in RSASSA-PSS also as the mask. It does not have to be one that this crate can
/// verify, and one that nobody here has heard of is not broken.
pub(crate) fn uses_broken_hash(der: &[u8]) -> Result<bool, Error> {
    let mut algid = Reader::only_sequence(der)?;
    let oid = algid.read_oid()?;
    if oid == algorithm_oid::ID_RSASSA_PSS {
        let mut params = algid.read_sequence()?;
        algid.finish()?;
        return pss_uses_broken_hash(&mut params);
    }
    if !algid.is_empty() {
        algid.read_element()?;
    }
    algid.finish()?;
    // One octet is one arc below 128.
    Ok(matches!(oid.below(oid::PKCS1_ARC), Some([2..=5]))
        || matches!(oid.below(oid::OIW), Some([2..=4 | 13 | 15 | 27 | 29]))
        || matches!(oid, oid::DSA_WITH_SHA1 | oid::ECDSA_WITH_SHA1))
}

/// A field that is left out stands for SHA-1 (RFC 4055 §3.1).
fn pss_uses_broken_hash(params: &mut Reader<'_>) -> Result<bool, Error> {
    let broken = |algid: &[u8]| -> Result<bool, Error> {
        let oid = algid_oid(algid)?;
        Ok(oid == algorithm_oid::ID_SHA1 || matches!(oid.below(oid::DIGESTS), Some([2 | 4 | 5])))
    };
    let mut field = |number| -> Result<Option<&[u8]>, Error> {
        if params.peek_tag() == Some(tag::context(number)) {
            Ok(Some(params.read_tlv(tag::context(number))?))
        } else {
            Ok(None)
        }
    };
    let (message, mask) = (field(0)?, field(1)?);
    for number in [2, 3] {
        field(number)?;
    }
    if !params.is_empty() {
        return Err(Error::Malformed);
    }
    let (Some(message), Some(mask)) = (message, mask) else {
        return Ok(true);
    };
    let mut mask = Reader::only_sequence(mask)?;
    // Another mask than MGF1 has no such digest.
    let mgf1 = mask.read_oid()? == algorithm_oid::ID_MGF1;
    Ok(broken(message)? || (mgf1 && broken(mask.read_element()?)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use straumr_crypto::der::{
        encode_context, encode_integer, encode_null, encode_oid, encode_sequence,
    };
    use straumr_crypto::hash::HashId;
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};

    fn pss_algid(params: &[u8]) -> Vec<u8> {
        encode_sequence(&[encode_oid(algorithm_oid::ID_RSASSA_PSS), params.to_vec()].concat())
    }

    fn pss_params(hash: Oid<'_>, mgf1_hash: Oid<'_>, salt_len: u8) -> Vec<u8> {
        pss_params_with_trailer(hash, mgf1_hash, salt_len, 1)
    }

    fn pss_params_with_trailer(
        hash: Oid<'_>,
        mgf1_hash: Oid<'_>,
        salt_len: u8,
        trailer: u8,
    ) -> Vec<u8> {
        let hash_algid = encode_sequence(&[encode_oid(hash), encode_null()].concat());
        let mgf1_hash_algid = encode_sequence(&[encode_oid(mgf1_hash), encode_null()].concat());
        let mgf_algid =
            encode_sequence(&[encode_oid(algorithm_oid::ID_MGF1), mgf1_hash_algid].concat());
        encode_sequence(
            &[
                encode_context(0, &hash_algid),
                encode_context(1, &mgf_algid),
                encode_context(2, &encode_integer(&[salt_len])),
                encode_context(3, &encode_integer(&[trailer])),
            ]
            .concat(),
        )
    }

    #[test]
    fn decodes_pss_params_and_rejects_defaults() {
        let der = pss_algid(&pss_params(
            algorithm_oid::ID_SHA384,
            algorithm_oid::ID_SHA384,
            48,
        ));
        let alg = SignatureAlgorithmIdentifier::from_der(&der).unwrap();
        assert_eq!(alg.oid(), algorithm_oid::ID_RSASSA_PSS);
        assert_eq!(
            alg.pss_params(),
            Some(&PssParams::for_hash(straumr_crypto::hash::HashId::Sha384))
        );
        assert_eq!(
            alg,
            SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(
                straumr_crypto::hash::HashId::Sha384
            ))
        );
        // Absent parameters and an empty SEQUENCE both mean the SHA-1
        // defaults: unsupported, not silently SHA-256.
        assert_eq!(
            SignatureAlgorithmIdentifier::from_der(&pss_algid(&[])).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        assert_eq!(
            SignatureAlgorithmIdentifier::from_der(&pss_algid(&encode_sequence(&[]))).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        // Trailing junk after the parameters is rejected.
        let mut junk = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 32);
        junk.extend_from_slice(&encode_null());
        assert!(SignatureAlgorithmIdentifier::from_der(&pss_algid(&junk)).is_err());
        // A trailer field other than 1 is malformed.
        let bad_trailer =
            pss_params_with_trailer(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 32, 2);
        assert_eq!(
            SignatureAlgorithmIdentifier::from_der(&pss_algid(&bad_trailer)).err(),
            Some(Error::Malformed)
        );
    }

    /// A key and a signature carry the same structure and share its reader. Only parameters
    /// that are absent mean something different in each.
    #[test]
    fn keys_and_signatures_read_pss_parameters_alike_unless_they_are_absent() {
        use straumr_crypto::der::{Error as DerError, encode_bit_string};
        let modulus = crate::test_util::rsa_test_key_a()
            .public_key()
            .to_pkcs1_der();
        let in_key = |params: &[u8]| {
            let spki = [pss_algid(params), encode_bit_string(&modulus)].concat();
            match AnyPublicKey::from_spki_der(&encode_sequence(&spki)).map_err(Error::from)? {
                AnyPublicKey::RsaPss(_, restriction) => Ok(restriction),
                other => panic!("{other:?}"),
            }
        };
        let in_signature = |params: &[u8]| {
            SignatureAlgorithmIdentifier::from_der(&pss_algid(params))
                .map(|alg| *alg.pss_params().unwrap())
        };
        assert_eq!(in_key(&[]), Ok(PssRestriction::Unrestricted));
        assert_eq!(in_signature(&[]), Err(Error::UnsupportedAlgorithm));

        let good = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA384, 32);
        let hash = encode_sequence(&encode_oid(algorithm_oid::ID_SHA256));
        let salt = encode_context(2, &encode_integer(&[32]));
        let null = encode_null();
        let wrong_tag = |found| {
            Error::Der(DerError::UnexpectedTag {
                expected: tag::SEQUENCE,
                found,
            })
        };
        let read = |mgf1_hash| {
            Ok(PssParams {
                hash: HashId::Sha256,
                mgf1_hash,
                salt_len: 32,
                trailer_field: 1,
            })
        };
        for (params, expected) in [
            // The default of the trailer field is written out here, and may be.
            (good.clone(), read(HashId::Sha384)),
            (encode_sequence(&[]), Err(Error::UnsupportedAlgorithm)),
            (null.clone(), Err(wrong_tag(tag::NULL))),
            (
                encode_sequence(&[encode_context(0, &hash), salt].concat()),
                Err(Error::UnsupportedAlgorithm),
            ),
            (
                pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 20),
                Err(Error::Malformed),
            ),
            (
                pss_params_with_trailer(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 32, 2),
                Err(Error::Malformed),
            ),
            // What is in the structure is looked at before what follows it.
            (
                [good, null.clone()].concat(),
                Err(Error::Der(DerError::TrailingData)),
            ),
            (
                [
                    pss_params(algorithm_oid::ID_SHA1, algorithm_oid::ID_SHA1, 32),
                    null,
                ]
                .concat(),
                Err(Error::UnsupportedAlgorithm),
            ),
            // The tag before the length.
            (alloc::vec![tag::SET, 0x05, 0x00], Err(wrong_tag(tag::SET))),
        ] {
            assert_eq!(in_signature(&params), expected, "{params:02x?}");
            let restricted = expected.map(PssRestriction::Restricted);
            assert_eq!(in_key(&params), restricted, "{params:02x?}");
        }
    }

    /// One salt length has one encoding: shortest, and none for the default.
    #[test]
    fn pss_salt_length_has_one_encoding() {
        use straumr_crypto::der::{encode_tlv, tag};
        let hash = encode_sequence(&encode_oid(algorithm_oid::ID_SHA256));
        let mgf = encode_sequence(&[encode_oid(algorithm_oid::ID_MGF1), hash.clone()].concat());
        let read = |salt: Option<&[u8]>| {
            let salt = salt.map_or_else(Vec::new, |body| {
                encode_context(2, &encode_tlv(tag::INTEGER, body))
            });
            let params = [encode_context(0, &hash), encode_context(1, &mgf), salt].concat();
            SignatureAlgorithmIdentifier::from_der(&pss_algid(&encode_sequence(&params)))
                .map(|alg| alg.pss_params().unwrap().salt_len)
        };
        for (salt, len) in [
            (Some(&[0][..]), 0),
            (Some(&[32]), 32),
            (Some(&[0, 0x80]), 128),
            (Some(&[1, 0]), 256),
            (None, 20),
        ] {
            assert_eq!(read(salt), Ok(len), "{salt:?}");
        }
        for salt in [
            &[20][..],
            &[0, 20],
            &[0, 32],
            &[0, 0, 0x80],
            &[0x80],
            &[],
            &[1, 0, 0, 0, 0],
        ] {
            assert!(read(Some(salt)).is_err(), "{salt:?}");
        }
    }

    #[test]
    fn other_oids_carry_no_params() {
        let der =
            encode_sequence(&[encode_oid(algorithm_oid::SHA256_WITH_RSA), encode_null()].concat());
        let alg = SignatureAlgorithmIdentifier::from_der(&der).unwrap();
        assert_eq!(alg.oid(), algorithm_oid::SHA256_WITH_RSA);
        assert_eq!(alg.params(), SignatureParams::None);
        assert!(alg.pss_params().is_none());
        assert_eq!(
            alg,
            SignatureAlgorithmIdentifier::from_oid(algorithm_oid::SHA256_WITH_RSA)
        );
        let der = encode_sequence(&encode_oid(algorithm_oid::ECDSA_WITH_SHA256));
        let alg = SignatureAlgorithmIdentifier::from_der(&der).unwrap();
        assert_eq!(alg.oid(), algorithm_oid::ECDSA_WITH_SHA256);
        assert_eq!(
            algid_oid(&encode_sequence(&encode_oid(algorithm_oid::ID_ED25519))),
            Ok(algorithm_oid::ID_ED25519)
        );
    }

    /// The parameters of the non-PSS identifiers are validated, not
    /// skipped - `NULL` only after a PKCS#1 v1.5 OID, nothing after any
    /// other, and never anything beyond that.
    #[test]
    fn non_pss_parameters_are_validated() {
        let with = |o: Oid<'_>, params: &[u8]| {
            SignatureAlgorithmIdentifier::from_der(&encode_sequence(
                &[encode_oid(o), params.to_vec()].concat(),
            ))
            .map(|alg| assert_eq!((alg.oid(), alg.params()), (o, SignatureParams::None)))
        };
        // PKCS#1 v1.5: absent or NULL, nothing more.
        assert!(with(algorithm_oid::SHA256_WITH_RSA, &[]).is_ok());
        assert!(with(algorithm_oid::SHA256_WITH_RSA, &encode_null()).is_ok());
        assert!(with(algorithm_oid::SHA1_WITH_RSA, &encode_null()).is_ok());
        assert!(
            with(
                algorithm_oid::SHA256_WITH_RSA,
                &[encode_null(), encode_null()].concat()
            )
            .is_err()
        );
        assert!(with(algorithm_oid::SHA256_WITH_RSA, &encode_integer(&[0])).is_err());
        assert!(with(algorithm_oid::SHA256_WITH_RSA, &encode_sequence(&[])).is_err());
        // ECDSA, and OIDs this crate does not implement: absent only.
        for o in [
            algorithm_oid::ECDSA_WITH_SHA256,
            algorithm_oid::ECDSA_WITH_SHA384,
            algorithm_oid::ECDSA_WITH_SHA512,
            algorithm_oid::ID_ED25519,
            oid::ID_ED448,
            algorithm_oid::ID_ML_DSA_65,
        ] {
            assert!(with(o, &[]).is_ok());
            assert!(with(o, &encode_null()).is_err(), "{o:?} with NULL");
            assert!(with(o, &encode_sequence(&[])).is_err());
            assert!(with(o, &[0xff]).is_err(), "{o:?} with garbage");
        }
    }
}
