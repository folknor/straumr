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
//! fits the entire algorithm to the issuer key. The policy and the verifier
//! both see the same digest, MGF1 digest and salt length.

use straumr_crypto::algorithm_oid;

use super::{Error, fault::PssField, oid};
use straumr_crypto::der::{AlgorithmIdentifier, Oid, OidBuf};
use straumr_crypto::keys::PssParamsError;
use straumr_crypto::rsa::PssParams;

use straumr_crypto::signature::SignatureAlgorithm;

/// The decoded algorithm or an unknown OID retained for inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureAlgorithmIdentifier<'a>(Identifier<Oid<'a>>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Identifier<T> {
    Known(SignatureAlgorithm),
    Unknown(T),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeptAlgorithm(Identifier<OidBuf>);

impl KeptAlgorithm {
    pub(crate) fn get(&self) -> SignatureAlgorithmIdentifier<'_> {
        SignatureAlgorithmIdentifier(match &self.0 {
            Identifier::Unknown(oid) => Identifier::Unknown(oid.as_oid()),
            Identifier::Known(algorithm) => Identifier::Known(*algorithm),
        })
    }
}

impl<'a> SignatureAlgorithmIdentifier<'a> {
    pub(crate) fn keep(self) -> KeptAlgorithm {
        KeptAlgorithm(match self.0 {
            Identifier::Unknown(oid) => Identifier::Unknown(oid.into()),
            Identifier::Known(algorithm) => Identifier::Known(algorithm),
        })
    }

    /// An OID that needs no parameters.
    pub fn from_oid(oid: Oid<'a>) -> Result<Self, Error> {
        if oid == algorithm_oid::ID_RSASSA_PSS {
            return Err(Error::UnsupportedPssParameters);
        }
        Ok(Self(
            SignatureAlgorithm::from_oid(oid).map_or(Identifier::Unknown(oid), Identifier::Known),
        ))
    }

    /// A PSS identifier with exact parameters.
    pub fn rsa_pss(params: PssParams) -> Self {
        Self(Identifier::Known(SignatureAlgorithm::Pss(params)))
    }

    /// Decode one complete DER identifier.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        Self::read(&AlgorithmIdentifier::from_der(der)?)
    }

    pub(crate) fn read(id: &AlgorithmIdentifier<'a>) -> Result<Self, Error> {
        Ok(Self(
            SignatureAlgorithm::read(id)
                .map_err(in_signature)?
                .map_or(Identifier::Unknown(id.oid()), Identifier::Known),
        ))
    }

    /// Algorithm including all parameters, if supported.
    pub fn algorithm(&self) -> Option<SignatureAlgorithm> {
        match self.0 {
            Identifier::Known(a) => Some(a),
            Identifier::Unknown(_) => None,
        }
    }

    /// The original OID, including for unknown algorithms.
    pub fn oid(&self) -> Oid<'a> {
        match self.0 {
            Identifier::Known(a) => a.oid(),
            Identifier::Unknown(oid) => oid,
        }
    }

    /// Exact RSA-PSS parameters.
    pub fn pss_params(&self) -> Option<&PssParams> {
        if let Identifier::Known(SignatureAlgorithm::Pss(p)) = &self.0 {
            Some(p)
        } else {
            None
        }
    }
}

/// Keys have the same parameters and the same reader, which does not say whose they are.
fn in_signature(error: PssParamsError) -> Error {
    match error {
        PssParamsError::Der(cause) => Error::Der(cause),
        PssParamsError::UnsupportedAlgorithm => Error::UnsupportedPssParameters,
        PssParamsError::Rule(rule) => PssField::Signature.breaks(rule),
    }
}

/// Whether the signature that `algorithm` names rests on MD2, MD4, MD5 or
/// SHA-1, or on the SHA that came before it, in RSASSA-PSS also as the mask. It does not have
/// to be one that this crate can verify, and one that nobody here has heard of is not broken.
pub(crate) fn uses_broken_hash(algorithm: &AlgorithmIdentifier<'_>) -> Result<bool, Error> {
    let oid = algorithm.oid();
    if oid == algorithm_oid::ID_RSASSA_PSS {
        let broken = |oid: Oid<'_>| {
            oid == algorithm_oid::ID_SHA1 || matches!(oid.below(oid::DIGESTS), Some([2 | 4 | 5]))
        };
        let straumr_crypto::keys::NamedDigests { message, mask } =
            PssParams::named_digests(algorithm)?;
        return Ok(broken(message) || mask.is_some_and(broken));
    }
    // One octet is one arc below 128. In the arc of the OIW: 2 to 4 are RSA with MD4 or MD5, 13
    // and 21 DSA and 15 RSA with the first SHA, 24 and 25 RSA with MD2 and MD5, 27 and 28 DSA
    // and 29 RSA with SHA-1.
    let oiw = matches!(
        oid.below(oid::OIW),
        Some([2..=4 | 13 | 15 | 21 | 24 | 25 | 27..=29])
    );
    Ok(oiw
        || matches!(oid.below(algorithm_oid::PKCS1_ARC), Some([2..=5]))
        || matches!(oid, oid::DSA_WITH_SHA1 | oid::ECDSA_WITH_SHA1))
}

#[cfg(test)]
mod tests {
    use super::super::Fault;
    use super::*;
    use alloc::vec::Vec;
    use straumr_crypto::der::{
        encode_context, encode_integer, encode_null, encode_oid, encode_sequence, tag,
    };
    use straumr_crypto::hash::HashId;
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction, PssRule};

    use straumr_test_crypto::pss::identifier as pss_algid;
    fn pss_params(hash: Oid<'_>, mgf1_hash: Oid<'_>, salt_len: u8) -> Vec<u8> {
        pss_params_with_trailer(hash, mgf1_hash, salt_len, 1)
    }

    fn pss_params_with_trailer(
        hash: Oid<'_>,
        mgf1_hash: Oid<'_>,
        salt_len: u8,
        trailer: u8,
    ) -> Vec<u8> {
        straumr_test_crypto::pss::params(hash, Some(mgf1_hash), Some(salt_len), Some(trailer))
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
            Some(Error::UnsupportedPssParameters)
        );
        assert_eq!(
            SignatureAlgorithmIdentifier::from_der(&pss_algid(&encode_sequence(&[]))).err(),
            Some(Error::UnsupportedPssParameters)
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
            Some(PssField::Signature.breaks(PssRule::TrailerField))
        );
    }

    /// A key and a signature carry the same structure and share its reader. Only parameters
    /// that are absent mean something different in each.
    #[test]
    fn keys_and_signatures_read_pss_parameters_alike_unless_they_are_absent() {
        use straumr_crypto::der::{Error as DerError, Fault as DerFault};
        let modulus = straumr_test_crypto::rsa_test_key_a()
            .public_key()
            .to_pkcs1_der();
        let in_key = |params: &[u8]| {
            let spki = straumr_test_crypto::pss::spki(&modulus, params);
            match AnyPublicKey::from_spki_der(&spki).map_err(Error::from)? {
                AnyPublicKey::RsaPss(_, restriction) => Ok(restriction),
                other => panic!("{other:?}"),
            }
        };
        let in_signature = |params: &[u8]| {
            SignatureAlgorithmIdentifier::from_der(&pss_algid(params))
                .map(|alg| *alg.pss_params().unwrap())
        };
        assert_eq!(in_key(&[]), Ok(PssRestriction::Unrestricted));
        assert_eq!(in_signature(&[]), Err(Error::UnsupportedPssParameters));

        let good = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA384, 32);
        let hash = encode_sequence(&encode_oid(algorithm_oid::ID_SHA256));
        let salt = encode_context::<2>(&encode_integer(&[32]));
        let null = encode_null();
        let wrong_tag = |found| {
            Error::Der(DerError::UnexpectedTag {
                expected: tag::SEQUENCE,
                found,
            })
        };
        let foreign_digest = |over_message| {
            let id = encode_oid(straumr_crypto::oid!(1, 2, 3, 4));
            let foreign = encode_sequence(&[id, encode_integer(&[7])].concat());
            let (message, mask) = if over_message {
                (&foreign, &hash)
            } else {
                (&hash, &foreign)
            };
            let mgf = [encode_oid(algorithm_oid::ID_MGF1), mask.clone()].concat();
            let fields = [
                encode_context::<0>(message),
                encode_context::<1>(&encode_sequence(&mgf)),
            ];
            encode_sequence(&fields.concat())
        };
        let read = |mgf1_hash| {
            Ok(PssParams::new(
                straumr_crypto::rsa::PssDigests {
                    message: HashId::Sha256,
                    mask: mgf1_hash,
                },
                32,
            ))
        };
        for (params, expected) in [
            // The default of the trailer field is written out here, and may be.
            (good.clone(), read(HashId::Sha384)),
            (encode_sequence(&[]), Err(Error::UnsupportedPssParameters)),
            // Another digest can have parameters of its own, over the message as in the mask.
            (foreign_digest(true), Err(Error::UnsupportedPssParameters)),
            (foreign_digest(false), Err(Error::UnsupportedPssParameters)),
            (null.clone(), Err(wrong_tag(tag::NULL))),
            (
                encode_sequence(&[encode_context::<0>(&hash), salt].concat()),
                Err(Error::UnsupportedPssParameters),
            ),
            (
                pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 20),
                Err(PssField::Signature.breaks(PssRule::ExplicitDefaultSaltLength)),
            ),
            (
                pss_params_with_trailer(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 32, 2),
                Err(PssField::Signature.breaks(PssRule::TrailerField)),
            ),
            // What follows the structure is looked at before what is in it.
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
                Err(Error::Der(DerError::TrailingData)),
            ),
            (alloc::vec![tag::SET, 0], Err(wrong_tag(tag::SET))),
            (
                alloc::vec![tag::SEQUENCE, 5, 0],
                Err(Error::Der(DerError::Truncated)),
            ),
        ] {
            assert_eq!(in_signature(&params), expected, "{params:02x?}");
            // The rule is the same, and it is told of the key that has the parameters.
            let restricted = expected
                .map(|params| PssRestriction::Restricted(params.minimum()))
                .map_err(|error| match error {
                    Error::Malformed(Fault::PssParameters(PssField::Signature, rule)) => {
                        PssField::PublicKey.breaks(rule)
                    }
                    // The four-octet SPKI header precedes this AlgorithmIdentifier.
                    Error::Der(DerError::UnexpectedTag { expected, found }) => {
                        Error::Der(DerError::At {
                            position: 17,
                            expected: Some(expected),
                            fault: DerFault::UnexpectedTag(found),
                        })
                    }
                    Error::Der(DerError::TrailingData) => Error::Der(DerError::At {
                        position: 17 + params.len() - 2,
                        expected: None,
                        fault: DerFault::TrailingData,
                    }),
                    Error::Der(DerError::Truncated) => Error::Der(DerError::At {
                        position: 17,
                        expected: None,
                        fault: DerFault::Truncated,
                    }),
                    error => error,
                });
            assert_eq!(in_key(&params), restricted, "{params:02x?}");
        }
    }

    /// One salt length has one encoding: shortest, and none for the default.
    #[test]
    fn pss_salt_length_has_one_encoding() {
        use straumr_crypto::der::encode_tlv;
        let hash = encode_sequence(&encode_oid(algorithm_oid::ID_SHA256));
        let mgf = encode_sequence(&[encode_oid(algorithm_oid::ID_MGF1), hash.clone()].concat());
        let read = |salt: Option<&[u8]>| {
            let salt = salt.map_or_else(Vec::new, |body| {
                encode_context::<2>(&encode_tlv(tag::Tag::INTEGER, body))
            });
            let params = [encode_context::<0>(&hash), encode_context::<1>(&mgf), salt].concat();
            SignatureAlgorithmIdentifier::from_der(&pss_algid(&encode_sequence(&params)))
                .map(|alg| alg.pss_params().unwrap().salt_len())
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
        assert_eq!(
            alg.algorithm(),
            Some(SignatureAlgorithm::RsaPkcs1(HashId::Sha256))
        );
        assert!(alg.pss_params().is_none());
        assert_eq!(
            alg,
            SignatureAlgorithmIdentifier::from_oid(algorithm_oid::SHA256_WITH_RSA).unwrap()
        );
        let der = encode_sequence(&encode_oid(algorithm_oid::ECDSA_WITH_SHA256));
        let alg = SignatureAlgorithmIdentifier::from_der(&der).unwrap();
        assert_eq!(alg.oid(), algorithm_oid::ECDSA_WITH_SHA256);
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
            .map(|alg| assert_eq!((alg.oid(), alg.pss_params()), (o, None)))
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
