//! Signature schemes offered and accepted by TLS.
//!
//! What a [`SignatureScheme`] stands for depends on the version, and is answered in one place,
//! [`find_by_tls_scheme`], for what is offered and what is checked alike. The algorithms and the
//! policies for them are in [`straumr_pki::signature_registry`].
#![deny(clippy::wildcard_enum_match_arm)]
pub(crate) use straumr_pki::signature_registry::*;
mod code;
mod scheme;
pub use code::SignatureScheme;
pub use scheme::find_by_tls_scheme;
pub(crate) use scheme::{SCHEMES, SigKind, ecdsa_scheme, in_tls12, tls12_names};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::ProtocolVersion;
    use alloc::vec::Vec;
    use straumr_crypto::{
        der::Oid,
        hash::HashId,
        keys::{AnyPublicKey, PssRestriction},
    };
    #[test]
    fn proof_permissions_are_exactly_the_operations_with_a_scheme() {
        use ProtocolVersion::{TLSv1_2, TLSv1_3};
        for &id in AlgorithmId::ALL {
            let policy = SignaturePolicy::empty().permit(id);
            for operation in operations(id) {
                let offered = AlgorithmId::ALL.iter().any(|&name| {
                    operations(name).any(|candidate| candidate == operation)
                        && [TLSv1_2, TLSv1_3]
                            .into_iter()
                            .any(|version| scheme::tls_scheme(name, version, Use::Proof).is_some())
                });
                assert_eq!(
                    policy.has(Use::Proof, operation),
                    offered,
                    "{id} {operation}"
                );
            }
        }
    }

    /// Every code point there is, in both versions and uses. RFC 5246 names a hash
    /// for ECDSA and RFC 8446 a curve too, and TLS 1.3 has PKCS#1 v1.5 in
    /// certificates alone. ML-DSA is for TLS 1.3 alone. SHA-1, EdDSA and Brainpool are nowhere.
    #[test]
    fn a_tls_scheme_has_one_meaning_for_a_version_and_use() {
        use AlgorithmId as Id;
        let both = [
            (0x0804, Id::PssRsaeSha256),
            (0x0805, Id::PssRsaeSha384),
            (0x0806, Id::PssRsaeSha512),
            (0x0809, Id::PssPssSha256),
            (0x080a, Id::PssPssSha384),
            (0x080b, Id::PssPssSha512),
        ];
        let pkcs1 = [
            (0x0401, Id::Pkcs1Sha256),
            (0x0501, Id::Pkcs1Sha384),
            (0x0601, Id::Pkcs1Sha512),
        ];
        let any = [
            (0x0403, Id::EcdsaSha256AnyCurve),
            (0x0503, Id::EcdsaSha384AnyCurve),
            (0x0603, Id::EcdsaSha512AnyCurve),
        ];
        let pq = [
            (0x0904, Id::MlDsa44),
            (0x0905, Id::MlDsa65),
            (0x0906, Id::MlDsa87),
        ];
        let pairs = [
            (0x0403, Id::EcdsaP256Sha256),
            (0x0503, Id::EcdsaP384Sha384),
            (0x0603, Id::EcdsaP521Sha512),
        ];
        let (tls12, tls13) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
        for (version, usage, expected) in [
            (tls12, Use::Proof, [&both[..], &pkcs1, &any].concat()),
            (tls12, Use::Chain, [&both[..], &pkcs1, &any].concat()),
            (tls13, Use::Proof, [&both[..], &pairs, &pq].concat()),
            (tls13, Use::Chain, [&both[..], &pkcs1, &pairs, &pq].concat()),
        ] {
            for code in 0..=u16::MAX {
                let scheme = SignatureScheme::numbered(code);
                let found = find_by_tls_scheme(version, usage, scheme);
                let known = expected.iter().find(|(c, _)| *c == code).map(|(_, id)| *id);
                assert_eq!(found, known, "{version:?} {code:#x}");
                // Whatever can be verified can be offered.
                assert!(known.is_none() || SCHEMES.contains(&scheme));
            }
        }
    }
    /// What a server has to list for a certificate, for every kind of signature.
    #[test]
    fn a_certificate_needs_the_scheme_of_the_key_that_signed_it() {
        use straumr_crypto::algorithm_oid;
        use straumr_crypto::rsa::PssParams;
        use straumr_pki::x509::SignatureAlgorithmIdentifier as Algorithm;
        let rsa = AnyPublicKey::Rsa(rsa_key_of(2048));
        let pss = AnyPublicKey::RsaPss(rsa_key_of(2048), PssRestriction::Unrestricted);
        let names = |algorithm: &Algorithm, issuer: Option<&AnyPublicKey>| {
            let names = tls12_names(algorithm, issuer);
            names.map(|names| names.iter().map(|s| s.codepoint()).collect::<Vec<_>>())
        };
        let by_oid = |oid: Oid<'_>| names(&Algorithm::from_oid(oid).unwrap(), None);
        assert_eq!(by_oid(algorithm_oid::SHA1_WITH_RSA).unwrap(), [0x0201]);
        assert_eq!(by_oid(algorithm_oid::SHA256_WITH_RSA).unwrap(), [0x0401]);
        assert_eq!(by_oid(algorithm_oid::ECDSA_WITH_SHA256).unwrap(), [0x0403]);
        assert_eq!(by_oid(algorithm_oid::ECDSA_WITH_SHA512).unwrap(), [0x0603]);
        assert_eq!(by_oid(algorithm_oid::ID_ED25519), None);
        let mut params = PssParams::for_hash(HashId::Sha256);
        let sha256 = Algorithm::rsa_pss(params);
        assert_eq!(names(&sha256, Some(&rsa)).unwrap(), [0x0804]);
        assert_eq!(names(&sha256, Some(&pss)).unwrap(), [0x0809]);
        assert_eq!(names(&sha256, None).unwrap(), [0x0804, 0x0809]);
        params = PssParams::new(HashId::Sha256, HashId::Sha256, 20);
        assert_eq!(names(&Algorithm::rsa_pss(params), Some(&rsa)), None);
    }

    fn rsa_key_of(bits: usize) -> straumr_crypto::rsa::RsaPublicKey {
        let mut n = alloc::vec![0u8; bits.div_ceil(8)];
        n[0] = 1 << ((bits - 1) % 8);
        *n.last_mut().unwrap() |= 1;
        let wide = straumr_crypto::rsa::RsaPolicy {
            min_bits: 16,
            max_bits: 20_000,
            ..straumr_crypto::rsa::RsaPolicy::DEFAULT
        };
        straumr_crypto::rsa::RsaPublicKey::try_new_with_policy(
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&n),
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&[1, 0, 1]),
            &wide,
        )
        .unwrap()
    }
}
