//! The TLS 1.2 schemes that a certificate chain of our own asks of a peer.

use crate::signature_registry::SignatureScheme;
use alloc::vec::Vec;
use straumr_pki::local::ShownChain;

/// The schemes that a TLS 1.2 server has to list for the signatures on these
/// certificates (RFC 5246 §7.4.4). `None` if one cannot be read as a whole or named:
/// its outer algorithm alone could name one that it does not have inside.
pub(crate) fn schemes(chain: &ShownChain) -> Option<Vec<SignatureScheme>> {
    let mut needed = chain.signatures(crate::signature_registry::tls12_names)?;
    needed.sort_unstable_by_key(|scheme| scheme.codepoint());
    needed.dedup();
    Some(needed)
}
#[cfg(test)]
mod tests {
    use super::super::IdentityIndex;
    use super::*;
    use crate::test_dates::validity;
    use crate::tls::{
        ClientConfig, ClientPolicy, ConfigError, Identity, IdentityError, ServerConfig, Trust,
    };
    use crate::tls::{ServerPolicy, SigningKey};
    use crate::x509::extension::{basic_constraints, key_usage};
    use crate::x509::{CertSigner, DistinguishedName, Extension, KeyUsageBits};
    use crate::x509::{Certificate, Error};
    use alloc::vec;
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::{
        Oid, encode_bit_string, encode_context, encode_null, encode_oid, encode_sequence,
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    use straumr_crypto::hash::Sha1;
    use straumr_crypto::rsa::RsaPrivateKey;
    use straumr_pki::issue::fixtures::{build_tbs_raw, legacy_extensions};

    fn ecdsa(curve: CurveId, seed: &[u8]) -> SigningKey {
        let mut rng = crate::test_util::drbg(seed, b"shown");
        SigningKey::Ecdsa(EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap())
    }

    fn rsa() -> RsaPrivateKey {
        crate::test_util::rsa_test_key_a()
    }

    fn signer(key: &SigningKey) -> CertSigner<'_> {
        match key {
            SigningKey::Ecdsa(key) => CertSigner::Ecdsa(key),
            SigningKey::Rsa(key) => CertSigner::Rsa(key),
            SigningKey::MlDsa(key) => CertSigner::MlDsa(key),
            SigningKey::External { .. } | SigningKey::Device { .. } => panic!("the key is here"),
        }
    }

    fn issue(
        by: (&str, &SigningKey),
        to: (&str, &SigningKey),
        extensions: &[Extension],
    ) -> Vec<u8> {
        let name = DistinguishedName::common_name;
        let key = to.1.public_key().unwrap();
        Certificate::fixture(
            &signer(by.1),
            &name(by.0),
            Ok(straumr_pki::issue::Profile::from_extensions(
                &name(to.0),
                &key,
                &validity(),
                7,
                extensions,
            )),
        )
        .unwrap()
        .to_der()
        .to_vec()
    }

    /// `leaf` certified by an authority, with `algorithm` in both places and the signature
    /// that `sign` makes.
    fn signed_as(
        algorithm: &[u8],
        issuer: &str,
        subject: &str,
        key: &SigningKey,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let name = DistinguishedName::common_name;
        let spki = key.public_key().unwrap().to_spki_der();
        let extensions = legacy_extensions(false, &[]);
        let tbs = build_tbs_raw(
            1,
            &name(issuer).to_der(),
            &name(subject).to_der(),
            &validity(),
            &spki,
            algorithm,
            &extensions,
        );
        let tbs = tbs.unwrap();
        let signature = encode_bit_string(&sign(&tbs));
        encode_sequence(&[tbs, algorithm.to_vec(), signature].concat())
    }

    #[test]
    fn every_possible_pss_authority_must_be_acceptable() {
        let key = rsa().public_key().clone();
        let rsae = SignatureScheme::RSA_PSS_RSAE_SHA256;
        let pss = SignatureScheme::RSA_PSS_PSS_SHA256;
        for (signers, expected) in [
            (vec![1, 2], vec![rsae, pss]),
            (vec![2, 1], vec![rsae, pss]),
            (vec![], vec![rsae, pss]),
            (vec![3], vec![rsae, pss]),
            (vec![3, 1], vec![rsae]),
            (vec![2], vec![pss]),
        ] {
            let chain = ShownChain::pss_fixture(&key, signers);
            assert_eq!(schemes(&chain).unwrap(), expected);
        }
    }
    #[test]
    fn duplicate_entries_share_the_link_budget() {
        let key = ecdsa(CurveId::P384, b"issuer");
        let ca = issue(
            ("ca", &key),
            ("ca", &key),
            &[basic_constraints(crate::x509::DeclaredRole::Ca {
                path_len: None,
            })],
        );
        let chain = vec![ca; super::super::limits::MAX_OWN_CERTIFICATES];
        ShownChain::check_duplicate_budget(&chain);
    }

    #[test]
    fn a_chain_is_held_to_the_policy_of_its_end() {
        let (p256, p384) = (
            ecdsa(CurveId::P256, b"old"),
            ecdsa(CurveId::P384, b"authority"),
        );
        let (key, middle) = (ecdsa(CurveId::P384, b"leaf"), ecdsa(CurveId::P384, b"mid"));
        let ca = [basic_constraints(crate::x509::DeclaredRole::Ca {
            path_len: None,
        })];
        let end = legacy_extensions(false, &[]);
        let leaf = |by| issue(by, ("leaf", &key), &end);

        let old = issue(("old", &p256), ("old", &p256), &ca);
        let new = issue(("new", &p384), ("new", &p384), &ca);
        let under_old = issue(("old", &p256), ("mid", &middle), &ca);
        let under_new = issue(("new", &p384), ("mid", &middle), &ca);
        // The name and the key of the intermediate, but no authority.
        let imposter = issue(("new", &p384), ("mid", &middle), &end);
        // Two that certified each other.
        let loops = [
            issue(("b", &p384), ("a", &middle), &ca),
            issue(("a", &middle), ("b", &p384), &ca),
        ];
        let below_mid = || leaf(("mid", &middle));
        // Critical policies with a qualifier that nobody here knows. Peers may know it, so the
        // certificate counts as one that can be read.
        let foreign = Extension {
            oid: crate::x509::oid::CERTIFICATE_POLICIES.into(),
            critical: true,
            value: {
                let id = encode_oid(straumr_crypto::oid!(1, 2, 3));
                let qualifier = encode_sequence(&[&id[..], &[5, 0]].concat());
                let policy = encode_sequence(&[id, encode_sequence(&qualifier)].concat());
                encode_sequence(&policy)
            },
        };
        let odd = |by| issue(by, ("mid", &middle), &[ca[0].clone(), foreign.clone()]);
        let odd_leaf = [end.clone(), vec![foreign.clone()]].concat();
        for (chain, forbidden) in [
            (vec![leaf(("old", &p256)), old.clone()], Some(0)),
            (vec![leaf(("new", &p384)), new.clone()], None),
            // Nobody knows who that was, or everybody who pins the leaf.
            (vec![leaf(("old", &p256))], None),
            (vec![leaf(("old", &p256)), new.clone()], None),
            (vec![below_mid(), under_old.clone(), old.clone()], Some(1)),
            (vec![below_mid(), under_old.clone()], None),
            (vec![below_mid(), odd(("old", &p256)), old.clone()], Some(1)),
            (vec![below_mid(), odd(("new", &p384)), new.clone()], None),
            (
                vec![
                    issue(("old", &p256), ("leaf", &key), &odd_leaf),
                    old.clone(),
                ],
                Some(0),
            ),
            // One way is enough, in any order.
            (
                vec![
                    below_mid(),
                    under_old.clone(),
                    old.clone(),
                    under_new.clone(),
                    new.clone(),
                ],
                None,
            ),
            (vec![below_mid(), under_old, old.clone(), imposter], Some(1)),
            // What is on no path does not matter.
            (vec![leaf(("new", &p384)), new, old.clone()], None),
            (
                vec![leaf(("a", &middle)), loops[0].clone(), loops[1].clone()],
                None,
            ),
        ] {
            let identity = Identity::new(chain, key.clone()).unwrap();
            let server = ServerConfig::builder(ServerPolicy::private(), identity.clone());
            let expected = forbidden.map(|index| ConfigError::IdentityIssuerNotPermitted {
                index: IdentityIndex(index),
            });
            assert_eq!(server.build().err(), expected);
            let strict = ClientPolicy::public().no_256_bit_authentication();
            for policy in [ClientPolicy::private(), strict] {
                let client = ClientConfig::builder(policy, Trust::in_a_stranger())
                    .identity(identity.clone());
                assert_eq!(client.build().err(), expected);
            }
            let public = ServerConfig::builder(ServerPolicy::public(), identity);
            assert_eq!(public.build().err(), None);
        }
        // The size of a key counts as well, whatever the profile.
        let authority = SigningKey::Rsa(rsa());
        let chain = vec![
            leaf(("rsa", &authority)),
            issue(("rsa", &authority), ("rsa", &authority), &ca),
        ];
        let identity = Identity::new(chain, key).unwrap();
        for (bits, index) in [(2048, None), (3072, Some(0))] {
            let policy = ServerPolicy::public().min_rsa_bits(bits);
            let error = ServerConfig::builder(policy, identity.clone())
                .build()
                .err();
            let expected = index.map(|index| ConfigError::IdentityIssuerNotPermitted {
                index: IdentityIndex(index),
            });
            assert_eq!(error, expected);
        }
    }

    #[test]
    fn a_leaf_that_may_not_sign_makes_no_identity() {
        let key = ecdsa(CurveId::P384, b"leaf");
        let of = |bits: Option<KeyUsageBits>| {
            let extensions: Vec<Extension> = bits
                .map(|bits| key_usage(bits).unwrap())
                .into_iter()
                .collect();
            let leaf = issue(("leaf", &key), ("leaf", &key), &extensions);
            Identity::new(vec![leaf], key.clone()).err()
        };
        assert_eq!(of(None), None);
        assert_eq!(of(Some(KeyUsageBits::DIGITAL_SIGNATURE)), None);
        let refused = Some(IdentityError::KeyUsage);
        assert_eq!(of(Some(KeyUsageBits::KEY_ENCIPHERMENT)), refused);
        assert_eq!(of(Some(KeyUsageBits::KEY_CERT_SIGN)), refused);
    }

    /// Nobody may be sent a certificate that rests on SHA-1 or something older.
    #[test]
    fn a_broken_hash_under_a_certificate_makes_no_identity() {
        let key = ecdsa(CurveId::P384, b"leaf");
        let own = SigningKey::Rsa(rsa());
        let good = issue(
            ("leaf", &key),
            ("leaf", &key),
            &legacy_extensions(false, &[]),
        );
        let plain = |id: Oid<'_>, null: bool| {
            let null = if null { encode_null() } else { Vec::new() };
            encode_sequence(&[encode_oid(id), null].concat())
        };
        let hash = |id: Oid<'_>| plain(id, false);
        let mgf =
            |id: Oid<'_>| encode_sequence(&[encode_oid(algorithm_oid::ID_MGF1), hash(id)].concat());
        let pss = |fields: &[Vec<u8>]| {
            let params = encode_sequence(&fields.concat());
            encode_sequence(&[encode_oid(algorithm_oid::ID_RSASSA_PSS), params].concat())
        };
        let (sha1, sha256) = (algorithm_oid::ID_SHA1, algorithm_oid::ID_SHA256);
        let sound = [
            encode_context::<0>(&hash(sha256)),
            encode_context::<1>(&mgf(sha256)),
        ];
        for (algorithm, broken) in [
            (plain(algorithm_oid::SHA1_WITH_RSA, true), true),
            (
                plain(straumr_crypto::oid!(1, 2, 840, 113549, 1, 1, 4), true),
                true,
            ),
            (
                plain(straumr_crypto::oid!(1, 2, 840, 10045, 4, 1), false),
                true,
            ),
            (
                plain(straumr_crypto::oid!(1, 2, 840, 10040, 4, 3), false),
                true,
            ),
            // Of the OIW: the first SHA, MD2, MD5, and SHA-1 twice.
            (plain(straumr_crypto::oid!(1, 3, 14, 3, 2, 21), false), true),
            (plain(straumr_crypto::oid!(1, 3, 14, 3, 2, 24), false), true),
            (plain(straumr_crypto::oid!(1, 3, 14, 3, 2, 25), false), true),
            (plain(straumr_crypto::oid!(1, 3, 14, 3, 2, 28), false), true),
            (plain(straumr_crypto::oid!(1, 3, 14, 3, 2, 29), false), true),
            // DES in CBC mode is no signature.
            (plain(straumr_crypto::oid!(1, 3, 14, 3, 2, 7), false), false),
            // Left out is SHA-1, for the message and for the mask.
            (pss(&[]), true),
            (pss(&sound[..1]), true),
            (pss(&sound[1..]), true),
            (
                pss(&[encode_context::<0>(&hash(sha1)), sound[1].clone()]),
                true,
            ),
            (pss(&sound), false),
            (plain(algorithm_oid::SHA256_WITH_RSA, true), false),
            // Others may know what this crate does not.
            (plain(algorithm_oid::ID_ED25519, false), false),
            (plain(straumr_crypto::oid!(1, 2, 3, 4), false), false),
        ] {
            let nothing = |_: &[u8]| vec![0; 64];
            let cert = signed_as(&algorithm, "somebody", "leaf", &key, nothing);
            // An intermediate whose key and purpose nobody asks about.
            let above = vec![good.clone(), cert.clone()];
            for (chain, index) in [(vec![cert], 0), (above, 1)] {
                let expected = broken.then_some(IdentityError::WeakSignature {
                    index: IdentityIndex(index),
                });
                let found = Identity::new(chain, key.clone()).err();
                // The leaf itself has to be one that this crate reads.
                assert_eq!(found, expected, "{algorithm:?} at {index}");
            }
        }

        // One that signed itself vouches for nothing, and only that is exempt: the names
        // are the same in both.
        let sha1 = plain(algorithm_oid::SHA1_WITH_RSA, true);
        let sign = |tbs: &[u8]| rsa().sign_pkcs1v15::<Sha1>(tbs).unwrap();
        let root = signed_as(&sha1, "root", "root", &own, sign);
        let rollover = signed_as(&sha1, "root", "root", &key, sign);
        assert_eq!(Identity::new(vec![root.clone()], own).err(), None);
        assert_eq!(
            Identity::new(vec![good.clone(), root], key.clone()).err(),
            None
        );
        let refused = Some(IdentityError::WeakSignature {
            index: crate::tls::IdentityIndex(1),
        });
        assert_eq!(
            Identity::new(vec![good.clone(), rollover], key.clone()).err(),
            refused
        );

        // And one whose algorithm cannot be told.
        let mut twofold = signed_as(&sha1, "a", "b", &key, sign);
        let outer = twofold
            .windows(sha1.len())
            .rposition(|part| part == sha1)
            .unwrap();
        twofold[outer + sha1.len() - 3] = 11;
        let differ = Error::Malformed(crate::x509::Fault::SignatureAlgorithms);
        for (bad, rule) in [
            (twofold, Some(differ)),
            (vec![0x30, 0], None),
            (vec![1], None),
        ] {
            let error = Identity::new(vec![good.clone(), bad], key.clone()).err();
            let Some(IdentityError::Certificate {
                index: crate::tls::IdentityIndex(1),
                cause,
            }) = error
            else {
                panic!("{error:?}")
            };
            match rule {
                Some(rule) => assert_eq!(cause, rule),
                None => assert!(matches!(cause, Error::Der(_)), "{cause:?}"),
            }
        }
    }
}
