//! What a certificate chain of our own shows of who signed it, worked out once for every
//! configuration and connection that uses it.

use super::{IdentityIndex, codec::SignatureScheme};
use crate::signature_registry::SignaturePolicy;
use crate::tls::pki::profile::CaRole;
use crate::x509::cert::{AdmissionError, CertificateRef};
#[cfg(test)]
use crate::x509::{Certificate, Error};
use crate::x509::{KeptAlgorithm, SignatureAlgorithmIdentifier};
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;

/// One certificate, as far as it can be read. What cannot is `None`: peers can know more
/// than this crate does.
#[derive(Clone)]
struct Link {
    algorithm: KeptAlgorithm,
    /// Without a floor for its size. That is for a policy to judge.
    key: AnyPublicKey,
    /// An issuer that verifiers accept as one.
    authority: bool,
    /// By its own key. The names alone do not say that: a certificate for the next key of an
    /// authority has the same two.
    self_signed: bool,
    /// The places of those whose key made the signature.
    signers: Vec<IdentityIndex>,
}

impl Link {
    /// Of the signature on it.
    fn algorithm(&self) -> SignatureAlgorithmIdentifier<'_> {
        self.algorithm.get()
    }
}

/// Reads each certificate of a chain of our own strictly, and keeps why one cannot be read.
/// Whoever makes an identity does this once and takes everything from it.
pub(crate) fn read_chain(chain: &[Vec<u8>]) -> Vec<Result<CertificateRef<'_>, AdmissionError>> {
    chain
        .iter()
        .map(|der| CertificateRef::identity(der))
        .collect()
}

pub(crate) struct ShownChain(Vec<Option<Link>>);

impl ShownChain {
    /// What [`read_chain`] made of the chain, with every certificate in its place.
    pub(crate) fn of(
        certs: &[Result<CertificateRef<'_>, AdmissionError>],
    ) -> Result<Self, super::IdentityError> {
        Self::with_limit(certs, super::limits::MAX_OWN_LINK_CHECKS)
    }

    fn with_limit(
        certs: &[Result<CertificateRef<'_>, AdmissionError>],
        maximum: usize,
    ) -> Result<Self, super::IdentityError> {
        use alloc::collections::BTreeMap;
        let mut subjects = BTreeMap::<crate::x509::NameRef<'_>, Vec<IdentityIndex>>::new();
        let mut first = BTreeMap::new();
        for (at, cert) in certs.iter().enumerate() {
            let at = IdentityIndex(at);
            if let Ok(cert) = cert
                && *first.entry(cert.fields.der).or_insert(at) == at
            {
                subjects
                    .entry(cert.fields.subject_der())
                    .or_default()
                    .push(at);
            }
        }
        let mut links: Vec<Option<Link>> = Vec::with_capacity(certs.len());
        let mut remaining = maximum;
        for (at, cert) in certs.iter().enumerate() {
            let at = IdentityIndex(at);
            let Ok(cert) = cert else {
                links.push(None);
                continue;
            };
            let fields = &cert.fields;
            // Identical certificates have the same signers and authority.
            // Keep each position, checking only the first copy in either role.
            let original = first[fields.der];
            if at != original {
                links.push(links[original.0].clone());
                continue;
            }
            let mut signers = Vec::new();
            for &by in subjects.get(&fields.issuer_der()).into_iter().flatten() {
                remaining = remaining
                    .checked_sub(1)
                    .ok_or(super::IdentityError::Links { maximum })?;
                if certs[by.0]
                    .as_ref()
                    .is_ok_and(|issuer| fields.verify_signature_with(&issuer.key).is_ok())
                {
                    signers.push(by);
                }
            }
            let issues = |role: CaRole| role.permits(fields.constraints.status, fields.usage);
            links.push(Some(Link {
                algorithm: fields.signed.algorithm().keep(),
                key: cert.key.clone(),
                authority: issues(CaRole::Intermediate) || issues(CaRole::Anchor),
                self_signed: signers.contains(&at),
                signers,
            }));
        }
        Ok(Self(links))
    }

    /// Such a signature vouches for nothing, and nobody relies on it.
    pub(crate) fn is_self_signed(&self, at: IdentityIndex) -> bool {
        self.link(at).is_some_and(|link| link.self_signed)
    }

    fn link(&self, at: IdentityIndex) -> Option<&Link> {
        self.0.get(at.0)?.as_ref()
    }

    /// The certificate whose signature `policy` forbids, if every path from the leaf comes to
    /// one.
    ///
    /// Only pairs of a certificate and its issuer are judged, and only if both are here. An
    /// issuer that is left out, or that this crate cannot read, says nothing: peers can have
    /// it, trust the certificate below it as itself, or know its algorithm. One that is no
    /// authority is no way out, since no verifier goes over it. A loop leads nowhere and is
    /// no way out either, but if nothing in it is forbidden, neither is the chain: that no
    /// verifier gets anywhere with it is not for a policy to say.
    pub(crate) fn forbidden_by(&self, policy: &SignaturePolicy) -> Option<IdentityIndex> {
        let mut forbidden = None;
        let mut paths = alloc::vec![IdentityIndex(0)];
        let mut visited = alloc::vec![false; self.0.len()];
        *visited.first_mut()? = true;
        let mut next = 0;
        while let Some(&at) = paths.get(next) {
            next += 1;
            let link = self.link(at)?;
            let mut issuers = link
                .signers
                .iter()
                .filter_map(|&by| Some((by, self.link(by).filter(|issuer| issuer.authority)?)))
                .peekable();
            if link.self_signed || issuers.peek().is_none() {
                return None;
            }
            for (by, issuer) in issuers {
                let verdict = policy.check_chain_signature(&issuer.key, &link.algorithm());
                if verdict.is_err() {
                    forbidden.get_or_insert(at);
                } else if !core::mem::replace(&mut visited[by.0], true) {
                    paths.push(by);
                }
            }
        }
        forbidden
    }

    /// The schemes that a TLS 1.2 server has to list for the signatures on these
    /// certificates (RFC 5246 §7.4.4). `None` if one cannot be read as a whole or named:
    /// its outer algorithm alone could name one that it does not have inside.
    pub(crate) fn schemes(&self) -> Option<Vec<SignatureScheme>> {
        let mut needed = Vec::new();
        for link in &self.0 {
            let link = link.as_ref()?;
            if link.self_signed {
                continue;
            }
            // Disclose the chain only if the peer accepts every possible
            // authority form. A non-authority namesake cannot narrow the
            // conservative list used when the issuer was omitted.
            let mut known = false;
            for issuer in link
                .signers
                .iter()
                .filter_map(|&by| self.link(by))
                .filter(|issuer| issuer.authority)
            {
                known = true;
                needed.extend(crate::signature_registry::tls12_names(
                    &link.algorithm(),
                    Some(&issuer.key),
                )?);
            }
            if !known {
                needed.extend(crate::signature_registry::tls12_names(
                    &link.algorithm(),
                    None,
                )?);
            }
        }
        needed.sort_unstable_by_key(|scheme| scheme.codepoint());
        needed.dedup();
        Some(needed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dates::validity;
    use crate::tls::{
        ClientConfig, ClientPolicy, ConfigError, Identity, IdentityError, ServerConfig, Trust,
    };
    use crate::tls::{ServerPolicy, SigningKey};
    use crate::x509::cert::{build_tbs_raw, legacy_extensions};
    use crate::x509::extension::{basic_constraints, key_usage};
    use crate::x509::{CertSigner, DistinguishedName, Extension, KeyUsageBits};
    use alloc::vec;
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::{
        Oid, encode_bit_string, encode_context, encode_null, encode_oid, encode_sequence,
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    use straumr_crypto::hash::Sha1;
    use straumr_crypto::rsa::RsaPrivateKey;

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
            SigningKey::External { .. } | SigningKey::Device { .. } => unreachable!(),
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
            Ok(crate::x509::Profile::from_extensions(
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

    /// Every path has to be good to its end, or lead to where nothing is known.
    #[test]
    fn every_possible_pss_authority_must_be_acceptable() {
        use straumr_crypto::{hash::HashId, keys::PssRestriction, rsa::PssParams};
        let key = rsa().public_key().clone();
        let link = |key, authority, self_signed, signers| {
            Some(Link {
                algorithm: SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(
                    HashId::Sha256,
                ))
                .keep(),
                key,
                authority,
                self_signed,
                signers,
            })
        };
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
            let restricted = || AnyPublicKey::RsaPss(key.clone(), PssRestriction::Unrestricted);
            let chain = ShownChain(vec![
                link(
                    AnyPublicKey::Rsa(key.clone()),
                    false,
                    false,
                    signers.into_iter().map(IdentityIndex).collect(),
                ),
                link(AnyPublicKey::Rsa(key.clone()), true, true, vec![]),
                link(restricted(), true, true, vec![]),
                link(restricted(), false, true, vec![]),
            ]);
            assert_eq!(chain.schemes().unwrap(), expected);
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
        let parsed = read_chain(&chain);
        assert!(matches!(
            ShownChain::with_limit(&parsed, 0),
            Err(IdentityError::Links { maximum: 0 })
        ));
        let shown = ShownChain::with_limit(&parsed, 1).unwrap();
        assert!(shown.is_self_signed(IdentityIndex(chain.len() - 1)));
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
