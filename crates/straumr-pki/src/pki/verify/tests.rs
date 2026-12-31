use super::*;
use crate::pki::test_support::*;
use crate::refusal::expect::*;
use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
use crate::x509::{Certificate, DistinguishedName, Time};
use crate::x509::{Validity, oid};
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::Oid;
use straumr_test_support::from_hex_vec;

mod anchors;
mod signatures;

#[test]
fn rfc8448_self_signed_anchor() {
    // The RFC 8448 server certificate is self-signed ("rsa" -> "rsa"); its
    // key is RSA-1024, so a default-policy verify would refuse it on the
    // min_rsa_bits check. Lower the floor for this single legacy fixture.
    let cert_der = from_hex_vec(include_str!("../../../testdata/rfc8448_certificate.hex"));

    let mut store = RootCertStore::new();
    store.add_der(cert_der.clone()).unwrap();

    let relaxed = SignaturePolicy::modern().with_min_rsa_bits(1024);
    let leaf_key = Verifier::new(
        &store,
        &CrlStore::new(),
        &now(),
        &relaxed,
        ChainPurpose::Server,
    )
    .verify(&[cert_der])
    .map(|path| path.leaf_key)
    .unwrap();
    assert!(matches!(leaf_key, AnyPublicKey::Rsa(_)));
}

/// A root that is installed may have the serial number zero, and a peer's certificate may
/// not, which is found before anybody asks what the policy thinks of its key.
#[test]
fn a_serial_of_zero_is_for_anchors_only() {
    use crate::x509::cert::{build_tbs_raw, legacy_extensions};
    use straumr_crypto::der::{algorithm_identifier, encode_bit_string, encode_sequence};
    use straumr_crypto::hash::Sha256;
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("zero root");
    let algorithm = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&key),
        &name,
        crate::x509::Profile::new(
            &DistinguishedName::common_name("leaf.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((rsa_test_key_b().public_key()).clone()),
            &validity(),
            2,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();
    for (serial, own, small_key) in [
        (
            0u64,
            Some(Fault::at(Reason::InvalidSerial, crate::ChainIndex(0))),
            Reason::InvalidSerial,
        ),
        (1, None, Reason::DisallowedKey),
    ] {
        let tbs = build_tbs_raw(
            serial,
            &name.to_der(),
            &name.to_der(),
            &validity(),
            &AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der(),
            &algorithm,
            &legacy_extensions(true, &[]),
        )
        .unwrap();
        let signature = encode_bit_string(&key.sign_pkcs1v15::<Sha256>(&tbs).unwrap());
        let root = encode_sequence(&[tbs, algorithm.clone(), signature].concat());
        let parsed = Certificate::decode_checked(&root).unwrap();
        assert_eq!(parsed.fields.serial, serial.into());

        let mut store = RootCertStore::new();
        store.add_der(root.clone()).unwrap();
        assert_eq!(store.len(), 1);
        let verify = |policy: &SignaturePolicy, der: &[u8]| {
            let (crls, time) = (CrlStore::new(), &now());
            Verifier::new(&store, &crls, time, policy, ChainPurpose::Server)
                .verify(&[der.to_vec()])
                .err()
        };
        assert_eq!(verify(&policy(), leaf.to_der()), None);
        assert_eq!(verify(&policy(), &root), own);
        let reference = ReferenceName::parse("leaf.example").unwrap();
        for supplied in [false, true] {
            let result = platform_leaf(
                &root,
                ExpectedName::Exempt(&reference),
                if supplied {
                    crate::pki::LeafSource::Extra
                } else {
                    crate::pki::LeafSource::Peer
                },
                &policy(),
            );
            if serial == 0 {
                assert_eq!(result.unwrap_err().reason(), &Reason::InvalidSerial);
            } else {
                assert_eq!(result.is_ok(), supplied);
            }
        }
        let unchecked = decode_peer(&root, PeerRole::Unchecked(&policy()));
        if serial == 0 {
            assert_eq!(unchecked.unwrap_err(), Reason::InvalidSerial);
        } else {
            unchecked.unwrap();
        }
        let refused = Some(Fault::at(small_key, crate::ChainIndex(0)));
        assert_eq!(verify(&policy().with_min_rsa_bits(4096), &root), refused);
    }
}

#[test]
fn two_cert_chain_to_root() {
    let ca_key = rsa_test_key_a();
    let leaf_key = rsa_test_key_b();
    let ca_name = DistinguishedName::common_name("straumr Root");
    let leaf_name = DistinguishedName::common_name("leaf.example");

    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::x509::Profile::new(
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((leaf_key.public_key()).clone()),
            &validity(),
            2,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();

    // Within the validity window (exercises the expiry check positively).
    let now = Time::fixture();
    let policy = policy();
    // Chain with the leaf alone (root supplied by the store).
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy,
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec()])
    .unwrap();
    // Chain that also carries the root certificate.
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy,
        ChainPurpose::Server,
    )
    .verify(&[leaf.to_der().to_vec(), root.to_der().to_vec()])
    .unwrap();
}

#[test]
fn platform_and_builtin_leaf_profiles_agree() {
    use crate::x509::{CertSigner, GeneralName, extension::*};

    let key = rsa_test_key_a();

    let signer = CertSigner::Rsa(&key);
    let issuer = DistinguishedName::common_name("profile issuer");
    let subject = DistinguishedName::common_name("leaf.example");
    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&key),
        &issuer,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der()).unwrap();

    for (extension, accepted) in [
        (
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            true,
        ),
        (
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            false,
        ),
        (
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_CERT_SIGN).unwrap(),
            false,
        ),
        (
            name_constraints(crate::x509::ConstraintSet {
                permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
                    ".example".into(),
                )]),
                excluded: &[],
            })
            .unwrap(),
            false,
        ),
        (
            policy_mappings(&[crate::x509::extension::Mapping {
                issuer: &PolicyOid::from_static(straumr_crypto::oid!(1, 2, 3)),
                subject: &PolicyOid::from_static(straumr_crypto::oid!(1, 2, 4)),
            }])
            .unwrap(),
            false,
        ),
        (inhibit_any_policy(1), false),
    ] {
        let leaf = Certificate::fixture(
            &signer,
            &issuer,
            Ok(crate::x509::Profile::from_extensions(
                &subject,
                &AnyPublicKey::Rsa(key.public_key().clone()),
                &validity(),
                2,
                &[
                    subject_alt_name(&[GeneralName::Dns("leaf.example".into())]).unwrap(),
                    extension,
                ],
            )),
        )
        .unwrap();
        let der = leaf.to_der();
        assert_eq!(
            platform_leaf(
                der,
                ExpectedName::Required(&ReferenceName::parse("leaf.example").unwrap()),
                crate::pki::LeafSource::Peer,
                &policy()
            )
            .is_ok(),
            accepted
        );
        // An exemption is about the name and nothing else.
        let other = ReferenceName::parse("other.example").unwrap();
        assert!(
            platform_leaf(
                der,
                ExpectedName::Required(&other),
                crate::pki::LeafSource::Peer,
                &policy()
            )
            .is_err()
        );
        assert_eq!(
            platform_leaf(
                der,
                ExpectedName::Exempt(&other),
                crate::pki::LeafSource::Peer,
                &policy()
            )
            .is_ok(),
            accepted
        );
        assert_eq!(
            Verifier::new(
                &roots,
                &CrlStore::new(),
                &now(),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[der.to_vec()])
            .is_ok(),
            accepted
        );
    }
}

#[test]
fn external_leaf_pin_and_ca_leaf_require_the_exact_fingerprint() {
    use crate::x509::{CertSigner, GeneralName, extension::*};

    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let name = DistinguishedName::common_name("leaf.example");
    let external = DistinguishedName::common_name("issuer");
    for (issuer, ca) in [(&external, false), (&name, true)] {
        let issue = |serial| {
            Certificate::fixture(
                &signer,
                issuer,
                Ok(crate::x509::Profile::from_extensions(
                    &name,
                    &signer.public_key(),
                    &validity(),
                    serial,
                    &[
                        basic_constraints(if ca {
                            crate::x509::DeclaredRole::Ca { path_len: None }
                        } else {
                            crate::x509::DeclaredRole::EndEntity
                        }),
                        subject_alt_name(&[GeneralName::Dns("leaf.example".into())]).unwrap(),
                    ],
                )),
            )
            .unwrap()
            .to_der()
            .to_vec()
        };
        let pinned = issue(1);
        let mut roots = RootCertStore::new();
        roots.add_der(pinned.clone()).unwrap();
        for supplied in [false, true] {
            let ask = |name| {
                let name = ReferenceName::parse(name).unwrap();
                platform_leaf(
                    &pinned,
                    ExpectedName::Required(&name),
                    if supplied {
                        crate::pki::LeafSource::Extra
                    } else {
                        crate::pki::LeafSource::Peer
                    },
                    &policy(),
                )
                .is_ok()
            };
            assert_eq!(ask("leaf.example"), !ca || supplied);
            assert!(!ask("other.example"));
        }
        Verifier::new(
            &roots,
            &CrlStore::new(),
            &now(),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[pinned])
        .unwrap();
        // Same subject, signing key, SAN and usages. Only the serial changed.
        assert!(
            Verifier::new(
                &roots,
                &CrlStore::new(),
                &now(),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[issue(2)])
            .is_err()
        );
    }
}

/// Which certificates of a store are trusted as themselves and which may issue. One that
/// may issue and has another issuer is no pin, whatever version it has. An ordinary path
/// to that issuer is another matter, and only a certificate that says CA has none.
#[test]
fn an_issuing_certificate_of_another_issuer_is_no_pin() {
    use crate::x509::{
        CertSigner,
        cert::{build_tbs_raw, legacy_extensions},
        extension::*,
    };
    use straumr_crypto::der::{Reader, encode_bit_string, encode_sequence};

    let (above, own) = (rsa_test_key_a(), rsa_test_key_b());
    let (above, own) = (CertSigner::Rsa(&above), CertSigner::Rsa(&own));
    let [root, subject, below] = ["root", "subject", "below"].map(DistinguishedName::common_name);
    let v3 = |issuer: Option<&DistinguishedName>, signer: &CertSigner<'_>, ca, usage| {
        Certificate::fixture(
            signer,
            issuer.unwrap_or(&subject),
            Ok(crate::x509::Profile::from_extensions(
                &subject,
                &own.public_key(),
                &validity(),
                2,
                &[
                    basic_constraints(if ca {
                        crate::x509::DeclaredRole::Ca { path_len: None }
                    } else {
                        crate::x509::DeclaredRole::EndEntity
                    }),
                    key_usage(usage).unwrap(),
                ],
            )),
        )
        .unwrap()
        .to_der()
        .to_vec()
    };
    // The body of a v3 certificate without its version and its extensions.
    let v1 = |issuer: &DistinguishedName, signer: &CertSigner<'_>| {
        let algorithm = signer.algorithm_identifier();
        let tbs = build_tbs_raw(
            2,
            &issuer.to_der(),
            &subject.to_der(),
            &validity(),
            &own.public_key().to_spki_der(),
            &algorithm,
            &legacy_extensions(false, &[]),
        )
        .unwrap();
        let mut fields = Reader::new(&tbs).read_sequence().unwrap();
        let _version = fields.read_element().unwrap().encoded();
        let body: alloc::vec::Vec<u8> = (0..6)
            .flat_map(|_| fields.read_element().unwrap().encoded().to_vec())
            .collect();
        let tbs = encode_sequence(&body);
        let signature = encode_bit_string(&signer.sign(&tbs).unwrap());
        let der = encode_sequence(&[tbs, algorithm, signature].concat());
        assert_eq!(Certificate::from_der(der.clone()).unwrap().version(), 1);
        der
    };
    let root_der = Certificate::fixture_self_hosts(
        &above,
        &root,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let child = Certificate::fixture(
        &own,
        &subject,
        Ok(crate::x509::Profile::from_extensions(
            &below,
            &above.public_key(),
            &validity(),
            3,
            &[basic_constraints(crate::x509::DeclaredRole::EndEntity)],
        )),
    )
    .unwrap()
    .to_der()
    .to_vec();

    let signs = KeyUsageBits::DIGITAL_SIGNATURE;
    let issues = signs | KeyUsageBits::KEY_CERT_SIGN;
    // Self-issued, or by the root. `alone` and `beside` are the refusals with the certificate
    // alone in the store, and with the root there too.
    let not_itself = || Some(Fault::at(Reason::ExactAnchorRequired, crate::ChainIndex(0)));
    let unknown = || Some(Fault::at(Reason::UnknownIssuer, crate::ChainIndex(0)));
    let forbidden = || {
        Some(Fault::at(
            Reason::ForbiddenKeyUsage(KeyUsageBit::KeyCertSign),
            crate::ChainIndex(0),
        ))
    };
    let by_root = Some(&root);
    for (what, der, may_issue, alone, beside) in [
        ("own CA", v3(None, &own, true, issues), true, None, None),
        ("own v1", v1(&subject, &own), true, None, None),
        (
            "own CA that may not sign",
            v3(None, &own, true, signs),
            false,
            None,
            None,
        ),
        ("own pin", v3(None, &own, false, signs), false, None, None),
        (
            "CA",
            v3(by_root, &above, true, issues),
            true,
            unknown(),
            not_itself(),
        ),
        // Below the root it is a peer like any other.
        ("v1", v1(&root, &above), true, unknown(), None),
        (
            "CA that may not sign",
            v3(by_root, &above, true, signs),
            false,
            None,
            None,
        ),
        ("pin", v3(by_root, &above, false, signs), false, None, None),
        // Same usage as the CA above, but no CA status. Neither the
        // exact pin nor the issuer can authorize that usage.
        (
            "end entity with keyCertSign",
            v3(by_root, &above, false, issues),
            false,
            forbidden(),
            forbidden(),
        ),
    ] {
        let mut roots = RootCertStore::new();
        roots.add_der(der.clone()).unwrap();
        let mut both = roots.clone();
        both.add_der(root_der.clone()).unwrap();
        for purpose in [ChainPurpose::Server, ChainPurpose::Client] {
            let ask = |roots: &RootCertStore, sent: &[u8]| {
                Verifier::new(roots, &CrlStore::new(), &now(), &policy(), purpose)
                    .verify(&[sent.to_vec()])
                    .err()
            };
            assert_eq!(ask(&roots, &der), alone, "{what}");
            assert_eq!(ask(&both, &der), beside, "{what}");
            for roots in [&roots, &both] {
                assert_eq!(ask(roots, &child).is_none(), may_issue, "{what}");
            }
        }
    }
}

#[test]
fn rejects_untrusted_and_empty() {
    let ca_key = rsa_test_key_a();
    let ca_name = DistinguishedName::common_name("Untrusted Root");
    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();

    // Empty store -> no anchor.
    let empty = RootCertStore::new();
    let policy = policy();
    assert_eq!(
        why(Verifier::new(
            &empty,
            &CrlStore::new(),
            &now(),
            &policy,
            ChainPurpose::Server
        )
        .verify(&[root.to_der().to_vec()])),
        Fault::at(Reason::SelfSigned, crate::ChainIndex(0))
    );

    // Empty chain.
    assert_eq!(
        why(Verifier::new(
            &empty,
            &CrlStore::new(),
            &now(),
            &policy,
            ChainPurpose::Server
        )
        .verify(&[])),
        Fault::from(Reason::Missing)
    );
}

#[test]
fn rejects_broken_signature() {
    let ca_key = rsa_test_key_a();
    let leaf_key = rsa_test_key_b();
    let ca_name = DistinguishedName::common_name("straumr Root");
    let leaf_name = DistinguishedName::common_name("leaf.example");

    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    // Leaf "signed" by the leaf's own key, not the CA -> chain to root fails.
    let bogus = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&leaf_key),
        &ca_name,
        crate::x509::Profile::new(
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((leaf_key.public_key()).clone()),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now(),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[bogus.to_der().to_vec()])),
        Fault::at(
            Reason::InvalidSignature(Some(crate::x509::Error::Rsa(
                straumr_crypto::rsa::VerifyError::Verification
            ))),
            crate::ChainIndex(0)
        )
    );
}

/// An "intermediate" that lacks `basicConstraints.cA = true` cannot sign
/// the leaf - chain validation rejects.
#[test]
fn rejects_non_ca_as_intermediate() {
    let ca_key = rsa_test_key_a();
    let leaf_key = rsa_test_key_b();
    let ca_name = DistinguishedName::common_name("straumr Root");
    let leaf_name = DistinguishedName::common_name("leaf.example");

    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    // The "intermediate" is signed by the root but is itself marked as
    // a non-CA (is_ca = false). It still issues a leaf - a forged path.
    let bad_int = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::x509::Profile::new(
            &DistinguishedName::common_name("fake-intermediate"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((leaf_key.public_key()).clone()),
            &validity(),
            2,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&leaf_key),
        &DistinguishedName::common_name("fake-intermediate"),
        crate::x509::Profile::new(
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Rsa((leaf_key.public_key()).clone()),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let chain = alloc::vec![leaf.to_der().to_vec(), bad_int.to_der().to_vec()];
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now(),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&chain)),
        Fault::at(
            Reason::RejectedIssuerCandidate(Reason::NotCa.into()),
            crate::ChainIndex(1)
        )
    );
}

#[test]
fn rejects_expired_certificate() {
    let ca_key = rsa_test_key_a();
    let name = DistinguishedName::common_name("expired.example");
    let past = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let cert = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &name,
        &past,
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(cert.to_der()).unwrap();

    let now = Time::fixture();
    let policy = policy();
    // Expired at `now`.
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy,
            ChainPurpose::Server
        )
        .verify(&[cert.to_der().to_vec()])),
        Fault::at(Reason::Expired, crate::ChainIndex(0))
    );
    // Nothing but the time was wrong with it.
    let then = Time::utc(2020, 6, 1, 0, 0, 0);
    Verifier::new(
        &store,
        &CrlStore::new(),
        &then,
        &policy,
        ChainPurpose::Server,
    )
    .verify(&[cert.to_der().to_vec()])
    .unwrap();
}

/// Builds a `[leaf, intermediate]` chain + anchored store where the
/// intermediate carries the given EKU OIDs (none ⇒ no EKU extension). The
/// leaf always has serverAuth. Returns `(store, chain_der)`.
fn build_chain_with_int_eku(
    int_ekus: &[Oid<'_>],
) -> (RootCertStore, alloc::vec::Vec<alloc::vec::Vec<u8>>) {
    use crate::x509::GeneralName;
    use crate::x509::{
        CertSigner, DistinguishedName, Extension, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = crate::test_util::drbg(b"eku-chain", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let int_signer = CertSigner::Ecdsa(&int_key);

    let root_name = DistinguishedName::common_name("eku-root");
    let int_name = DistinguishedName::common_name("eku-int");
    let leaf_name = DistinguishedName::common_name("eku-leaf");

    let root = Certificate::fixture_self(
        &root_signer,
        &root_name,
        &validity(),
        1,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    )
    .unwrap();

    let mut int_exts: alloc::vec::Vec<Extension> = alloc::vec![
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: Some(0) }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
    ];
    if !int_ekus.is_empty() {
        int_exts.push(extended_key_usage(int_ekus).unwrap());
    }
    let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
    let int = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::x509::Profile::from_extensions(
            &int_name,
            &int_pub,
            &validity(),
            2,
            &int_exts,
        )),
    )
    .unwrap();

    let leaf = Certificate::fixture(
        &int_signer,
        &int_name,
        Ok(crate::x509::Profile::from_extensions(
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns("eku-leaf".into())]).unwrap(),
            ],
        )),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
    (store, chain)
}

fn verify_chain_now(
    store: &RootCertStore,
    chain: &[alloc::vec::Vec<u8>],
) -> Result<(), CertificateError> {
    verify_distrusting(store, &DistrustList::new(), chain)
}

fn verify_distrusting(
    store: &RootCertStore,
    list: &DistrustList,
    chain: &[alloc::vec::Vec<u8>],
) -> Result<(), CertificateError> {
    let now = Time::fixture();
    Verifier::new(
        store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .distrusting(list)
    .verify(chain)
    .map(|_| ())
    .map_err(Into::into)
}

#[test]
fn intermediate_with_no_eku_is_unconstrained() {
    // An intermediate carrying no extKeyUsage extension is unconstrained
    // and must still validate.
    let (store, chain) = build_chain_with_int_eku(&[]);
    verify_chain_now(&store, &chain).unwrap();
}

/// The distrust list refuses a chain through a distrusted
/// intermediate (by key or by fingerprint), a distrusted leaf, and a
/// chain anchored on a distrusted root key. Entries that match nothing
/// in the path leave verification untouched.
#[test]
fn distrust_list_refuses_listed_keys_and_certificates() {
    let (store, chain) = build_chain_with_int_eku(&[]);
    verify_chain_now(&store, &chain).unwrap();
    let leaf = Certificate::from_der(chain[0].clone()).unwrap();
    let int = Certificate::from_der(chain[1].clone()).unwrap();
    let root = store.anchors_with_subject(int.issuer_der()).next().unwrap();
    let root_spki_hash = root.spki_der.borrow().fingerprint();

    let with = |f: &dyn Fn(&mut DistrustList)| {
        let mut list = DistrustList::new();
        f(&mut list);
        list
    };
    let candidate = Reason::RejectedIssuerCandidate(Reason::Distrusted.into());
    for (what, s, expected) in [
        (
            "intermediate key",
            with(&|s| {
                s.add_spki_sha256(int.spki_der().fingerprint());
            }),
            Fault::at(candidate.clone(), crate::ChainIndex(1)),
        ),
        (
            "intermediate cert",
            with(&|s| s.add_cert_sha256(crate::CertSha256::of_der(&chain[1]))),
            Fault::at(candidate, crate::ChainIndex(1)),
        ),
        (
            "leaf key",
            with(&|s| {
                s.add_spki_sha256(leaf.spki_der().fingerprint());
            }),
            Fault::at(Reason::Distrusted, crate::ChainIndex(0)),
        ),
        (
            "root key",
            with(&|s| s.add_spki_sha256(root_spki_hash)),
            Fault::from(Reason::Distrusted),
        ),
    ] {
        assert_eq!(
            why(verify_distrusting(&store, &s, &chain)),
            expected,
            "{what} not refused"
        );
    }

    // Unrelated entries change nothing.
    let s = with(&|s| {
        s.add_spki_sha256("11".repeat(32).parse().unwrap());
        s.add_cert_sha256(crate::CertSha256::of_der(&[0x22; 32]));
    });
    verify_distrusting(&store, &s, &chain).unwrap();

    // `is_distrusted` reports the same thing for a single certificate.
    let s = with(&|s| s.add_cert_sha256(crate::CertSha256::of_der(&chain[1])));
    assert!(s.is_distrusted(&chain[1]).unwrap());
    assert!(!s.is_distrusted(&chain[0]).unwrap());
    assert!(!DistrustList::new().is_distrusted(&chain[1]).unwrap());
}

#[test]
fn distrust_ec_key_in_either_point_encoding() {
    use straumr_crypto::der::{Reader, encode_bit_string, encode_sequence};
    let (store, chain) = build_chain_with_int_eku(&[]);
    let leaf = Certificate::from_der(chain[0].clone()).unwrap();
    let int = Certificate::from_der(chain[1].clone()).unwrap();
    let root = store.anchors_with_subject(int.issuer_der()).next().unwrap();
    let compressed = |spki: &[u8]| {
        let mut seq = Reader::new(spki).read_sequence().unwrap();
        let alg = seq.read_element().unwrap().encoded();
        let point = seq.read_bit_string().unwrap();
        assert_eq!(point.len(), 65);
        let mut short = point[..33].to_vec();
        short[0] = 2 | (point[64] & 1);
        encode_sequence(&[alg, &encode_bit_string(&short)].concat())
    };
    for (spki, fault) in [
        (
            leaf.spki_der(),
            Fault::at(Reason::Distrusted, crate::ChainIndex(0)),
        ),
        (
            int.spki_der(),
            Fault::at(
                Reason::RejectedIssuerCandidate(Reason::Distrusted.into()),
                crate::ChainIndex(1),
            ),
        ),
        (root.spki_der.borrow(), Fault::from(Reason::Distrusted)),
    ] {
        let mut listed = DistrustList::new();
        listed.add_spki_sha256(
            crate::x509::SpkiRef::from_der(&compressed(spki.as_bytes()))
                .unwrap()
                .fingerprint(),
        );
        assert_eq!(why(verify_distrusting(&store, &listed, &chain)), fault);
        assert_eq!(store.has_issuer(&listed), spki != root.spki_der.borrow());
        assert_eq!(
            listed.is_distrusted(&chain[0]).unwrap(),
            spki == leaf.spki_der()
        );
    }
    // The reverse direction, with a valid compressed self-signed leaf.
    use crate::x509::{
        CertSigner,
        cert::{build_tbs_raw, legacy_extensions},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    let mut rng = crate::test_util::drbg(b"compressed", b"n");
    let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let signer = CertSigner::Ecdsa(&key);
    let name = DistinguishedName::common_name("compressed.example");
    let alg = signer.algorithm_identifier();
    let spki = signer.public_key().to_spki_der();
    let tbs = build_tbs_raw(
        1,
        &name.to_der(),
        &name.to_der(),
        &validity(),
        &compressed(&spki),
        &alg,
        &legacy_extensions(false, &["compressed.example"]),
    )
    .unwrap();
    let signature = signer.sign(&tbs).unwrap();
    let chain = [encode_sequence(
        &[tbs, alg, encode_bit_string(&signature)].concat(),
    )];
    let mut store = RootCertStore::new();
    store.add_der(chain[0].clone()).unwrap();
    verify_chain_now(&store, &chain).unwrap();
    // A reissued pin still needs exact certificate trust. The same
    // key in the store rules out a namesake with a different key.
    let reissued = Certificate::fixture_self_hosts(
        &signer,
        &name,
        &validity(),
        2,
        crate::x509::DeclaredRole::EndEntity,
        &["compressed.example"],
    )
    .unwrap();
    assert_eq!(
        why(verify_chain_now(&store, &[reissued.to_der().to_vec()])),
        Fault::from(Reason::ExactAnchorRequired)
    );

    let mut listed = DistrustList::new();
    listed.add_spki_sha256(crate::x509::SpkiRef::from_der(&spki).unwrap().fingerprint());
    assert!(listed.is_distrusted(&chain[0]).unwrap());
    assert_eq!(
        why(verify_distrusting(&store, &listed, &chain)),
        Fault::at(Reason::Distrusted, crate::ChainIndex(0))
    );
}

/// A fingerprint-only distrust entry for a root that is *in the store*
/// must take that root out of service. The root certificate is never
/// part of the validated path (the path closes at the first anchored
/// certificate), so it has to be honoured at anchor selection.
#[test]
fn distrust_cert_fingerprint_applies_to_a_root_in_the_store() {
    use crate::x509::{
        CertSigner, DistinguishedName, KeyUsageBits,
        extension::{basic_constraints, key_usage},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = crate::test_util::drbg(b"distrust-root", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let int_signer = CertSigner::Ecdsa(&int_key);
    let root_name = DistinguishedName::common_name("distrust-root");
    let int_name = DistinguishedName::common_name("distrust-int");
    let ca_exts = [
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
    ];
    // Two root certificates for the same name and key (a re-issue):
    // only the serial differs, so their fingerprints differ.
    let mk_root = |serial| {
        Certificate::fixture_self(&root_signer, &root_name, &validity(), serial, &ca_exts)
            .unwrap()
            .to_der()
            .to_vec()
    };
    let root_der = mk_root(1);
    let reissued_root_der = mk_root(9);
    assert_ne!(root_der, reissued_root_der);
    let int = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::x509::Profile::from_extensions(
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key()),
            &validity(),
            2,
            &ca_exts,
        )),
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &int_signer,
        &int_name,
        Ok(crate::x509::Profile::from_extensions(
            &DistinguishedName::common_name("distrust-leaf"),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            ],
        )),
    )
    .unwrap();
    let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
    let mut with_root = chain.clone();
    with_root.push(root_der.clone());

    let mut store = RootCertStore::new();
    store.add_der(root_der.clone()).unwrap();
    verify_chain_now(&store, &chain).unwrap();
    verify_chain_now(&store, &with_root).unwrap();

    let mut list = DistrustList::new();
    list.add_cert_sha256(crate::CertSha256::of_der(&root_der));
    assert!(list.is_distrusted(&root_der).unwrap());
    for chain in [&chain, &with_root] {
        assert_eq!(
            why(verify_distrusting(&store, &list, chain)),
            Fault::from(Reason::Distrusted)
        );
    }
    // A certificate issued directly by the distrusted root has no
    // issuer to resolve either.
    assert!(verify_distrusting(&store, &list, &chain[1..]).is_err());
    assert!(verify_chain_now(&store, &chain[1..]).is_err()); // CA cannot be a TLS leaf

    // A fingerprint names one certificate, not its key: a re-issued
    // root for the same key that is also in the store still anchors
    // the chain, whichever of the two was added first.
    for roots in [
        [&root_der, &reissued_root_der],
        [&reissued_root_der, &root_der],
    ] {
        let mut both = RootCertStore::new();
        for root in roots {
            both.add_der(root).unwrap();
        }
        verify_distrusting(&both, &list, &chain).unwrap();
    }
}

/// Roots that are loaded again take their place in a policy and nothing else's: not that of the
/// distrust list, though its entry matched nothing before, and not that of the rules.
#[test]
fn other_roots_keep_the_rest_of_a_policy() {
    let (roots, chain) = build_chain_with_int_eku(&[]);
    let now = Time::fixture();
    let strange = || {
        let key = crate::test_util::p384_key(b"stranger");
        let root = Certificate::fixture_self_hosts(
            &crate::x509::CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("stranger"),
            &validity(),
            1,
            crate::x509::DeclaredRole::Ca { path_len: None },
            &[],
        )
        .unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der()).unwrap();
        roots
    };
    let verdict = |policy: &CertificatePolicy| {
        let verdict = policy.verify_server_path(&chain, &now);
        verdict
            .map(|_| ())
            .map_err(|refusal| refusal.reason().clone())
    };
    let base = || CertificatePolicy::new(strange());
    let mut list = DistrustList::new();
    list.add_cert_sha256(crate::CertSha256::of_der(&chain[1]));
    let distrusted = Err(Reason::RejectedIssuerCandidate(Reason::Distrusted.into()));

    assert_eq!(verdict(&base()), Err(Reason::UnknownIssuer));
    let reloaded = base().with_distrust(list).with_roots(roots.clone());
    assert_eq!(verdict(&reloaded), distrusted);
    let reloaded = reloaded.with_distrust(DistrustList::new());
    assert_eq!(verdict(&reloaded), Ok(()));
    assert_eq!(
        verdict(&reloaded.with_roots(strange())),
        Err(Reason::UnknownIssuer)
    );

    // The keys of this chain are on P-256.
    let strict = base()
        .with_issuer_policy(IssuerPolicy::refuse_p256())
        .unwrap();
    assert_eq!(verdict(&strict.with_roots(roots)), Err(Reason::P256Issuer));
}

#[test]
fn intermediate_with_serverauth_eku_passes() {
    // serverAuth on the intermediate covers the server chain purpose.
    let (store, chain) = build_chain_with_int_eku(&[oid::ID_KP_SERVER_AUTH]);
    verify_chain_now(&store, &chain).unwrap();
}

#[test]
fn intermediate_with_any_eku_passes() {
    // anyExtendedKeyUsage on the intermediate satisfies every purpose.
    let (store, chain) = build_chain_with_int_eku(&[oid::ANY_EXTENDED_KEY_USAGE]);
    verify_chain_now(&store, &chain).unwrap();
}

#[test]
fn intermediate_eku_without_serverauth_is_rejected() {
    // A TLS-scoped intermediate that carries an extKeyUsage NOT including
    // serverAuth (here only clientAuth) must NOT be usable to issue a
    // serverAuth leaf - EKU is now chained to intermediates.
    let (store, chain) = build_chain_with_int_eku(&[oid::ID_KP_CLIENT_AUTH]);
    assert_eq!(
        why(verify_chain_now(&store, &chain)),
        Fault::at(Reason::Purpose, crate::ChainIndex(1))
    );
}
