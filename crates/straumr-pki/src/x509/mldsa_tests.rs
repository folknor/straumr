//! RFC 9881 through the algorithm-independent X.509 interfaces.
use super::*;
use crate::signature_registry::{self, AlgorithmId, SignaturePolicy, Use, find_by_oid};
use crate::test_util::FixtureDrbg;
use crate::{CertificatePolicy, CertificateReason, CrlStore, RootCertStore, StoreError};
use crate::{OcspCheckError, OcspCheckOptions};
use straumr_crypto::der::{
    encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_sequence,
    pem_encode,
};
use straumr_crypto::keys::pbes2;
use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey, PrivateKeyReadOptions};
use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
use straumr_crypto::rng::{CryptoRng, RngCore, RngError};

const SETS: [(ParameterSet, AlgorithmId); 3] = [
    (ParameterSet::MlDsa44, AlgorithmId::MlDsa44),
    (ParameterSet::MlDsa65, AlgorithmId::MlDsa65),
    (ParameterSet::MlDsa87, AlgorithmId::MlDsa87),
];

fn validity() -> Validity {
    Validity::new(Time::from_unix(1), Time::from_unix(1000)).unwrap()
}

fn rng() -> FixtureDrbg<straumr_crypto::hash::Sha256> {
    crate::test_util::drbg(b"RFC 9881", b"keys")
}

#[test]
fn containers_preserve_the_set_and_the_strict_public_field() {
    let mut source = rng();
    for (set, id) in SETS {
        let key = PrivateKey::try_generate(set, &mut source).unwrap();
        let spki = key.public_key().to_spki_der();
        let public = AnyPublicKey::from_spki_der(&spki).unwrap();
        assert_eq!(public.to_spki_der(), spki);
        assert_eq!(
            AnyPublicKey::from_spki_pem(&public.to_spki_pem())
                .unwrap()
                .to_spki_der(),
            spki
        );
        let encoded = key.to_pkcs8_der();
        let load = |pem: &str| {
            PrivateKeyReadOptions::new()
                .password(b"password")
                .read_pem(pem)
                .map(|loaded| loaded.key)
        };
        let pem = pem_encode(straumr_crypto::der::PemLabel::PrivateKey, &encoded);
        let private = load(&pem).unwrap();
        assert_eq!(
            CertSigner::try_from(&private)
                .unwrap()
                .public_key()
                .to_spki_der(),
            spki
        );
        let alg = SignatureAlgorithm::MlDsa(set).algorithm_identifier();
        let expanded = encode_octet_string(key.expanded_bytes());
        let container = |public| {
            encode_sequence(
                &[
                    encode_integer(&[1]),
                    alg.clone(),
                    encode_octet_string(&expanded),
                    public,
                ]
                .concat(),
            )
        };
        let mut encrypt = |der: &[u8]| {
            pbes2::encrypt_pem(
                pbes2::Plaintext(der),
                pbes2::Password(b"password"),
                &pbes2::Pbes2Params::new(
                    pbes2::Prf::Sha256,
                    10_000,
                    pbes2::CipherChoice::Aes256Gcm,
                    16,
                )
                .unwrap(),
                &mut source,
            )
            .unwrap()
        };
        let bits = key.public_key().as_bytes();
        let implicit = straumr_crypto::der::encode_tlv(0x81, &[&[0][..], bits].concat());
        let explicit = encode_context::<1>(&encode_bit_string(bits));
        let AnyPrivateKey::MlDsa(read) = load(&encrypt(&container(implicit))).unwrap() else {
            panic!()
        };
        assert_eq!(read.expanded_bytes(), key.expanded_bytes());
        assert!(read.seed().is_none());
        assert!(load(&encrypt(&container(explicit))).is_err());
        assert_eq!(find_by_oid(set.oid()), Some(id));
    }
}

#[test]
fn registry_checks_the_set_even_without_policy() {
    for (set, id) in SETS {
        let key = PrivateKey::from_seed(set, &[7; 32]);
        let public = CertSigner::MlDsa(&key).public_key();
        let sig = key.try_sign(&mut rng(), b"message").unwrap();
        let policy = SignaturePolicy::empty()
            .permit(id)
            .with_min_rsa_bits(u32::MAX);
        for (other, operation) in SETS {
            let alg = SignatureAlgorithmIdentifier::from_oid(other.oid()).unwrap();
            let only = SignaturePolicy::empty().permit(operation);
            for usage in [Use::Chain, Use::Proof] {
                assert_eq!(only.admit_key(usage, &public).is_ok(), set == other);
            }
            assert_eq!(
                operation
                    .with_key(&public)
                    .ok_or(Error::KeyMismatch)
                    .and_then(|pair| pair
                        .verify(b"message", straumr_crypto::signature::Signature(&sig))
                        .map_err(Error::from))
                    .is_ok(),
                set == other
            );
            assert_eq!(
                signature_registry::resolve(&public, &alg).is_ok(),
                set == other
            );
            assert_eq!(
                policy.permits_name(Use::Chain, operation, &public),
                set == other
            );
            assert!(
                operation
                    .with_key(&public)
                    .ok_or(Error::KeyMismatch)
                    .and_then(|pair| pair
                        .verify(b"changed", straumr_crypto::signature::Signature(&sig))
                        .map_err(Error::from))
                    .is_err()
            );
            assert!(
                SignatureAlgorithmIdentifier::from_der(&straumr_crypto::der::algorithm_identifier(
                    other.oid(),
                    straumr_crypto::der::Parameters::Null
                ))
                .is_err()
            );
        }
        assert!(policy.permits_some(Use::Chain, id));
        for default in [SignaturePolicy::modern(), SignaturePolicy::private()] {
            for usage in [Use::Chain, Use::Proof] {
                assert!(default.admit_key(usage, &public).is_err());
            }
        }
    }
}

#[test]
fn loopback_draws_signing_randomness_from_the_supplied_rng() {
    struct LastDraw(usize);
    impl CryptoRng for LastDraw {}
    impl RngCore for LastDraw {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            self.0 += 1;
            if self.0 == 3 {
                return Err(RngError::Entropy(
                    straumr_base::entropy::EntropyError::Unavailable,
                ));
            }
            out.fill(7);
            Ok(())
        }
    }
    for (set, _) in SETS {
        let make = Certificate::loopback_mldsa_with_rng;
        assert!(matches!(
            make(set, &validity(), &[], &mut LastDraw(0)),
            Err(super::IssueError::Invalid(Error::Entropy(
                RngError::Entropy(straumr_base::entropy::EntropyError::Unavailable)
            )))
        ));
        let (cert, key) = Certificate::loopback_mldsa_with_rng(
            set,
            &validity(),
            &[crate::ReferenceName::parse("host.test").unwrap()],
            &mut rng(),
        )
        .unwrap();
        cert.verify_signature_with(&AnyPublicKey::MlDsa(key.public_key().clone()))
            .unwrap();
        assert_eq!(cert.subject_alt_names(), ["host.test"]);
    }
}

/// A certificate that would be refused costs no key, whatever the RNG would say.
#[test]
fn loopback_identities_are_for_a_time_that_comes() {
    struct Untouched;
    impl CryptoRng for Untouched {}
    impl RngCore for Untouched {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
            panic!("nothing is drawn");
        }
    }
    let set = ParameterSet::MlDsa44;
    let never = || Validity::new(Time::from_unix(2), Time::from_unix(1));
    assert!(matches!(
        never()
            .map_err(super::IssueError::from)
            .and_then(|v| Certificate::loopback_server_with_rng(&v, &[], &mut Untouched)),
        Err(super::IssueError::Invalid(Error::Malformed(
            Fault::ValidityOrder
        )))
    ));
    assert!(matches!(
        never()
            .map_err(super::IssueError::from)
            .and_then(|v| Certificate::loopback_mldsa_with_rng(set, &v, &[], &mut Untouched)),
        Err(super::IssueError::Invalid(Error::Malformed(
            Fault::ValidityOrder
        )))
    ));
    let extras =
        ["host.test", "::1", "127.0.0.1"].map(|name| crate::ReferenceName::parse(name).unwrap());
    for names in [&[][..], &extras[..]] {
        let (ec, _) =
            Certificate::loopback_server_with_rng(&validity(), names, &mut rng()).unwrap();
        let (ml, _) =
            Certificate::loopback_mldsa_with_rng(set, &validity(), names, &mut rng()).unwrap();
        for cert in [ec, ml] {
            let parsed = Certificate::from_der((cert.to_der()).to_vec()).unwrap();
            assert_eq!(
                parsed.subject(),
                DistinguishedName::common_name("127.0.0.1")
                    .to_name()
                    .unwrap()
            );
            let mut ips = vec!["127.0.0.1".parse::<core::net::IpAddr>().unwrap()];
            if !names.is_empty() {
                ips.push("::1".parse().unwrap());
            }
            assert_eq!(parsed.subject_alt_ips(), ips);
        }
    }
}

#[test]
fn mixed_issuance_and_revocation() {
    let ca = DistinguishedName::common_name("authority");
    let ee = DistinguishedName::common_name("host.test");
    let ec = crate::test_util::p384_key(b"mixed");
    let ec = CertSigner::Ecdsa(&ec);
    let now = Time::from_unix(100);
    for (set, id) in SETS {
        let private = PrivateKey::from_seed(set, &[2; 32]);
        let ml = CertSigner::MlDsa(&private);
        let policy = SignaturePolicy::private().permit(id);
        for (issuer, subject) in [(&ml, &ec), (&ec, &ml)] {
            let root = Certificate::fixture_self_hosts(
                issuer,
                &ca,
                &validity(),
                1,
                crate::x509::DeclaredRole::Ca { path_len: None },
                &[],
            )
            .unwrap();
            let csr = CertificationRequest::request_hosts(subject, &ee, &["host.test"]).unwrap();
            let leaf = Certificate::fixture(
                issuer,
                &ca,
                crate::x509::Profile::from_request(
                    csr.verify_self_signed()
                        .unwrap()
                        .review(crate::x509::DeclaredRole::EndEntity)
                        .unwrap()
                        .authorize(|_| true)
                        .unwrap(),
                    &validity(),
                    2,
                ),
            )
            .unwrap();
            let mut roots = RootCertStore::new();
            roots.add_der(root.to_der()).unwrap();
            let chain = [leaf.to_der().to_vec()];
            let verifier = CertificatePolicy::new(roots);
            assert!(verifier.verify_server_path(&chain, &now).is_err());
            let verifier = verifier.with_signature_policy(policy.clone()).unwrap();
            verifier.verify_server_path(&chain, &now).unwrap();
            let mut builder =
                CrlFixture::new(&ca, 1.into(), now, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
            builder.revoke(crate::x509::SerialNumber::from_magnitude(&[2]), now, None);
            let crl = builder.sign(issuer).unwrap();
            crl.verify_signature_with(&issuer.public_key()).unwrap();
            let mut lists = CrlStore::new();
            lists.add(crl).unwrap();
            let error = verifier
                .with_crls(lists)
                .verify_server_path(&chain, &now)
                .unwrap_err();
            assert_eq!(error.reason(), &CertificateReason::Revoked);
            let options = OcspCheckOptions::new(&policy, &now);
            let response = || ResponseData::good(&leaf, &root, now, None).unwrap();
            let good = response().sign(issuer).unwrap();
            assert_eq!(
                good.check_for_cert_with_options(&leaf, &root, &options)
                    .map(crate::VerifiedStaple::into_status),
                Ok(OcspCertStatus::Good)
            );
            let responder = Certificate::fixture(
                issuer,
                &ca,
                Ok(crate::x509::Profile::from_extensions(
                    &ee,
                    &subject.public_key(),
                    &validity(),
                    3,
                    &[
                        extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
                        extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                    ],
                )),
            )
            .unwrap();
            let delegated = response()
                .delegated_responder_cert(responder.to_der().to_vec())
                .sign(subject)
                .unwrap();
            assert_eq!(
                delegated
                    .check_for_cert_with_options(&leaf, &root, &options)
                    .map(crate::VerifiedStaple::into_status),
                Ok(OcspCertStatus::Good)
            );
            assert!(
                delegated
                    .check_for_cert(&leaf, &root, &now)
                    .map(crate::VerifiedStaple::into_status)
                    .is_err()
            );
            assert_eq!(
                delegated
                    .verify_signature_with_policy(&subject.public_key(), &SignaturePolicy::empty())
                    .map_err(OcspCheckError::from),
                Err(OcspCheckError::SignaturePolicy)
            );
        }
    }
}

#[test]
fn a_signature_bit_cannot_excuse_a_forbidden_bit() {
    use KeyUsageBit::*;
    use KeyUsageBits as Ku;
    let key = PrivateKey::from_seed(ParameterSet::MlDsa44, &[4; 32]);
    let issuer = CertSigner::MlDsa(&key);
    let name = DistinguishedName::common_name("issuer");
    let extensions = |usage| {
        [
            extension::basic_constraints(DeclaredRole::Ca { path_len: None }),
            extension::key_usage(usage).unwrap(),
        ]
    };
    let legal = Ku::DIGITAL_SIGNATURE | Ku::KEY_CERT_SIGN;
    let root =
        Certificate::fixture_self(&issuer, &name, &validity(), 1, &extensions(legal)).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der()).unwrap();
    let policy = SignaturePolicy::empty().permit(AlgorithmId::MlDsa44);
    let verify = CertificatePolicy::new(roots)
        .with_signature_policy(policy)
        .unwrap();
    for (bits, bit) in [
        (Ku::KEY_ENCIPHERMENT, KeyEncipherment),
        (Ku::DATA_ENCIPHERMENT, DataEncipherment),
        (Ku::KEY_AGREEMENT, KeyAgreement),
        (Ku::ENCIPHER_ONLY, EncipherOnly),
        (Ku::DECIPHER_ONLY, DecipherOnly),
    ] {
        let exts = extensions(legal | bits);
        let expected = Error::Malformed(Fault::MlDsaKeyUsage);
        assert_eq!(
            Certificate::fixture_self(&issuer, &name, &validity(), 1, &exts),
            Err(expected)
        );
        // The subject key governs this even when the issuer uses ECDSA.
        let public = issuer.public_key();
        let prepared = Certificate::fixture_tbs(
            SignatureAlgorithm::Ecdsa(straumr_crypto::hash::HashId::Sha384),
            &name,
            Ok(crate::x509::Profile::from_extensions(
                &name,
                &public,
                &validity(),
                1,
                &exts,
            )),
        );
        assert_eq!(prepared.err(), Some(expected));
        let bad = Certificate::fixture_with_extensions(
            &issuer,
            &name,
            &name,
            &public,
            &validity(),
            1,
            &exts,
        )
        .to_der()
        .to_vec();
        assert_eq!(
            RootCertStore::new().add_der(bad.clone()),
            Err(StoreError::ForbiddenKeyUsage(bit))
        );
        let error = verify
            .verify_server_path(&[bad], &Time::from_unix(100))
            .unwrap_err();
        assert_eq!(error.reason(), &CertificateReason::ForbiddenKeyUsage(bit));
    }
}

/// RFC 9881 judges the usage of ML-DSA keys alone. For any other key nobody here reads the
/// extension of an issuer, so what is wrong with it is not reported either.
#[test]
fn an_unreadable_key_usage_is_a_fault_of_mldsa_issuers_only() {
    use crate::local::{LocalChain, LocalError as IdentityError};
    let ec = crate::test_util::p384_key(b"usage");
    let ml = PrivateKey::from_seed(ParameterSet::MlDsa44, &[5; 32]);
    let leaf_key = crate::test_util::p384_key(b"usage leaf");
    let ca = DistinguishedName::common_name("authority");
    let ee = DistinguishedName::common_name("host.test");
    // More unused bits than an octet has.
    let unreadable = Extension {
        oid: oid::KEY_USAGE.into(),
        critical: true,
        value: straumr_crypto::der::encode_tlv(straumr_crypto::der::tag::BIT_STRING, &[0xff, 0x80]),
    };
    for (issuer, judged) in [
        (CertSigner::Ecdsa(&ec), false),
        (CertSigner::MlDsa(&ml), true),
    ] {
        let extensions = core::slice::from_ref(&unreadable);
        assert_eq!(
            Certificate::fixture_self(&issuer, &ca, &validity(), 1, extensions),
            Err(Error::Malformed(Fault::KeyUsageBits))
        );
        let root = Certificate::fixture_with_extensions(
            &issuer,
            &ca,
            &ca,
            &issuer.public_key(),
            &validity(),
            1,
            extensions,
        );
        assert_eq!(root.key_usage(), Err(Error::Malformed(Fault::KeyUsageBits)));
        let public = AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::fixture(
            &issuer,
            &ca,
            Ok(crate::x509::Profile::from_extensions(
                &ee,
                &public,
                &validity(),
                2,
                &[],
            )),
        )
        .unwrap();

        assert_eq!(
            Certificate::from_der(root.to_der().to_vec()),
            Err(Error::Malformed(Fault::KeyUsageBits))
        );
        let chain = vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
        let identity = LocalChain::check(
            &crate::CertChain::new(chain).unwrap(),
            Some(&AnyPublicKey::Ecdsa(leaf_key.public_key())),
            |_| true,
        )
        .err();
        if judged {
            let fault = IdentityError::Certificate {
                index: crate::local::IdentityIndex(1),
                cause: Error::Malformed(Fault::KeyUsageBits),
            };
            assert_eq!(identity, Some(fault));
        } else {
            assert_eq!(identity, None);
        }
    }
}

#[test]
fn external_issuance_binds_the_algorithm_and_the_exact_signed_bytes() {
    let key = PrivateKey::from_seed(ParameterSet::MlDsa65, &[3; 32]);
    let signer = CertSigner::MlDsa(&key);
    let public = signer.public_key();
    let ca = DistinguishedName::common_name("authority");
    let ee = DistinguishedName::common_name("leaf");
    let root = Certificate::fixture_self_hosts(
        &signer,
        &ca,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der()).unwrap();
    let policy = SignaturePolicy::empty()
        .permit(AlgorithmId::MlDsa44)
        .permit(AlgorithmId::MlDsa65);
    let verifier = CertificatePolicy::new(roots)
        .with_signature_policy(policy.clone())
        .unwrap();
    let now = Time::from_unix(100);
    let sign = |bytes: &[u8], change| {
        let mut message = bytes.to_vec();
        if change {
            message.push(0);
        }
        key.try_sign(&mut rng(), &message).unwrap()
    };
    for (set, change, reason) in [
        (ParameterSet::MlDsa65, false, None),
        (
            ParameterSet::MlDsa65,
            true,
            Some(CertificateReason::InvalidSignature(Some(Error::MlDsa(
                straumr_crypto::mldsa::VerifyError::Verification,
            )))),
        ),
        (
            ParameterSet::MlDsa44,
            false,
            Some(CertificateReason::InvalidSignature(Some(
                Error::KeyMismatch,
            ))),
        ),
    ] {
        let alg = SignatureAlgorithm::MlDsa(set);
        let cert = Certificate::fixture_tbs(
            alg,
            &ca,
            Ok(crate::x509::Profile::from_extensions(
                &ee,
                &public,
                &validity(),
                2,
                &[],
            )),
        )
        .unwrap();
        let sig = sign(cert.tbs(), change);
        let leaf = cert.finish(&sig).unwrap();
        let result = verifier.verify_server_path(&[leaf.to_der().to_vec()], &now);
        assert_eq!(result.err().map(|err| err.reason().clone()), reason);

        let list = CrlFixture::new(&ca, 1.into(), now, Time::utc(2099, 1, 1, 0, 0, 0))
            .unwrap()
            .prepare(alg, &crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap())
            .unwrap();
        let sig = sign(list.tbs(), change);
        let crl = list.finish(&sig).unwrap();
        assert_eq!(crl.verify_signature_with(&public).is_ok(), reason.is_none());

        let response = ResponseData::good(&leaf, &root, now, None)
            .unwrap()
            .prepare(alg)
            .unwrap();
        let sig = sign(response.tbs(), change);
        let response = response.finish(&sig).unwrap();
        assert_eq!(
            response
                .verify_signature_with_policy(&public, &policy)
                .is_ok(),
            reason.is_none()
        );
    }
}
