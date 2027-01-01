//! RFC 9881 in what is issued.
use super::*;
use crate::issue::fixtures::{CrlFixture, ResponseData};
use crate::signature_registry::{AlgorithmId, SignaturePolicy};
use crate::{CertificatePolicy, CertificateReason, CrlStore, RootCertStore};
use crate::{OcspCheckError, OcspCheckOptions};
use straumr_base::time::UnixSecond;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
use straumr_crypto::rng::{CryptoRng, RngCore, RngError};
use straumr_test_crypto::FixtureDrbg;

const SETS: [(ParameterSet, AlgorithmId); 3] = [
    (ParameterSet::MlDsa44, AlgorithmId::MlDsa44),
    (ParameterSet::MlDsa65, AlgorithmId::MlDsa65),
    (ParameterSet::MlDsa87, AlgorithmId::MlDsa87),
];

fn validity() -> Validity {
    Validity::new(
        Time::from_unix(UnixSecond::new(1)),
        Time::from_unix(UnixSecond::new(1000)),
    )
    .unwrap()
}

fn rng() -> FixtureDrbg<straumr_crypto::hash::Sha256> {
    straumr_test_crypto::drbg(b"RFC 9881", b"keys")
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
            Err(crate::issue::IssueError::Invalid(Error::Entropy(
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
    let never = || {
        Validity::new(
            Time::from_unix(UnixSecond::new(2)),
            Time::from_unix(UnixSecond::new(1)),
        )
    };
    assert!(matches!(
        never()
            .map_err(crate::issue::IssueError::from)
            .and_then(|v| Certificate::loopback_server_with_rng(&v, &[], &mut Untouched)),
        Err(crate::issue::IssueError::Invalid(Error::Malformed(
            Fault::ValidityOrder
        )))
    ));
    assert!(matches!(
        never()
            .map_err(crate::issue::IssueError::from)
            .and_then(|v| Certificate::loopback_mldsa_with_rng(set, &v, &[], &mut Untouched)),
        Err(crate::issue::IssueError::Invalid(Error::Malformed(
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
    let ec = straumr_test_crypto::p384_key(b"mixed");
    let ec = CertSigner::Ecdsa(&ec);
    let now = Time::from_unix(UnixSecond::new(100));
    for (set, id) in SETS {
        let private = MlDsaPrivateKey::from_seed(set, &[2; 32]);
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
                crate::issue::Profile::from_request(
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
                Ok(crate::issue::Profile::from_extensions(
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
fn external_issuance_binds_the_algorithm_and_the_exact_signed_bytes() {
    let key = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa65, &[3; 32]);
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
    let now = Time::from_unix(UnixSecond::new(100));
    let sign = |bytes: &[u8], change| {
        let mut message = bytes.to_vec();
        if change {
            message.push(0);
        }
        key.try_sign(&mut rng(), &message).unwrap().into_bytes()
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
            Ok(crate::issue::Profile::from_extensions(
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
