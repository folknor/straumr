use super::Error;
use straumr_base::time::UnixSecond;
use straumr_crypto::rng::{CryptoRng, RngCore, RngError};

#[test]
fn an_rsa_key_without_randomness_is_an_entropy_failure() {
    struct Unavailable;
    impl CryptoRng for Unavailable {}
    impl RngCore for Unavailable {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable,
            ))
        }
    }
    let make = || -> Result<_, Error> {
        Ok(straumr_crypto::rsa::RsaPrivateKey::try_generate(
            2048,
            &mut Unavailable,
        )?)
    };
    assert_eq!(
        make().err(),
        Some(Error::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable
        )))
    );
    let short = straumr_crypto::rsa::SignError::PssCapacity {
        available: 64,
        digest: 32,
        salt: 32,
    };
    assert_eq!(Error::from(short), Error::RsaSigning(short));
}

#[test]
fn a_key_is_refused_by_the_rule_that_it_breaks() {
    use crate::x509::{Fault, fault::PssField};
    use alloc::string::ToString;
    use straumr_crypto::keys::{PssRule, PublicKeyError};
    for (error, fault) in [
        (
            PublicKeyError::PssParameters(PssRule::SaltLengthTooWide),
            Fault::PssParameters(PssField::PublicKey, PssRule::SaltLengthTooWide),
        ),
        (PublicKeyError::X25519Length, Fault::X25519KeyLength),
    ] {
        assert_eq!(Error::from(error.clone()), Error::Malformed(fault));
        assert_eq!(error.to_string(), fault.to_string());
    }
}

#[test]
fn a_refused_mldsa_key_is_not_called_a_signature() {
    use crate::issue::fixtures::build_tbs_raw;
    use crate::x509::{Certificate, DistinguishedName, Time, Validity};
    use alloc::string::ToString;
    use straumr_crypto::der::{algorithm_identifier, encode_bit_string, encode_sequence};
    use straumr_crypto::{algorithm_oid, mldsa};
    let set = mldsa::ParameterSet::MlDsa65;
    let name = DistinguishedName::common_name("short key").to_der();
    let algorithm = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let with_key_of = |length| {
        let key = encode_bit_string(&alloc::vec![7; length]);
        let spki = encode_sequence(
            &[
                algorithm_identifier(set.oid(), straumr_crypto::der::Parameters::Absent),
                key,
            ]
            .concat(),
        );
        let validity = Validity::new(
            Time::from_unix(UnixSecond::new(1)),
            Time::from_unix(UnixSecond::new(2)),
        )
        .unwrap();
        let tbs = build_tbs_raw(1, &name, &name, &validity, &spki, &algorithm, &[]).unwrap();
        let signature = encode_bit_string(&[1]);
        let der = encode_sequence(&[tbs, algorithm.clone(), signature].concat());
        crate::x509::CertificateInspection::from_der(der).unwrap()
    };
    let whole = with_key_of(set.public_key_len());
    whole.subject_public_key().unwrap();
    Certificate::decode_checked(whole.to_der()).unwrap();

    let short = with_key_of(set.public_key_len() - 1);
    assert_eq!(short.check_well_formed(), Ok(()));
    for error in [
        short.subject_public_key().err().unwrap(),
        Certificate::decode_checked(short.to_der()).err().unwrap(),
    ] {
        assert_eq!(
            error,
            Error::MlDsaKey(mldsa::Error::InvalidKey {
                set,
                form: mldsa::KeyForm::Public,
                fault: mldsa::ImportFault::Length
            })
        );
        assert_eq!(
            error.to_string(),
            "an ML-DSA key or signature cannot be used"
        );
        let source = core::error::Error::source(&error).unwrap();
        assert_eq!(
            source.downcast_ref(),
            Some(&mldsa::Error::InvalidKey {
                set,
                form: mldsa::KeyForm::Public,
                fault: mldsa::ImportFault::Length
            })
        );
    }
}
