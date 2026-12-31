use core::error::Error;
use straumr_base::Known;

macro_rules! reviewed {
    ($($ty:ty => $example:expr),+ $(,)?) => {
        /// Errors whose debug output omits keys and input.
        #[doc(hidden)]
        pub fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
            straumr_base::plain!(error; $($ty),+)
        }
        #[test]
        fn reviewed_errors_are_recognized_after_erasure() {
            $(
                let example: $ty = $example;
                assert!(matches!(known(&example), Some(Known::Plain(_))), "{}", stringify!($ty));
            )+
        }
    };
}

reviewed! {
    crate::bignum::WidthError => crate::bignum::WidthError { width: 1 },
    crate::cipher::AeadError => crate::cipher::AeadError::TagMismatch,
    crate::cipher::AeadLengthError => crate::cipher::AeadLengthError::AssociatedData(1),
    crate::cipher::KeyLengthError => crate::cipher::KeyLengthError { expected: 1, actual: 2 },
    crate::der::Error => crate::der::Error::Truncated,
    crate::der::InvalidOidArcs => crate::der::InvalidOidArcs,
    crate::der::PemError => crate::der::PemError::Capacity,
    crate::keys::pbes2::InvalidLimits => crate::keys::pbes2::InvalidLimits,
    crate::keys::pbes2::EncryptError => crate::keys::pbes2::EncryptError::Capacity,
    crate::keys::pbes2::ParameterError => crate::keys::pbes2::ParameterError::SaltLength { actual: 0, min: 8, max: 1024 },
    crate::keys::pbes2::Error => crate::keys::pbes2::Error::Capacity,
    crate::ec::CurveMismatch => crate::ec::CurveMismatch,
    crate::ec::VerificationFailed => crate::ec::VerificationFailed,
    crate::ec::SignatureError => crate::ec::SignatureError::ComponentRange,
    crate::rsa::GenerationError => crate::rsa::GenerationError::SelfCheck,
    crate::rsa::SignError => crate::rsa::SignError::SelfCheck,
    crate::rsa::VerifyError => crate::rsa::VerifyError::Verification,
    crate::mldsa::SignError => crate::mldsa::SignError::Search(crate::mldsa::Search::Challenge),
    crate::mldsa::VerifyError => crate::mldsa::VerifyError::Verification,
    crate::mldsa::MalformedSignature => crate::mldsa::MalformedSignature,
    crate::ec::Error => crate::ec::Error::InvalidPoint,
    crate::ec::X25519Error => crate::ec::X25519Error::SmallOrderPeer,
    crate::kdf::HkdfError => crate::kdf::HkdfError::OutputTooLong,
    crate::kdf::Pbkdf2Error => crate::kdf::Pbkdf2Error::EmptyOutput,
    crate::keys::PrivateKeyError => crate::keys::PrivateKeyError::EncryptionRequired,
    crate::keys::PssParamsError => crate::keys::PssParamsError::Der(crate::der::Error::Truncated),
    crate::jose::VerifierError => crate::jose::VerifierError::RsaRequired,
    crate::keys::PublicKeyError => crate::keys::PublicKeyError::Der(crate::der::Error::Truncated),
    crate::mldsa::Error => crate::mldsa::Error::InvalidKey { set: crate::mldsa::ParameterSet::MlDsa44, form: crate::mldsa::KeyForm::Public, fault: crate::mldsa::ImportFault::Length },
    crate::mlkem::KeyValidationError => crate::mlkem::KeyValidationError{set:crate::mlkem::ParameterSet::MlKem768,form:crate::mlkem::KeyForm::Decapsulation,fault:crate::mlkem::ImportFault::DigestMismatch},
    crate::rng::RngError => crate::rng::RngError::Entropy(straumr_base::entropy::EntropyError::Os(1)),
    crate::rsa::Error => crate::rsa::Error::EvenModulus,
}
