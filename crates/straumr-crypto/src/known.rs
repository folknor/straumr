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
    crate::der::pkcs8::pbes2::Error => crate::der::pkcs8::pbes2::Error::Capacity,
    crate::ec::Error => crate::ec::Error::InvalidPoint,
    crate::ec::X25519Error => crate::ec::X25519Error::SmallOrderPeer,
    crate::kdf::HkdfError => crate::kdf::HkdfError::OutputTooLong,
    crate::kdf::Pbkdf2Error => crate::kdf::Pbkdf2Error::ZeroIterations,
    crate::keys::PrivateKeyError => crate::keys::PrivateKeyError::EncryptionRequired,
    crate::keys::PssParamsError => crate::keys::PssParamsError::Der(crate::der::Error::Truncated),
    crate::keys::PublicKeyError => crate::keys::PublicKeyError::Der(crate::der::Error::Truncated),
    crate::mldsa::Error => crate::mldsa::Error::Der(crate::der::Error::Truncated),
    crate::mlkem::KeyValidationError => crate::mlkem::KeyValidationError{set:crate::mlkem::ParameterSet::MlKem768,form:crate::mlkem::KeyForm::Decapsulation,fault:crate::mlkem::ImportFault::DigestMismatch},
    crate::rng::RngError => crate::rng::RngError::Os(1),
    crate::rsa::Error => crate::rsa::Error::Verification,
}
