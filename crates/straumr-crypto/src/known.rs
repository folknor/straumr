use core::error::Error;
use straumr_base::Known;

/// The errors of this crate, for the [`Shown`](straumr_base::Shown) of those above it. None
/// holds anything of a key or of what was read.
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
    straumr_base::plain!(error;
        crate::cipher::AeadError,
        crate::cipher::AeadLengthError,
        crate::cipher::KeyLengthError,
        crate::der::Error,
        crate::der::InvalidOidArcs,
        crate::der::PemError,
        crate::der::pkcs8::pbes2::Error,
        crate::ec::Error,
        crate::ec::X25519Error,
        crate::kdf::HkdfError,
        crate::kdf::Pbkdf2Error,
        crate::keys::PrivateKeyError,
        crate::keys::PssParamsError,
        crate::keys::PublicKeyError,
        crate::mldsa::Error,
        crate::mlkem::KeyValidationError,
        crate::rng::RngError,
        crate::rsa::Error,
    )
}
