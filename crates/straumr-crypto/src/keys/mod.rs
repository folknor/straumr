//! Keys whose algorithm is known only at run time, and how they are written down:
//! PKIX `SubjectPublicKeyInfo` for a public key, PKCS#8 for a private one.
//!
//! What a key is and what it can do belongs here, the restriction that an
//! `id-RSASSA-PSS` key carries included. Whom to trust with it and what a policy permits
//! does not.

#[cfg(test)]
mod envelope_tests;
mod formats;
mod identifier;
pub use formats::PrivateFormat;
use formats::only_private_key;
#[cfg(not(test))]
use identifier::{Codec, Fixed};
#[cfg(test)]
pub(crate) use identifier::{Codec, Fixed};
pub mod pbes2;
pub mod pkcs8;
mod private;
mod pss;
mod public;

pub use private::{
    AnyPrivateKey, KeyBudget, KeyOrigin, LoadedPrivateKey, PrivateKeyError, PrivateKeyKind,
    PrivateKeyReadOptions, PrivateKeyType, SigningKeyRef,
};
pub use pss::{NamedDigests, PssParamsError, PssRestriction, PssRule};
pub use public::{AnyPublicKey, PublicKeyError, UnknownOid};

mod spki;
pub use spki::SubjectPublicKeyInfo;

// DER is a property of the document even inside PKCS#1 and SEC 1.
// Preserve the original cause directly on both public and private reads.
macro_rules! import_errors {
    ($error:ty $(, $mismatch:ident)?) => {
        impl From<crate::der::Error> for $error {
            fn from(e: crate::der::Error) -> Self { Self::Der(e) }
        }
        impl From<crate::rsa::Error> for $error {
            fn from(e: crate::rsa::Error) -> Self {
                match e {
                    crate::rsa::Error::Der(e) => Self::Der(e),
                    other => Self::Rsa(other),
                }
            }
        }
        impl From<crate::ec::Error> for $error {
            fn from(e: crate::ec::Error) -> Self {
                match e {
                    crate::ec::Error::Der(e) => Self::Der(e),
                    crate::ec::Error::UnsupportedCurve => Self::UnsupportedAlgorithm,
                    $(crate::ec::Error::PublicKeyMismatch => Self::$mismatch,)?
                    other => Self::Ec(other),
                }
            }
        }
        impl From<crate::mldsa::Error> for $error {
            fn from(e: crate::mldsa::Error) -> Self { Self::MlDsa(e) }
        }
    };
}
import_errors!(PublicKeyError);
import_errors!(PrivateKeyError, PublicKeyMismatch);
