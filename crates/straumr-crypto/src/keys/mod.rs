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
pub(crate) use formats::{PrivateFormat, only_private_key};
pub(crate) use identifier::{Codec, PrivateCodec};
pub mod pbes2;
pub mod pkcs8;
mod private;
mod pss;
mod public;

pub use private::{
    AnyPrivateKey, KeyOrigin, LoadedPrivateKey, PrivateKeyError, PrivateKeyKind,
    PrivateKeyReadOptions, SigningKeyRef,
};
pub use pss::{
    ExactSalt, MinimumSalt, NamedDigests, PssParams, PssParamsError, PssRestriction, PssRule,
};
pub use public::{AnyPublicKey, PublicKeyError};

mod spki;
pub use spki::SubjectPublicKeyInfo;
