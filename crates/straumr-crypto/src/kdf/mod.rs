//! HKDF and password-based PKCS#8 key derivation.

mod hkdf;
mod pbkdf2;

pub use hkdf::{Error as HkdfError, Prk, hkdf_expand, hkdf_extract};
pub use pbkdf2::{Error as Pbkdf2Error, pbkdf2, pbkdf2_array};

/// Salt input to HKDF or PBKDF2. An empty slice represents an omitted HKDF salt.
#[derive(Clone, Copy)]
pub struct Salt<'a>(pub &'a [u8]);
