//! HKDF and password-based PKCS#8 key derivation.

mod hkdf;
pub mod pbes2;
mod pbkdf2;

pub use hkdf::{
    Error as HkdfError, hkdf, hkdf_expand, hkdf_extract, hkdf_extract_parts, try_hkdf,
    try_hkdf_expand, try_hkdf_expand_parts,
};
pub use pbkdf2::{Error as Pbkdf2Error, pbkdf2, try_pbkdf2};

/// Best-effort wipe of a secret buffer via [`crate::zeroize::Zeroize`]
/// (volatile stores plus a compiler fence, so the writes are not elided as
/// dead stores).
#[inline]
pub(crate) fn wipe(buf: &mut [u8]) {
    crate::zeroize::Zeroize::zeroize(buf);
}
