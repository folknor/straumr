//! HKDF and password-based PKCS#8 key derivation.

mod bcrypt;
pub use bcrypt::bcrypt_pbkdf;
mod hkdf;
mod pbkdf2;

pub use hkdf::{Error as HkdfError, Prk, hkdf_expand, hkdf_extract};
pub use pbkdf2::{Error as Pbkdf2Error, pbkdf2, pbkdf2_array};

/// Salt input to HKDF or PBKDF2. An empty slice represents an omitted HKDF salt.
#[derive(Clone, Copy)]
pub struct Salt<'a>(pub &'a [u8]);

/// Password bytes, never printed. PBKDF2 takes both a password and a salt.
/// HKDF takes input key material at extraction and context at expansion,
/// so those two slices never occupy adjacent arguments.
#[derive(Clone, Copy)]
pub struct Password<'a>(pub &'a [u8]);

impl core::fmt::Debug for Password<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Password([redacted])")
    }
}
