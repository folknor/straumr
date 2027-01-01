use alloc::{string::String, vec::Vec};
use straumr_base::wipe::Zeroizing;

/// Secret octets that cannot be changed: a private key as it is exported, what was read from
/// PEM, Base64 or an encrypted file, or what two sides agreed on. That they are a key, or even
/// DER, is not implied.
///
/// The buffer is wiped on drop. It is only lent for reading, so nothing makes it grow and
/// leave its old contents behind, and it cannot be moved into an ordinary container. A copy that
/// you make of what is lent, as with `to_vec`, is yours to wipe. A [`Clone`] is wiped like
/// the original.
///
/// It can be given to whatever reads bytes, such as `std::fs::write`. There is no `==`, as for
/// [`Zeroizing`], and `Debug` shows nothing of the contents.
///
/// ```compile_fail,E0596
/// fn append(mut key: straumr_crypto::SecretBytes) {
///     key.reverse();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn append(mut key: straumr_crypto::SecretBytes) {
///     key.push(0);
/// }
/// ```
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes a buffer that has been guarded since before the secret was in it. That it was is the
    /// caller's to see to, as for a secret that is put together from several.
    #[inline]
    pub const fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }
}

impl core::ops::Deref for SecretBytes {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self
    }
}

crate::secret_type!(redacted SecretBytes => |value, wipes| { wipes(&value.0); });

impl core::fmt::Debug for SecretBytes {
    /// Always prints `SecretBytes([REDACTED])`, never the contents.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// A PEM document with a secret in it, such as a private key. It is to text what
/// [`SecretBytes`] is to octets, with the same promises.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let key = straumr_crypto::ec::X25519PrivateKey::from_bytes(&[7; 32]);
/// std::fs::write("key.pem", key.to_pkcs8_pem())?;
/// # Ok(())
/// # }
/// ```
///
/// ```compile_fail,E0596
/// fn change(mut key: straumr_crypto::SecretPem) {
///     key.make_ascii_lowercase();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn append(mut key: straumr_crypto::SecretPem) {
///     key.push('\n');
/// }
/// ```
#[derive(Clone)]
pub struct SecretPem(Zeroizing<String>);

impl SecretPem {
    /// Takes a buffer that has been guarded since before the secret was in it.
    #[inline]
    pub(crate) const fn new(pem: Zeroizing<String>) -> Self {
        Self(pem)
    }

    /// The document, for whatever does not take a reference to this type.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::ops::Deref for SecretPem {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for SecretPem {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

crate::secret_type!(redacted SecretPem => |value, wipes| { wipes(&value.0); });

impl core::fmt::Debug for SecretPem {
    /// Always prints `SecretPem([REDACTED])`, never the contents.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretPem([REDACTED])")
    }
}
