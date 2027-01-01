//! Fixed storage and read-only exports for cryptographic secrets.
use alloc::{boxed::Box, string::String, vec::Vec};
use straumr_base::wipe::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Fixed private material. Allocate before filling, including on clone.
/// Moves then copy only a pointer and a failed fill still runs the guard.
pub(crate) struct SecretArray<T: Zeroize, const N: usize>(Box<Zeroizing<[T; N]>>);

impl<T: Zeroize + Copy + Default, const N: usize> SecretArray<T, N> {
    pub(crate) fn new() -> Self {
        Self(Box::new(Zeroizing::new([T::default(); N])))
    }

    pub(crate) fn copy_from(source: &[T; N]) -> Self {
        let mut out = Self::new();
        out.copy_from_slice(source);
        out
    }
}

impl<T: Zeroize + Copy + Default, const N: usize> Clone for SecretArray<T, N> {
    fn clone(&self) -> Self {
        Self::copy_from(self)
    }
}

impl<T: Zeroize, const N: usize> core::ops::Deref for SecretArray<T, N> {
    type Target = [T; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Zeroize, const N: usize> core::ops::DerefMut for SecretArray<T, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T: Zeroize, const N: usize> ZeroizeOnDrop for SecretArray<T, N> {}

/// A way to agree on a secret, named by the public key that it is made with.
pub(crate) trait Agreement {
    /// How long its secrets are.
    const SECRET_LEN: usize;
}

/// What two sides have agreed on, as it came out of the agreement: not yet a key. The type
/// names the agreement by its public key, so the two secrets of a hybrid exchange cannot be
/// swapped, even if they are of the same length.
///
/// It cannot be changed, and is wiped on drop, also when another contribution to
/// a hybrid exchange fails. To move it copies nothing. [`into_bytes`](Self::into_bytes) keeps
/// those promises and forgets what agreement it was.
///
/// ```compile_fail,E0596
/// use straumr_crypto::{SharedSecret, ec::X25519PublicKey};
/// fn change(mut secret: SharedSecret<X25519PublicKey>) {
///     secret.reverse();
/// }
/// ```
///
/// ```compile_fail,E0308
/// use straumr_crypto::{SharedSecret, ec::X25519PublicKey, mlkem::MlKem768EncapsKey};
/// fn combine(_: &SharedSecret<MlKem768EncapsKey>, _: &SharedSecret<X25519PublicKey>) {}
/// fn swapped(kem: &SharedSecret<MlKem768EncapsKey>, dh: &SharedSecret<X25519PublicKey>) {
///     combine(dh, kem);
/// }
/// ```
pub struct SharedSecret<A> {
    bytes: SecretBytes,
    agreement: core::marker::PhantomData<fn() -> A>,
}

impl<A> SharedSecret<A> {
    /// Lends the storage to an agreement that writes all of its secret there. If it refuses the
    /// peer, or panics, that is wiped.
    pub(crate) fn try_fill<E>(write: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<Self, E>
    where
        A: Agreement,
    {
        let mut bytes = Zeroizing::new(alloc::vec![0; A::SECRET_LEN]);
        write(&mut bytes)?;
        Ok(Self {
            bytes: SecretBytes::new(bytes),
            agreement: core::marker::PhantomData,
        })
    }

    /// The same for an agreement that cannot fail.
    pub(crate) fn fill(write: impl FnOnce(&mut [u8])) -> Self
    where
        A: Agreement,
    {
        let filled = Self::try_fill(|out| {
            write(out);
            Ok::<_, core::convert::Infallible>(())
        });
        match filled {
            Ok(secret) => secret,
            Err(never) => match never {},
        }
    }

    /// The secret alone.
    pub fn into_bytes(self) -> SecretBytes {
        self.bytes
    }
}

impl<A> ZeroizeOnDrop for SharedSecret<A> {}

impl<A> core::ops::Deref for SharedSecret<A> {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<A> core::fmt::Debug for SharedSecret<A> {
    /// Always prints `SharedSecret([REDACTED])`, never the contents.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret([REDACTED])")
    }
}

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

impl ZeroizeOnDrop for SecretBytes {}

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

impl ZeroizeOnDrop for SecretPem {}

impl core::fmt::Debug for SecretPem {
    /// Always prints `SecretPem([REDACTED])`, never the contents.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretPem([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_secrets_are_lent_and_redacted() {
        fn check<T: Clone + ZeroizeOnDrop + AsRef<[u8]> + core::fmt::Debug>(secret: &T) -> String {
            assert_eq!(secret.clone().as_ref(), b"abc");
            alloc::format!("{secret:?}")
        }
        let bytes = SecretBytes::new(Zeroizing::new(b"abc".to_vec()));
        let pem = SecretPem::new(Zeroizing::new("abc".into()));
        assert_eq!(check(&bytes), "SecretBytes([REDACTED])");
        assert_eq!(check(&pem), "SecretPem([REDACTED])");
        let (bytes, pem): (&[u8], &str) = (&bytes, &pem);
        assert_eq!((bytes, pem), (&b"abc"[..], "abc"));
    }

    /// The bytes stay where the agreement wrote them, and are as many as it has.
    #[test]
    fn a_shared_secret_is_written_once() {
        struct Three;
        impl Agreement for Three {
            const SECRET_LEN: usize = 3;
        }
        let mut written = core::ptr::null();
        let secret = SharedSecret::<Three>::fill(|out| {
            assert_eq!(out, [0; 3]);
            out.copy_from_slice(b"abc");
            written = out.as_ptr();
        });
        assert_eq!(alloc::format!("{secret:?}"), "SharedSecret([REDACTED])");
        assert_eq!(
            (secret[..].as_ref(), secret.as_ptr()),
            (&b"abc"[..], written)
        );
        let bytes = Box::new(secret).into_bytes();
        assert_eq!((bytes[..].as_ref(), bytes.as_ptr()), (&b"abc"[..], written));

        let refused = SharedSecret::<Three>::try_fill(|out| {
            out.fill(1);
            Err("the peer")
        });
        assert_eq!(refused.err(), Some("the peer"));
    }
}
