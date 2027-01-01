use super::SecretBytes;
use straumr_base::wipe::{ZeroizeOnDrop, Zeroizing};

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
