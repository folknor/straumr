//! Fixed storage and read-only exports for cryptographic secrets.
mod agreement;
mod array;
mod export;
pub(crate) use agreement::Agreement;
pub use agreement::SharedSecret;
pub(crate) use array::SecretArray;
pub use export::{SecretBytes, SecretPem};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{boxed::Box, string::String};
    use straumr_base::wipe::{ZeroizeOnDrop, Zeroizing};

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
