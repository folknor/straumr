use super::{Pkcs1Digest, RsaPrivateKey, RsaPublicKey, emsa};
use crate::ct::ConstantTimeEq;
use crate::rng::CryptoRng;
use alloc::vec::Vec;
use straumr_base::entropy::OsRng;

impl RsaPublicKey {
    /// Whether the modulus is long enough for a PKCS#1 v1.5 signature with `D`. Signing
    /// with a shorter one is [`crate::rsa::SignError::Pkcs1Capacity`]. Whether that length is safe is
    /// another question.
    pub fn fits_pkcs1v15<D: Pkcs1Digest>(&self) -> bool {
        emsa::pkcs1_fits::<D>(self.k)
    }

    pub(crate) fn pkcs1_capacity<D: Pkcs1Digest>(&self) -> Result<(), crate::rsa::SignError> {
        self.fits_pkcs1v15::<D>()
            .then_some(())
            .ok_or(crate::rsa::SignError::Pkcs1Capacity {
                available: self.k,
                required: emsa::pkcs1_required::<D>(),
            })
    }

    /// Verifies a PKCS#1 v1.5 signature over `msg`, hashing with `D`.
    pub fn verify_pkcs1v15<D: Pkcs1Digest>(
        &self,
        msg: &[u8],
        sig: crate::signature::Signature<'_>,
    ) -> Result<(), crate::rsa::VerifyError> {
        use crate::rsa::VerifyError::Verification;
        let expected = emsa::pkcs1_encode::<D>(msg, self.k).map_err(|_| Verification)?;
        let em = self
            .recover(sig.0)?
            .to_be_bytes(self.k)
            .map_err(|_| Verification)?;
        if em.ct_eq(&expected).declassify() {
            Ok(())
        } else {
            Err(crate::rsa::VerifyError::Verification)
        }
    }
}
impl RsaPrivateKey {
    /// Signs `msg` with PKCS#1 v1.5, hashing with `D`. This is
    /// [`sign_pkcs1v15_with_rng`](Self::sign_pkcs1v15_with_rng) with the system's
    /// randomness.
    pub fn sign_pkcs1v15<D: Pkcs1Digest>(
        &self,
        msg: &[u8],
    ) -> Result<Vec<u8>, crate::rsa::SignError> {
        // system source: `sign_pkcs1v15_with_rng` takes another
        self.sign_pkcs1v15_with_rng::<D, _>(msg, &mut OsRng)
    }

    /// Signs `msg` with PKCS#1 v1.5, hashing with `D`. `rng` blinds the private
    /// operation and has no part in the signature, which is the same each time. A
    /// failing source is [`crate::rsa::SignError::Entropy`]. It is not asked if the modulus is too
    /// short.
    pub fn sign_pkcs1v15_with_rng<D: Pkcs1Digest, R: CryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, crate::rsa::SignError> {
        let em = emsa::pkcs1_encode::<D>(msg, self.public.k).map_err(
            |emsa::Pkcs1Capacity {
                 available,
                 required,
             }| {
                crate::rsa::SignError::Pkcs1Capacity {
                    available,
                    required,
                }
            },
        )?;
        self.sign_encoded(em, rng)
    }
}
