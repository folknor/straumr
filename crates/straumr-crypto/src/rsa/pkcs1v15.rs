use super::{Error, Pkcs1Digest, RsaPrivateKey, RsaPublicKey, emsa};
use crate::ct::ConstantTimeEq;
use crate::rng::{CryptoRng, OsRng, RngCore};
use alloc::vec::Vec;

impl RsaPublicKey {
    /// Whether the modulus is long enough for a PKCS#1 v1.5 signature with `D`. Signing
    /// with a shorter one is [`Error::MessageTooLong`]. Whether that length is safe is
    /// another question.
    pub fn fits_pkcs1v15<D: Pkcs1Digest>(&self) -> bool {
        emsa::pkcs1_fits::<D>(self.k)
    }

    /// Verifies a PKCS#1 v1.5 signature over `msg`, hashing with `D`.
    pub fn verify_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let em = self
            .recover(sig)?
            .to_be_bytes(self.k)
            .map_err(|_| Error::Verification)?;
        let expected = emsa::pkcs1_encode::<D>(msg, self.k)?;
        if em.ct_eq(&expected).declassify() {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}
impl RsaPrivateKey {
    /// Signs `msg` with PKCS#1 v1.5, hashing with `D`. This is
    /// [`sign_pkcs1v15_with_rng`](Self::sign_pkcs1v15_with_rng) with the system's
    /// randomness.
    pub fn sign_pkcs1v15<D: Pkcs1Digest>(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        // system source: `sign_pkcs1v15_with_rng` takes another
        self.sign_pkcs1v15_with_rng::<D, _>(msg, &mut OsRng)
    }

    /// Signs `msg` with PKCS#1 v1.5, hashing with `D`. `rng` blinds the private
    /// operation and has no part in the signature, which is the same each time. A
    /// failing source is [`Error::Entropy`]. It is not asked if the modulus is too
    /// short.
    pub fn sign_pkcs1v15_with_rng<D: Pkcs1Digest, R: RngCore + CryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let em = emsa::pkcs1_encode::<D>(msg, self.public.k)?;
        self.sign_encoded(em, rng)
    }
}
