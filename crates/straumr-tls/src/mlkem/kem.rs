//! FIPS 203 §§6 and 7. Re-encryption calls the same operation as encapsulation.

use super::{EncapsKeyCheckError, Params, indcpa, poly};
use crate::ct::{ConditionallySelectable, ConstantTimeEq};
use crate::hash::{ExtendableOutput, Shake256, XofReader, sha3_256, sha3_512};
use crate::{SharedSecret, Zeroizing};

pub(super) struct Parts<'a> {
    pke: &'a [u8],
    pub(super) ek: &'a [u8],
    pub(super) hash: &'a [u8; 32],
    z: &'a [u8; 32],
}

impl<const K: usize, const DU: usize, const DV: usize> Params<K, DU, DV> {
    // Expanded key = dk_PKE ‖ ek ‖ H(ek) ‖ z (Algorithm 16).
    pub(super) fn parts(dk: &[u8]) -> Parts<'_> {
        let (pke, tail) = dk.split_at(Self::PKE_SECRET_BYTES);
        let (ek, tail) = tail.split_at(Self::ENCAPS_KEY_BYTES);
        let (hash, z) = tail.split_first_chunk().unwrap();
        Parts {
            pke,
            ek,
            hash,
            z: z.try_into().unwrap(),
        }
    }

    pub(super) fn keygen(d: &[u8; 32], z: &[u8; 32], dk: &mut [u8]) {
        let (pke, tail) = dk.split_at_mut(Self::PKE_SECRET_BYTES);
        let (ek, tail) = tail.split_at_mut(Self::ENCAPS_KEY_BYTES);
        let (hash, rejection) = tail.split_at_mut(32);
        Self::pke_keygen(d, ek, pke);
        hash.copy_from_slice(&sha3_256(ek));
        rejection.copy_from_slice(z);
    }

    pub(super) fn check_ek(ek: &[u8]) -> Result<(), EncapsKeyCheckError> {
        // Only t̂ is a vector of polynomials. The trailing ρ is opaque.
        if ek[..Self::PKE_SECRET_BYTES]
            .as_chunks::<{ indcpa::POLYBYTES }>()
            .0
            .iter()
            .all(poly::is_canonical)
        {
            Ok(())
        } else {
            Err(EncapsKeyCheckError)
        }
    }

    pub(super) fn check_dk(dk: &[u8]) -> Result<(), EncapsKeyCheckError> {
        let parts = Self::parts(dk);
        if sha3_256(parts.ek) != *parts.hash {
            return Err(EncapsKeyCheckError);
        }
        // A matching digest alone does not establish canonical coefficients.
        Self::check_ek(parts.ek)
    }

    /// Algorithm 17. G(m ‖ H(ek)) supplies both the candidate key and coins.
    pub(super) fn encaps<const C: usize>(
        ek: &[u8],
        hash: &[u8; 32],
        m: &[u8; 32],
        ct: &mut [u8; C],
    ) -> SharedSecret<32> {
        const { assert!(C == Self::CIPHERTEXT_BYTES) };
        let mut input = Zeroizing::new([0; 64]);
        input[..32].copy_from_slice(m);
        input[32..].copy_from_slice(hash);
        let g = Zeroizing::new(sha3_512(&input[..]));
        let (key, coins) = g.split_at(32);
        Self::encrypt(ek, m, coins.try_into().unwrap(), ct);
        SharedSecret(Zeroizing::new(key.try_into().unwrap()))
    }

    /// Algorithm 18. Always derive J(z ‖ c), compare the entire ciphertext
    /// and select by mask. No validity flag escapes to the caller.
    pub(super) fn decaps<const C: usize>(dk: &[u8], ct: &[u8; C]) -> SharedSecret<32> {
        let parts = Self::parts(dk);
        let message = Zeroizing::new(Self::decrypt(parts.pke, ct));
        let mut comparison = Zeroizing::new([0; C]);
        let candidate = Self::encaps::<C>(parts.ek, parts.hash, &message, &mut comparison);
        let mut fallback = Zeroizing::new([0; 32]);
        let mut shake = Shake256::new();
        shake.update(parts.z);
        shake.update(ct);
        shake.finalize_xof().read(&mut fallback[..]);
        fallback.conditional_assign(&candidate.0, ct.ct_eq(&comparison));
        SharedSecret(fallback)
    }
}
