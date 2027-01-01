//! FIPS 203 §§6 and 7. Re-encryption calls the same operation as encapsulation.

use super::{ImportFault, Params, poly};
use crate::ct::{ConditionallySelectable, ConstantTimeEq};
use crate::hash::{Digest, ExtendableOutput, Sha3_512, Shake256, XofReader, sha3_256};
use straumr_base::wipe::Zeroizing;

pub(super) struct Public<'a> {
    pub(super) ek: &'a [u8],
    pub(super) hash: &'a [u8; 32],
}
pub(super) struct Parts<'a> {
    pke: &'a [u8],
    pub(super) public: Public<'a>,
    z: &'a [u8; 32],
}

impl<const K: usize, const DU: usize, const DV: usize> Params<K, DU, DV> {
    // Expanded key = dk_PKE ‖ ek ‖ H(ek) ‖ z (Algorithm 16).
    pub(super) fn parts(dk: &[u8]) -> Parts<'_> {
        Parts {
            pke: &dk[Self::PKE],
            public: Public {
                ek: &dk[Self::EK],
                hash: dk[Self::HASH].try_into().unwrap(),
            },
            z: dk[Self::REJECTION].try_into().unwrap(),
        }
    }

    pub(super) fn keygen(d: &[u8; 32], z: &[u8; 32], dk: &mut [u8]) {
        let (pke, tail) = dk.split_at_mut(Self::EK.start);
        let ek = &mut tail[..Self::EK.len()];
        Self::pke_keygen(d, ek, pke);
        let hash = sha3_256(ek);
        dk[Self::HASH].copy_from_slice(&hash);
        dk[Self::REJECTION].copy_from_slice(z);
    }

    pub(super) fn check_ek(ek: &[u8]) -> Result<(), ImportFault> {
        // Only t̂ is a vector of polynomials. The trailing ρ is opaque.
        if ek[Self::PUBLIC_VECTOR]
            .as_chunks::<{ poly::POLYBYTES }>()
            .0
            .iter()
            .all(poly::is_canonical)
        {
            Ok(())
        } else {
            Err(ImportFault::NoncanonicalCoefficient)
        }
    }

    pub(super) fn check_dk(dk: &[u8]) -> Result<(), ImportFault> {
        let parts = Self::parts(dk);
        if sha3_256(parts.public.ek) != *parts.public.hash {
            return Err(ImportFault::DigestMismatch);
        }
        // A matching digest alone does not establish canonical coefficients.
        Self::check_ek(parts.public.ek)
    }

    /// Algorithm 17. G(m ‖ H(ek)) supplies both the candidate key and coins.
    pub(super) fn encaps<const C: usize>(
        Public { ek, hash }: Public<'_>,
        m: &[u8; 32],
        ct: &mut [u8; C],
        shared: &mut [u8; super::SHARED_SECRET_BYTES],
    ) {
        const { assert!(C == Self::CIPHERTEXT_BYTES) };
        let mut input = Zeroizing::new([0; 64]);
        input[..32].copy_from_slice(m);
        input[32..].copy_from_slice(hash);
        let g = Sha3_512::digest_secret(&input[..]);
        let (key, coins) = g.split_at(32);
        Self::encrypt(ek, m, coins.try_into().unwrap(), ct);
        shared.copy_from_slice(key);
    }

    /// Algorithm 18. Always derive J(z ‖ c), compare the entire ciphertext
    /// and select by mask. No validity flag escapes to the caller.
    pub(super) fn decaps<const C: usize>(
        dk: &[u8],
        ct: &[u8; C],
        shared: &mut [u8; super::SHARED_SECRET_BYTES],
    ) {
        let parts = Self::parts(dk);
        let message = Zeroizing::new(Self::decrypt(parts.pke, ct));
        let mut comparison = Zeroizing::new([0; C]);
        let mut candidate = Zeroizing::new([0; super::SHARED_SECRET_BYTES]);
        Self::encaps::<C>(parts.public, &message, &mut comparison, &mut candidate);
        // The secret of a rejection is there first, and a right ciphertext replaces it.
        let mut shake = Shake256::new();
        shake.update(parts.z);
        shake.update(ct);
        shake.finalize_xof().read(&mut shared[..]);
        shared.conditional_assign(&candidate, ct.ct_eq(&comparison));
    }
}
