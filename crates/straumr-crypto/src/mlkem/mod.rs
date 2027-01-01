//! ML-KEM-768 and ML-KEM-1024 (FIPS 203), with fixed-size stack storage.
//!
//! Each parameter set has distinct encapsulation key, decapsulation key and
//! ciphertext types. Their `BYTES` constants give the encoded lengths.
//! Use `try_generate` and `try_encapsulate` with a cryptographic RNG. The
//! deterministic operations expose the FIPS internal functions for testing.
//!
//! Decapsulation always re-encrypts, derives the implicit rejection secret
//! and selects by mask. Matrix sampling can branch on the public seed ρ.
//! Tests cover NIST ACVP, Wycheproof and OpenSSL for both sets.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

mod indcpa;
mod kem;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "memcheck_tests.rs"]
mod memcheck;
mod poly;
mod sampling;

use crate::SharedSecret;
use crate::rng::{CryptoRng, RngError};
use crate::secret::SecretArray;
use core::ops::Range;
use straumr_base::wipe::Zeroizing;

struct Params<const K: usize, const DU: usize, const DV: usize>;

impl<const K: usize, const DU: usize, const DV: usize> Params<K, DU, DV> {
    const VECTOR_BYTES: usize = {
        assert!(supported(K, DU, DV));
        poly::POLYBYTES * K
    };
    // Encapsulation key and expanded decapsulation key (FIPS 203, Algorithm 16).
    const PUBLIC_VECTOR: Range<usize> = 0..Self::VECTOR_BYTES;
    const RHO: Range<usize> = Self::PUBLIC_VECTOR.end..Self::PUBLIC_VECTOR.end + 32;
    const ENCAPS_KEY_BYTES: usize = Self::RHO.end;
    const PKE: Range<usize> = 0..Self::VECTOR_BYTES;
    const EK: Range<usize> = Self::PKE.end..Self::PKE.end + Self::ENCAPS_KEY_BYTES;
    const HASH: Range<usize> = Self::EK.end..Self::EK.end + 32;
    const REJECTION: Range<usize> = Self::HASH.end..Self::HASH.end + 32;
    const DECAPS_KEY_BYTES: usize = Self::REJECTION.end;

    const U_POLY_BYTES: usize = 32 * DU;
    const U: Range<usize> = 0..Self::U_POLY_BYTES * K;
    const V: Range<usize> = Self::U.end..Self::U.end + 32 * DV;
    const CIPHERTEXT_BYTES: usize = Self::V.end;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// A form and its import faults belong to this family. Unlike ML-DSA,
// raw ML-KEM key lengths are already checked by the array types.
pub enum KeyForm {
    Encapsulation,
    Decapsulation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFault {
    NoncanonicalCoefficient,
    DigestMismatch,
}

/// Structural errors at import only. Decapsulation always returns a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyValidationError {
    pub set: ParameterSet,
    pub form: KeyForm,
    pub fault: ImportFault,
}

impl core::fmt::Display for KeyValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let what = match self.form {
            KeyForm::Encapsulation => "encapsulation",
            KeyForm::Decapsulation => "decapsulation",
        };
        let cause = match self.fault {
            ImportFault::NoncanonicalCoefficient => "noncanonical coefficient",
            ImportFault::DigestMismatch => "embedded digest mismatch",
        };
        write!(f, "{:?} {what} key failed validation ({cause})", self.set)
    }
}

impl core::error::Error for KeyValidationError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for KeyValidationError {}

/// Named deterministic inputs for FIPS 203 Algorithm 16.
pub struct SeedMaterial<'a> {
    pub d: &'a [u8; 32],
    pub z: &'a [u8; 32],
}
/// Wiped on drop, including when a reserved exchange is abandoned.
pub struct KeySeeds(SecretArray<[u8; 32], 2>);
crate::secret_type!(KeySeeds, 0);
impl KeySeeds {
    pub fn import(SeedMaterial { d, z }: SeedMaterial<'_>) -> Self {
        let mut pair = Self(SecretArray::new());
        pair.0[0].copy_from_slice(d);
        pair.0[1].copy_from_slice(z);
        pair
    }
    /// Draw d and z, in that order, with one 64-byte request.
    pub fn try_generate(rng: &mut impl CryptoRng) -> Result<Self, RngError> {
        let mut pair = Self(SecretArray::new());
        rng.try_fill_bytes(pair.0.as_flattened_mut())?;
        Ok(pair)
    }
}
/// Borrowed secret randomness for FIPS 203 Algorithm 17.
pub struct EncapsulationRandomness<'a>(pub &'a [u8; 32]);

/// Size in bytes of a shared secret (same across all ML-KEM sets).
pub const SHARED_SECRET_BYTES: usize = 32;

/// The storage of a [`SharedSecret`], whose length the agreement gives.
fn exact(shared: &mut [u8]) -> &mut [u8; SHARED_SECRET_BYTES] {
    shared.try_into().expect("the length of this agreement")
}

fn draw(rng: &mut impl CryptoRng) -> Result<Zeroizing<[u8; 32]>, RngError> {
    let mut bytes = Zeroizing::new([0; 32]);
    rng.try_fill_bytes(&mut bytes[..])?;
    Ok(bytes)
}

// Concrete array lengths on stable Rust, with separate types even when
// encodings have equal lengths (the 1024 public key and ciphertext).
macro_rules! keys {
    ($set:ident, $dk:ident, $ek:ident, $ct:ident) => {
        /// An ML-KEM decapsulation key, erased on drop.
        pub struct $dk(SecretArray<u8, { $set::DECAPS_KEY_BYTES }>);

        crate::secret_type!($dk, 0);

        /// An ML-KEM encapsulation key with a cached SHA3-256 digest.
        #[derive(Clone, Copy)]
        pub struct $ek([u8; $set::ENCAPS_KEY_BYTES], [u8; 32]);

        impl PartialEq for $ek {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }
        impl Eq for $ek {}
        impl core::fmt::Debug for $ek {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($ek)).field(&&self.1[..8]).finish()
            }
        }

        /// An ML-KEM ciphertext.
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct $ct([u8; $set::CIPHERTEXT_BYTES]);

        impl core::fmt::Debug for $ct {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let digest = crate::hash::sha3_256(&self.0);
                f.debug_tuple(stringify!($ct)).field(&&digest[..8]).finish()
            }
        }

        impl $dk {
            /// Length of the expanded secret key encoding.
            pub const BYTES: usize = $set::DECAPS_KEY_BYTES;

            /// Generates a fresh key pair using a cryptographically secure RNG.
            pub fn try_generate<R: CryptoRng>(rng: &mut R) -> Result<(Self, $ek), RngError> {
                Ok(Self::from_seeds(&KeySeeds::try_generate(rng)?))
            }

            /// ML-KEM.KeyGen_internal. Borrow both secret seeds so a boxed
            /// reservation is wiped in place when its owner drops it.
            pub fn from_seeds(seeds: &KeySeeds) -> (Self, $ek) {
                let [d, z] = &*seeds.0;
                let mut dk = Self(SecretArray::new());
                $set::keygen(d, z, &mut dk.0[..]);
                let ek = dk.encapsulation_key();
                (dk, ek)
            }

            /// The matching encapsulation key.
            pub fn encapsulation_key(&self) -> $ek {
                let parts = $set::parts(&self.0[..]);
                $ek(parts.public.ek.try_into().unwrap(), *parts.public.hash)
            }

            /// Returns a shared secret, using implicit rejection for invalid ciphertexts.
            pub fn decapsulate(&self, ct: &$ct) -> SharedSecret<$ek> {
                SharedSecret::fill(|shared| $set::decaps(&self.0[..], &ct.0, exact(shared)))
            }

            /// Checks the embedded public key and its digest (§§7.2 and 7.3).
            /// This does not establish that the two keys form a pair. What the key is read
            /// from stays with the caller, who wipes it.
            pub fn from_bytes_validated(
                bytes: &[u8; Self::BYTES],
            ) -> Result<Self, KeyValidationError> {
                $set::check_dk(bytes).map_err(|fault| KeyValidationError {
                    set: ParameterSet::$set,
                    form: KeyForm::Decapsulation,
                    fault,
                })?;
                Ok(Self(SecretArray::copy_from(bytes)))
            }

            /// The expanded encoding. It is the secret itself, and `Debug` or a copy of the
            /// array is not guarded.
            pub fn as_bytes(&self) -> &[u8; Self::BYTES] {
                &self.0
            }
        }

        impl crate::secret::Agreement for $ek {
            const SECRET_LEN: usize = SHARED_SECRET_BYTES;
        }

        impl $ek {
            /// Length of the public key encoding.
            pub const BYTES: usize = $set::ENCAPS_KEY_BYTES;

            /// Encapsulates or reports the entropy source's error.
            pub fn try_encapsulate<R: CryptoRng>(
                &self,
                rng: &mut R,
            ) -> Result<($ct, SharedSecret<$ek>), RngError> {
                let m = draw(rng)?;
                Ok(self.encapsulate_deterministic(EncapsulationRandomness(&m)))
            }

            /// ML-KEM.Encaps_internal for deterministic tests. The message is secret.
            pub fn encapsulate_deterministic(
                &self,
                EncapsulationRandomness(m): EncapsulationRandomness<'_>,
            ) -> ($ct, SharedSecret<$ek>) {
                let mut ct = $ct([0; $ct::BYTES]);
                let public = kem::Public {
                    ek: &self.0,
                    hash: &self.1,
                };
                let shared =
                    SharedSecret::fill(|shared| $set::encaps(public, m, &mut ct.0, exact(shared)));
                // Public here alone: decapsulation compares the same bytes in secret.
                crate::ct::declassify_mut(&mut ct.0);
                (ct, shared)
            }

            /// Checks that each encoded coefficient is below q (§7.2).
            pub fn from_bytes_validated(
                bytes: [u8; Self::BYTES],
            ) -> Result<Self, KeyValidationError> {
                $set::check_ek(&bytes).map_err(|fault| KeyValidationError {
                    set: ParameterSet::$set,
                    form: KeyForm::Encapsulation,
                    fault,
                })?;
                Ok(Self(bytes, crate::hash::sha3_256(&bytes)))
            }

            /// The byte encoding.
            pub fn to_bytes(self) -> [u8; Self::BYTES] {
                self.0
            }
        }

        impl $ct {
            /// Length of the ciphertext encoding.
            pub const BYTES: usize = $set::CIPHERTEXT_BYTES;

            /// Accepts any fixed-length encoding. Decapsulation handles implicit rejection.
            pub fn from_bytes(bytes: [u8; Self::BYTES]) -> Self {
                Self(bytes)
            }

            /// The byte encoding.
            pub fn to_bytes(self) -> [u8; Self::BYTES] {
                self.0
            }
        }
    };
}

macro_rules! families {
    ($($set:ident($k:literal, $du:literal, $dv:literal), $dk:ident, $ek:ident, $ct:ident;)+) => {
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        pub enum ParameterSet { $($set,)+ }
        impl ParameterSet {
            pub const ALL: &'static [Self] = &[$(Self::$set,)+];
            pub const fn encaps_key_len(self) -> usize {
                match self { $(Self::$set => $ek::BYTES,)+ }
            }
            pub const fn decaps_key_len(self) -> usize {
                match self { $(Self::$set => $dk::BYTES,)+ }
            }
            pub const fn ciphertext_len(self) -> usize {
                match self { $(Self::$set => $ct::BYTES,)+ }
            }
        }
        const fn supported(k: usize, du: usize, dv: usize) -> bool {
            matches!((k, du, dv), $(($k, $du, $dv))|+)
        }
        $(
            type $set = Params<$k, $du, $dv>;
            keys!($set, $dk, $ek, $ct);
        )+
    };
}

families! {
    MlKem768(3, 10, 4), MlKem768DecapsKey, MlKem768EncapsKey, MlKem768Ciphertext;
    MlKem1024(4, 11, 5), MlKem1024DecapsKey, MlKem1024EncapsKey, MlKem1024Ciphertext;
}

#[cfg(test)]
mod tests;
