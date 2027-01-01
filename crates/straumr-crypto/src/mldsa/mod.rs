//! Pure ML-DSA (FIPS 204), with the empty context used by PKIX.
//!
//! Signing consumes 32 fresh random bytes. Each candidate uses fixed scans
//! and one combined rejection decision. The number of attempts is visible.
//! Key generation and import have separate timing properties, including
//! rejection sampling during seed expansion. Secret buffers are wiped on
//! drop. This cannot erase register spills or copies made by the compiler.
//!
//! Raw key sizes depend on the parameter set. RFC 9881 DER encodings carry
//! that choice explicitly. Private DER export prefers the seed.

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "memcheck_tests.rs"]
mod memcheck;
mod packed;
mod poly;
mod sample;
mod sign;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors_tests;

use crate::secret::SecretArray;
use crate::{
    ct::ConstantTimeEq,
    hash::{ExtendableOutput, Shake256},
    rng::{CryptoRng, RngError},
};
use alloc::{sync::Arc, vec, vec::Vec};
use poly::{Acc, N, Ntt, Poly, Q, canonical, power2round, vector};
use std::sync::OnceLock;
use straumr_base::wipe::{Zeroize, Zeroizing};

mod params;
pub use params::ParameterSet;
use params::*;

/// A bounded ML-DSA signing search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Search {
    Candidate,
    Challenge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// ML-DSA admits two private encodings. ML-KEM instead distinguishes
// encapsulation from decapsulation, with different validity checks.
pub enum KeyForm {
    Public,
    Seed,
    Expanded,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFault {
    Length,
    Inconsistent,
}

/// A raw ML-DSA key failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidKey {
        set: ParameterSet,
        form: KeyForm,
        fault: ImportFault,
    },
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self::InvalidKey { set, form, fault } = self;
        write!(f, "invalid {set:?} {form:?} key ({fault:?})")
    }
}
impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Error {}
/// Failures of randomized signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    Entropy(RngError),
    Search(Search),
}
impl core::fmt::Display for SignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Entropy(_) => "ML-DSA signing randomness unavailable",
            Self::Search(Search::Candidate) => "ML-DSA signing attempts exhausted",
            Self::Search(Search::Challenge) => "ML-DSA challenge sampling exhausted",
        })
    }
}
impl core::error::Error for SignError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Entropy(e) => Some(e),
            Self::Search(_) => None,
        }
    }
}
impl straumr_base::QuotesNobody for SignError {}

/// Malformed ML-DSA signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedSignature;
impl core::fmt::Display for MalformedSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("malformed ML-DSA signature")
    }
}
impl core::error::Error for MalformedSignature
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for MalformedSignature {}

/// A signature that is none of this message by this key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationFailed;
impl core::fmt::Display for VerificationFailed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ML-DSA signature verification failed")
    }
}
impl core::error::Error for VerificationFailed
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for VerificationFailed {}

/// Either of them, for a signature that is read and verified in one go, as in
/// [`signature::VerifyError`](crate::signature::VerifyError).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    MalformedSignature,
    Verification,
}
impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::MalformedSignature => "malformed ML-DSA signature",
            Self::Verification => "ML-DSA signature verification failed",
        })
    }
}
impl core::error::Error for VerifyError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for VerifyError {}
impl From<MalformedSignature> for VerifyError {
    fn from(_: MalformedSignature) -> Self {
        Self::MalformedSignature
    }
}
impl From<VerificationFailed> for VerifyError {
    fn from(_: VerificationFailed) -> Self {
        Self::Verification
    }
}
fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize_into(out);
}
fn hash(parts: &[&[u8]]) -> [u8; 64] {
    let mut out = [0; 64];
    shake(parts, &mut out);
    out
}

/// A signature of one parameter set, of the exact length of that set and with hints in their
/// only encoding. That it belongs to a message and a key is what [`MlDsaPublicKey::verify`] finds
/// out.
// The bytes stay packed. Unpacked they would take more than three times the memory, and a
// verification needs the response one polynomial at a time.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct MlDsaSignature {
    set: ParameterSet,
    bytes: Vec<u8>,
}
impl MlDsaSignature {
    /// Reads the FIPS 204 encoding of a signature.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, MalformedSignature> {
        if bytes.len() != set.signature_len() {
            return Err(MalformedSignature);
        }
        packed::check_hints(set.params(), bytes)?;
        Ok(Self {
            set,
            bytes: bytes.to_vec(),
        })
    }
    /// Parameter set that it was read or made for.
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }
    /// The encoding that [`from_bytes`](Self::from_bytes) reads.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// The same without a copy.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
struct Representative([u8; 64]);
struct MaskSeed(Zeroizing<[u8; 64]>);
struct Expansion<'a> {
    rho: &'a [u8; 32],
    key: &'a [u8; 32],
    s1: &'a [Poly],
    s2: &'a [Poly],
}

/// A verification key. Retaining one never retains private key material.
#[derive(Clone)]
pub struct MlDsaPublicKey {
    set: ParameterSet,
    bytes: Arc<[u8]>,
    tr: [u8; 64],
    /// The place for the expanded matrix, if [`for_reuse`](Self::for_reuse) has asked for one.
    /// The first verification that succeeds fills it.
    matrix: Option<Arc<OnceLock<Vec<Ntt>>>>,
}

/// Whether a key keeps its matrix makes no difference. The set and the bytes determine the rest.
impl PartialEq for MlDsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.set == other.set && self.bytes == other.bytes
    }
}
impl Eq for MlDsaPublicKey {}

impl core::fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaPublicKey")
            .field("set", &self.set)
            .field("tr_prefix", &&self.tr[..8])
            .finish()
    }
}

impl MlDsaPublicKey {
    /// Imports rho and packed t1. Every 10-bit t1 value is representable.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.public_key_len() {
            return Err(Error::InvalidKey {
                set,
                form: KeyForm::Public,
                fault: ImportFault::Length,
            });
        }
        Ok(Self {
            set,
            bytes: Arc::from(bytes),
            tr: hash(&[bytes]),
            matrix: None,
        })
    }
    /// For a key that verifies many signatures: the first verification that succeeds keeps the
    /// matrix which it expanded from the key, and later ones use it. Without this each
    /// verification expands the matrix again. It takes 16, 30 or 56 KiB for ML-DSA-44, -65 and
    /// -87. Until there is one, every verification that needs it has one of its own, also
    /// several at once, and one that fails keeps nothing. Clones of the result share the
    /// matrix. The public key that a [`MlDsaPrivateKey`] gives does not keep one.
    #[must_use]
    pub fn for_reuse(mut self) -> Self {
        self.matrix.get_or_insert_default();
        self
    }
    /// Parameter set bound to this key.
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }
    /// Raw FIPS 204 public key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn representative(&self, ctx: &[u8], msg: &[u8]) -> Option<Representative> {
        Some(Representative(hash(&[
            &self.tr,
            &[0, u8::try_from(ctx.len()).ok()?],
            ctx,
            msg,
        ])))
    }
}

/// An immutable prepared signing key. Clones share its allocation.
#[derive(Clone)]
pub struct MlDsaPrivateKey(Arc<Prepared>);

// The last owner drops the prepared secret. The matrix is public.
crate::secret_type!(MlDsaPrivateKey => |key, wipes| {
    let Prepared { public:_, matrix:_,seed,expanded,s1,s2,t0 } = &*key.0;
    if let Some(value) = seed {wipes(value);}
    wipes(expanded);
    wipes(s1);
    wipes(s2);
    wipes(t0);
});

struct Prepared {
    public: MlDsaPublicKey,
    seed: Option<SecretArray<u8, 32>>,
    expanded: Zeroizing<Vec<u8>>,
    matrix: Vec<Ntt>,
    s1: Zeroizing<Vec<Ntt>>,
    s2: Zeroizing<Vec<Ntt>>,
    t0: Zeroizing<Vec<Ntt>>,
}

impl MlDsaPrivateKey {
    /// Generates a fresh key with a cryptographic random source.
    pub fn try_generate<R: CryptoRng>(set: ParameterSet, rng: &mut R) -> Result<Self, RngError> {
        let mut seed = SecretArray::new();
        rng.try_fill_bytes(&mut seed[..])?;
        Ok(Self::expand_seed(set, seed))
    }

    /// Expands a secret, uniformly random seed. Use a fresh seed for each key.
    pub fn from_seed(set: ParameterSet, seed: &[u8; 32]) -> Self {
        Self::expand_seed(set, SecretArray::copy_from(seed))
    }

    fn expand_seed(set: ParameterSet, seed: SecretArray<u8, 32>) -> Self {
        let p = set.params();
        let mut material = Zeroizing::new([0; 128]);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the largest parameter set has eight rows and seven columns"
        )]
        shake(&[&seed[..], &[p.k as u8, p.l as u8]], &mut material[..]);
        let mut noise = vector(p.k + p.l, Poly::zero);
        sample::noise(material[32..96].try_into().unwrap(), p.eta, &mut noise);
        let (s1, s2) = noise.split_at(p.l);
        Self::prepare(
            set,
            Some(seed),
            Expansion {
                rho: material[..32].try_into().unwrap(),
                key: material[96..].try_into().unwrap(),
                s1,
                s2,
            },
        )
    }

    /// Imports an expanded private key. Checks the secret coefficient ranges,
    /// reconstructed t0 and public key hash. K (the signing randomness key)
    /// has no independent check without a seed. Authenticate the input.
    pub fn from_expanded_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.expanded_key_len() {
            return Err(Error::InvalidKey {
                set,
                form: KeyForm::Expanded,
                fault: ImportFault::Length,
            });
        }
        let p = set.params();
        let mut noise = vector(p.k + p.l, Poly::zero);
        let fields = p.expanded();
        let mut invalid = 0;
        for (v, b) in noise
            .iter_mut()
            .zip(bytes[fields.noise].chunks_exact(p.noise_bytes()))
        {
            v.unpack_noise(b, p.eta);
            for &x in &v.0 {
                invalid |= i32::from(x < -p.eta.value());
            }
        }
        if invalid != 0 {
            return Err(Error::InvalidKey {
                set,
                form: KeyForm::Expanded,
                fault: ImportFault::Inconsistent,
            });
        }
        let (s1, s2) = noise.split_at(p.l);
        let key = Self::prepare(
            set,
            None,
            Expansion {
                rho: bytes[fields.rho]
                    .try_into()
                    .map_err(|_| Error::InvalidKey {
                        set,
                        form: KeyForm::Expanded,
                        fault: ImportFault::Length,
                    })?,
                key: bytes[fields.key]
                    .try_into()
                    .map_err(|_| Error::InvalidKey {
                        set,
                        form: KeyForm::Expanded,
                        fault: ImportFault::Length,
                    })?,
                s1,
                s2,
            },
        );
        key.check_expanded(bytes)?;
        Ok(key)
    }

    pub(crate) fn check_expanded(&self, bytes: &[u8]) -> Result<(), Error> {
        if self.expanded_bytes().len() != bytes.len() {
            return Err(Error::InvalidKey {
                set: self.parameter_set(),
                form: KeyForm::Expanded,
                fault: ImportFault::Length,
            });
        }
        if self.expanded_bytes().ct_eq(bytes).declassify() {
            Ok(())
        } else {
            Err(Error::InvalidKey {
                set: self.parameter_set(),
                form: KeyForm::Expanded,
                fault: ImportFault::Inconsistent,
            })
        }
    }

    fn prepare(
        set: ParameterSet,
        seed: Option<SecretArray<u8, 32>>,
        Expansion {
            rho,
            key,
            s1: low_noise,
            s2: high_noise,
        }: Expansion<'_>,
    ) -> Self {
        let p = set.params();
        let mut expanded = Zeroizing::new(vec![0; set.expanded_key_len()]);
        let fields = p.expanded();
        expanded[fields.rho].copy_from_slice(rho);
        expanded[fields.key].copy_from_slice(key);
        let packed_noise = &mut expanded[fields.noise];
        for (v, out) in low_noise
            .iter()
            .chain(high_noise)
            .zip(packed_noise.chunks_exact_mut(p.noise_bytes()))
        {
            v.pack_noise(out, p.eta);
        }
        let mut pk = vec![0; set.public_key_len()];
        let public_fields = p.public();
        pk[public_fields.rho].copy_from_slice(rho);
        let packed_high = &mut pk[public_fields.t1];
        let packed_low = &mut expanded[fields.low];
        let matrix = sample::matrix(rho, p);
        let mut s1 = vector(p.l, Ntt::zero);
        let mut s2 = vector(p.k, Ntt::zero);
        let mut t0 = vector(p.k, Ntt::zero);
        for (dst, v) in s1
            .iter_mut()
            .chain(s2.iter_mut())
            .zip(low_noise.iter().chain(high_noise))
        {
            dst.transform(v);
        }
        let mut acc = Zeroizing::new(Acc::zero());
        let mut low = Zeroizing::new(Poly::zero());
        let mut high = Poly::zero();
        for (i, row) in matrix.chunks_exact(p.l).enumerate() {
            acc.row(row, &s1);
            acc.invert(&mut low);
            for j in 0..N {
                let t = canonical(low.0[j] + high_noise[i].0[j]);
                (high.0[j], low.0[j]) = power2round(t);
            }
            high.pack_t1(&mut packed_high[i * T1_BYTES..][..T1_BYTES]);
            low.pack_t0(&mut packed_low[i * T0_BYTES..][..T0_BYTES]);
            t0[i].transform(&low);
        }
        let public = MlDsaPublicKey::from_bytes(set, &pk).expect("exact public key size");
        expanded[fields.tr].copy_from_slice(&public.tr);
        Self(Arc::new(Prepared {
            public,
            seed,
            expanded,
            matrix,
            s1,
            s2,
            t0,
        }))
    }

    /// Parameter set bound to this key.
    pub fn parameter_set(&self) -> ParameterSet {
        self.0.public.set
    }
    /// The corresponding verification key.
    pub fn public_key(&self) -> &MlDsaPublicKey {
        &self.0.public
    }
    /// Secret seed, absent for expanded-only imports.
    pub fn seed(&self) -> Option<&[u8; 32]> {
        self.0.seed.as_deref()
    }
    /// Secret FIPS 204 expanded key, including K.
    pub fn expanded_bytes(&self) -> &[u8] {
        &self.0.expanded
    }
}

impl Acc {
    fn row(&mut self, row: &[Ntt], v: &[Ntt]) {
        assert_eq!(row.len(), v.len());
        for (a, x) in row.iter().zip(v) {
            self.add(a, x);
        }
    }
}
