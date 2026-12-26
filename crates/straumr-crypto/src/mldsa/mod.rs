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
#![allow(
    clippy::cast_possible_truncation,
    reason = "low Montgomery words, packed bytes, and indices bounded by the ML-DSA parameter table"
)]

mod encoding;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
mod poly;
mod sample;
mod sign;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use crate::{
    Zeroize, Zeroizing,
    ct::ConstantTimeEq,
    hash::{ExtendableOutput, Shake256},
    rng::{CryptoRng, RngCore, RngError},
};
use alloc::{sync::Arc, vec, vec::Vec};
use poly::{Acc, N, Ntt, Poly, Q, canonical, power2round, vector};

/// The three FIPS 204 parameter sets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ParameterSet {
    /// ML-DSA-44.
    MlDsa44,
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
}

#[derive(Clone, Copy)]
struct Params {
    k: usize,
    l: usize,
    eta: i32,
    tau: u8,
    z_bits: usize,
    gamma2: i32,
    omega: usize,
    commitment: usize,
}

impl ParameterSet {
    const fn params(self) -> Params {
        match self {
            Self::MlDsa44 => Params {
                k: 4,
                l: 4,
                eta: 2,
                tau: 39,
                z_bits: 18,
                gamma2: (Q - 1) / 88,
                omega: 80,
                commitment: 32,
            },
            Self::MlDsa65 => Params {
                k: 6,
                l: 5,
                eta: 4,
                tau: 49,
                z_bits: 20,
                gamma2: (Q - 1) / 32,
                omega: 55,
                commitment: 48,
            },
            Self::MlDsa87 => Params {
                k: 8,
                l: 7,
                eta: 2,
                tau: 60,
                z_bits: 20,
                gamma2: (Q - 1) / 32,
                omega: 75,
                commitment: 64,
            },
        }
    }

    /// Raw public key size in bytes.
    pub const fn public_key_len(self) -> usize {
        32 + self.params().k * T1_BYTES
    }
    /// Expanded private key size in bytes.
    pub const fn expanded_key_len(self) -> usize {
        let p = self.params();
        128 + (p.l + p.k) * p.noise_bytes() + p.k * T0_BYTES
    }
    /// Exact signature size in bytes.
    pub const fn signature_len(self) -> usize {
        let p = self.params();
        p.commitment + p.l * p.z_bytes() + p.omega + p.k
    }
}

const T1_BYTES: usize = 320;
const T0_BYTES: usize = 416;
const NOISE_ETA2_BYTES: usize = 96;
const NOISE_ETA4_BYTES: usize = 128;
const W1_MAX_BYTES: usize = 192;
const W1_4BIT_BYTES: usize = 128;
const Z_MAX_BYTES: usize = ParameterSet::MlDsa87.params().z_bytes();

impl Params {
    const fn noise_bytes(self) -> usize {
        if self.eta == 2 {
            NOISE_ETA2_BYTES
        } else {
            NOISE_ETA4_BYTES
        }
    }
    const fn z_bytes(self) -> usize {
        32 * self.z_bits
    }
    fn w_bytes(self) -> usize {
        if self.gamma2 == (Q - 1) / 88 {
            W1_MAX_BYTES
        } else {
            W1_4BIT_BYTES
        }
    }
    fn gamma1(self) -> i32 {
        1 << (self.z_bits - 1)
    }
    fn beta(self) -> i32 {
        self.eta * i32::from(self.tau)
    }
}

/// Errors from importing keys or verifying signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The encoding of a key is not valid DER, or not that of RFC 9881.
    Der(crate::der::Error),
    /// The algorithm that a PKCS#8 structure or a `SubjectPublicKeyInfo` names is no
    /// parameter set of ML-DSA. It can be a sound key for something else.
    UnexpectedAlgorithm,
    /// A seed, raw key or expanded key of the wrong length or with values out of range,
    /// or fields that do not belong together: a seed and an expanded key, or a private
    /// key and the public key beside it.
    InvalidKey,
    /// The length or hint encoding is invalid.
    MalformedSignature,
    /// The signature failed the norm or challenge check.
    Verification,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Der(_) => "the encoding of the ML-DSA key is invalid",
            Self::UnexpectedAlgorithm => "the algorithm of the key is not ML-DSA",
            Self::InvalidKey => "invalid ML-DSA key",
            Self::MalformedSignature => "malformed ML-DSA signature",
            Self::Verification => "ML-DSA signature verification failed",
        })
    }
}
impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::UnexpectedAlgorithm
            | Self::InvalidKey
            | Self::MalformedSignature
            | Self::Verification => None,
        }
    }
}
impl From<crate::der::Error> for Error {
    fn from(cause: crate::der::Error) -> Self {
        Self::Der(cause)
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

/// A verification key. Retaining one never retains private key material.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    set: ParameterSet,
    bytes: Arc<[u8]>,
    tr: [u8; 64],
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("set", &self.set)
            .field("tr_prefix", &&self.tr[..8])
            .finish()
    }
}

impl PublicKey {
    /// Imports rho and packed t1. Every 10-bit t1 value is representable.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.public_key_len() {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            set,
            bytes: Arc::from(bytes),
            tr: hash(&[bytes]),
        })
    }
    /// Parameter set bound to this key.
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }
    /// Raw FIPS 204 public key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn representative(&self, ctx: &[u8], msg: &[u8]) -> Option<[u8; 64]> {
        Some(hash(&[
            &self.tr,
            &[0, u8::try_from(ctx.len()).ok()?],
            ctx,
            msg,
        ]))
    }
}

/// An immutable prepared signing key. Clones share its allocation.
#[derive(Clone)]
pub struct PrivateKey(Arc<Prepared>);

struct Prepared {
    public: PublicKey,
    seed: Option<Zeroizing<[u8; 32]>>,
    expanded: Zeroizing<Vec<u8>>,
    matrix: Vec<Ntt>,
    s1: Zeroizing<Vec<Ntt>>,
    s2: Zeroizing<Vec<Ntt>>,
    t0: Zeroizing<Vec<Ntt>>,
}

impl PrivateKey {
    /// Generates a fresh key with a cryptographic random source.
    pub fn try_generate<R: RngCore + CryptoRng>(
        set: ParameterSet,
        rng: &mut R,
    ) -> Result<Self, RngError> {
        let mut seed = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut seed[..])?;
        Ok(Self::from_seed(set, &seed))
    }

    /// Expands a secret, uniformly random seed. Use a fresh seed for each key.
    pub fn from_seed(set: ParameterSet, seed: &[u8; 32]) -> Self {
        let p = set.params();
        let mut material = Zeroizing::new([0; 128]);
        shake(&[seed, &[p.k as u8, p.l as u8]], &mut material[..]);
        let mut noise = vector(p.k + p.l, Poly::zero);
        for (i, v) in noise.iter_mut().enumerate() {
            sample::noise(&material[32..96], p.eta, i as u16, v);
        }
        Self::prepare(
            set,
            Some(Zeroizing::new(*seed)),
            &material[..32],
            &material[96..],
            &noise,
        )
    }

    /// Imports an expanded private key. Checks the secret coefficient ranges,
    /// reconstructed t0 and public key hash. K (the signing randomness key)
    /// has no independent check without a seed. Authenticate the input.
    pub fn from_expanded_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != set.expanded_key_len() {
            return Err(Error::InvalidKey);
        }
        let p = set.params();
        let mut noise = vector(p.k + p.l, Poly::zero);
        let mut invalid = 0;
        for (v, b) in noise
            .iter_mut()
            .zip(bytes[128..].chunks_exact(p.noise_bytes()))
        {
            v.unpack(b, p.eta);
            for &x in &v.0 {
                invalid |= i32::from(x < -p.eta);
            }
        }
        if invalid != 0 {
            return Err(Error::InvalidKey);
        }
        let key = Self::prepare(set, None, &bytes[..32], &bytes[32..64], &noise);
        key.check_expanded(bytes)?;
        Ok(key)
    }

    fn check_expanded(&self, bytes: &[u8]) -> Result<(), Error> {
        if self.expanded_bytes().ct_eq(bytes).declassify() {
            Ok(())
        } else {
            Err(Error::InvalidKey)
        }
    }

    fn prepare(
        set: ParameterSet,
        seed: Option<Zeroizing<[u8; 32]>>,
        rho: &[u8],
        key: &[u8],
        noise: &[Poly],
    ) -> Self {
        let p = set.params();
        let mut expanded = Zeroizing::new(vec![0; set.expanded_key_len()]);
        expanded[..32].copy_from_slice(rho);
        expanded[32..64].copy_from_slice(key);
        let (packed_noise, packed_low) =
            expanded[128..].split_at_mut(noise.len() * p.noise_bytes());
        for (v, out) in noise
            .iter()
            .zip(packed_noise.chunks_exact_mut(p.noise_bytes()))
        {
            v.pack(out, Some(p.eta));
        }
        let mut pk = vec![0; set.public_key_len()];
        pk[..32].copy_from_slice(rho);
        let mut matrix = Vec::with_capacity(p.k * p.l);
        matrix.resize_with(p.k * p.l, Ntt::zero);
        let mut s1 = vector(p.l, Ntt::zero);
        let mut s2 = vector(p.k, Ntt::zero);
        let mut t0 = vector(p.k, Ntt::zero);
        for (dst, v) in s1.iter_mut().chain(s2.iter_mut()).zip(noise) {
            dst.transform(v);
        }
        let mut acc = Zeroizing::new(Acc::zero());
        let mut low = Zeroizing::new(Poly::zero());
        let mut high = Poly::zero();
        for (i, row) in matrix.chunks_exact_mut(p.l).enumerate() {
            for (j, a) in row.iter_mut().enumerate() {
                sample::matrix(rho, i, j, a);
            }
            acc.row(row, &s1);
            acc.invert(&mut low);
            for j in 0..N {
                let t = canonical(low.0[j] + noise[p.l + i].0[j]);
                (high.0[j], low.0[j]) = power2round(t);
            }
            high.pack(&mut pk[32 + i * T1_BYTES..][..T1_BYTES], None);
            low.pack(&mut packed_low[i * T0_BYTES..][..T0_BYTES], Some(4096));
            t0[i].transform(&low);
        }
        let public = PublicKey::from_bytes(set, &pk).expect("exact public key size");
        expanded[64..128].copy_from_slice(&public.tr);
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
    pub fn public_key(&self) -> &PublicKey {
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

// Keep these boundaries on the actual signing path. Only the instrumented
// test build needs the Memcheck client requests.
#[inline]
fn release<T: ?Sized>(value: &T) {
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    memcheck::mark(value, true);
    crate::ct::declassify_val(value);
}

#[inline]
fn release_bit(bit: bool) -> bool {
    release(&bit);
    // Reload the shadow-defined byte instead of using a register copy.
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    let bit = *core::hint::black_box(&bit);
    crate::ct::declassify_value(bit)
}
