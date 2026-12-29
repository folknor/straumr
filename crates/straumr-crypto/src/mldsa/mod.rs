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

mod encoding;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
mod packed;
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

#[derive(Clone, Copy)]
enum Eta {
    Two,
    Four,
}

impl Eta {
    const fn value(self) -> i32 {
        match self {
            Self::Two => 2,
            Self::Four => 4,
        }
    }

    const fn bits(self) -> usize {
        match self {
            Self::Two => 3,
            Self::Four => 4,
        }
    }
}

#[derive(Clone, Copy)]
enum Gamma2 {
    Div88,
    Div32,
}

impl Gamma2 {
    const fn value(self) -> i32 {
        match self {
            Self::Div88 => (Q - 1) / 88,
            Self::Div32 => (Q - 1) / 32,
        }
    }

    const fn bits(self) -> usize {
        match self {
            Self::Div88 => 6,
            Self::Div32 => 4,
        }
    }
}

#[derive(Clone, Copy)]
struct Params {
    k: usize,
    l: usize,
    eta: Eta,
    tau: u8,
    z_bits: usize,
    gamma2: Gamma2,
    omega: usize,
    commitment: usize,
}

macro_rules! parameter_sets {
    ($($set:ident, $oid:ident => $params:expr;)+) => {
        /// FIPS 204 parameter sets.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum ParameterSet { $(#[doc = stringify!($set)] $set,)+ }

        impl ParameterSet {
            const ALL: &'static [Self] = &[$(Self::$set,)+];

            const fn params(self) -> Params {
                match self { $(Self::$set => $params,)+ }
            }

            /// RFC 9881 identifier shared by keys and signatures.
            pub const fn oid(self) -> crate::der::Oid<'static> {
                match self { $(Self::$set => crate::algorithm_oid::$oid,)+ }
            }
        }
    }
}

parameter_sets! {
    MlDsa44, ID_ML_DSA_44 => Params {
        k: 4, l: 4, eta: Eta::Two, tau: 39, z_bits: 18,
        gamma2: Gamma2::Div88, omega: 80, commitment: 32,
    };
    MlDsa65, ID_ML_DSA_65 => Params {
        k: 6, l: 5, eta: Eta::Four, tau: 49, z_bits: 20,
        gamma2: Gamma2::Div32, omega: 55, commitment: 48,
    };
    MlDsa87, ID_ML_DSA_87 => Params {
        k: 8, l: 7, eta: Eta::Two, tau: 60, z_bits: 20,
        gamma2: Gamma2::Div32, omega: 75, commitment: 64,
    };
}

impl ParameterSet {
    /// Raw public key size in bytes.
    pub const fn public_key_len(self) -> usize {
        self.params().public().t1.end
    }
    /// Expanded private key size in bytes.
    pub const fn expanded_key_len(self) -> usize {
        self.params().expanded().low.end
    }
    /// Exact signature size in bytes.
    pub const fn signature_len(self) -> usize {
        self.params().signature().ends.end
    }
}

const ROUND_BITS: usize = 13;
const LOW_OFFSET: i32 = 1 << (ROUND_BITS - 1);
const T1_BITS: usize = (i32::BITS - Q.leading_zeros()) as usize - ROUND_BITS;
const T1_BYTES: usize = N * T1_BITS / 8;
const T0_BYTES: usize = N * ROUND_BITS / 8;
const W1_MAX_BYTES: usize = scratch_sizes().0;
const Z_MAX_BYTES: usize = scratch_sizes().1;

const fn scratch_sizes() -> (usize, usize) {
    let (mut w, mut z) = (0, 0);
    let mut sets = ParameterSet::ALL;
    while let [set, rest @ ..] = sets {
        let p = set.params();
        if p.w_bytes() > w {
            w = p.w_bytes();
        }
        if p.z_bytes() > z {
            z = p.z_bytes();
        }
        sets = rest;
    }
    (w, z)
}

impl Params {
    const fn noise_bytes(self) -> usize {
        N * self.eta.bits() / 8
    }
    const fn z_bytes(self) -> usize {
        N * self.z_bits / 8
    }
    const fn w_bytes(self) -> usize {
        N * self.gamma2.bits() / 8
    }
    fn gamma1(self) -> i32 {
        1 << (self.z_bits - 1)
    }
    fn response_limit(self) -> i32 {
        self.gamma1() - self.beta()
    }
    fn beta(self) -> i32 {
        self.eta.value() * i32::from(self.tau)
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
            Self::Der(_) => "the ML-DSA key cannot be read",
            Self::UnexpectedAlgorithm => "the algorithm of the key is not ML-DSA",
            Self::InvalidKey => "invalid ML-DSA key",
            Self::MalformedSignature => "malformed ML-DSA signature",
            Self::Verification => "ML-DSA signature verification failed",
        })
    }
}
impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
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

#[cfg(test)]
const _: () = <PrivateKey as crate::secret_debug::Check<_>>::OK;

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
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the largest parameter set has eight rows and seven columns"
        )]
        shake(&[seed, &[p.k as u8, p.l as u8]], &mut material[..]);
        let mut noise = vector(p.k + p.l, Poly::zero);
        for (i, v) in noise.iter_mut().enumerate() {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the noise vector has k + l entries, at most 15"
            )]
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
            return Err(Error::InvalidKey);
        }
        let key = Self::prepare(set, None, &bytes[fields.rho], &bytes[fields.key], &noise);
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
        let fields = p.expanded();
        expanded[fields.rho].copy_from_slice(rho);
        expanded[fields.key].copy_from_slice(key);
        let packed_noise = &mut expanded[fields.noise];
        for (v, out) in noise
            .iter()
            .zip(packed_noise.chunks_exact_mut(p.noise_bytes()))
        {
            v.pack_noise(out, p.eta);
        }
        let mut pk = vec![0; set.public_key_len()];
        let public_fields = p.public();
        pk[public_fields.rho].copy_from_slice(rho);
        let packed_high = &mut pk[public_fields.t1];
        let packed_low = &mut expanded[fields.low];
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
            high.pack_t1(&mut packed_high[i * T1_BYTES..][..T1_BYTES]);
            low.pack_t0(&mut packed_low[i * T0_BYTES..][..T0_BYTES]);
            t0[i].transform(&low);
        }
        let public = PublicKey::from_bytes(set, &pk).expect("exact public key size");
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
