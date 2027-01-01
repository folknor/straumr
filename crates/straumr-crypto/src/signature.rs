//! Signature algorithms shared by wire protocols and certificate formats.
//! A signature's parameters are exact. Key restrictions are lower bounds.
use crate::der::{AlgorithmIdentifier, Oid, Parameters, algorithm_identifier};
use crate::hash::{HashId, Sha1, Shake128, Shake256};
use crate::keys::{AnyPublicKey, PssParamsError, PssRestriction, SigningKeyRef};
use crate::mldsa::ParameterSet;
use crate::rng::{CryptoRng, RngError};
use crate::rsa::{Mgf1Scheme, PssParams, PssSalt, PssSpec, ShakeScheme};
use crate::{algorithm_oid as oid, ec, mldsa, rsa, with_digest};
use alloc::vec::Vec;

/// Encoded signature, distinct from the message it covers.
///
/// ```compile_fail,E0308
/// use straumr_crypto::{keys::AnyPublicKey, signature::{Fitting, Signature}};
/// fn swapped(pair: Fitting<&AnyPublicKey>, msg: &[u8], sig: Signature<'_>) {
///     let _ = pair.verify(sig, msg);
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature<'a>(pub &'a [u8]);

/// One signature algorithm. ECDSA takes its curve from the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// Legacy verification only.
    Pkcs1Sha1,
    /// RSA PKCS#1 v1.5 with SHA-2.
    RsaPkcs1(HashId),
    /// RSA-PSS with explicit message hash, mask hash and salt length.
    Pss(PssParams),
    /// RFC 8702 with SHAKE128.
    PssShake128,
    /// RFC 8702 with SHAKE256.
    PssShake256,
    /// DER-encoded ECDSA.
    Ecdsa(HashId),
    /// Pure ML-DSA with empty context.
    MlDsa(ParameterSet),
}

use crate::{
    hash::{Digest, Sha256},
    rng::RngCore,
    rsa::{DigestPss, RsaPrivateKey},
};
use SignatureAlgorithm::*;
macro_rules! with_pss {
    ($p:ident, $spec:ident => $body:expr) => {
        with_digest!($p.hash(), D => with_digest!($p.mgf1_hash(), M => {
            let $spec = PssSpec::<Mgf1Scheme<D, M>>::new(PssSalt::Exact($p.salt_len()));
            $body
        }))
    };
}

fn shake128() -> PssSpec<ShakeScheme<Shake128>> {
    PssSpec::new(PssSalt::Digest)
}
fn shake256() -> PssSpec<ShakeScheme<Shake256>> {
    PssSpec::new(PssSalt::Digest)
}

// Generate both directions from the same rows. PSS has its own parameter grammar.
macro_rules! identifiers {
    ($($variant:ident $(($arg:path))? => $id:ident),+ $(,)?) => {
        const IDENTIFIERS: &'static [Oid<'static>] = &[oid::ID_RSASSA_PSS,$(oid::$id,)+];

        /// The OID alone does not specify the parameters of RSA-PSS.
        #[deny(unreachable_patterns)]
        pub const fn oid(self) -> Oid<'static> {
            match self {
                Pss(_) => oid::ID_RSASSA_PSS,
                $($variant $(($arg))? => oid::$id,)+
            }
        }
        /// Look up an algorithm fully specified by an OID.
        pub fn from_oid(id: Oid<'_>) -> Option<Self> {
            $(if id == oid::$id {return Some($variant $(($arg))?);})+
            None
        }
    };
}

impl SignatureAlgorithm {
    identifiers! {
        Pkcs1Sha1 => SHA1_WITH_RSA,
        RsaPkcs1(HashId::Sha256) => SHA256_WITH_RSA,
        RsaPkcs1(HashId::Sha384) => SHA384_WITH_RSA,
        RsaPkcs1(HashId::Sha512) => SHA512_WITH_RSA,
        Ecdsa(HashId::Sha256) => ECDSA_WITH_SHA256,
        Ecdsa(HashId::Sha384) => ECDSA_WITH_SHA384,
        Ecdsa(HashId::Sha512) => ECDSA_WITH_SHA512,
        PssShake128 => ID_RSASSA_PSS_SHAKE128,
        PssShake256 => ID_RSASSA_PSS_SHAKE256,
        MlDsa(ParameterSet::MlDsa44) => ID_ML_DSA_44,
        MlDsa(ParameterSet::MlDsa65) => ID_ML_DSA_65,
        MlDsa(ParameterSet::MlDsa87) => ID_ML_DSA_87,
    }

    /// The digest-sized salt and matching MGF1 digest used in TLS and JOSE.
    pub const fn rsa_pss(hash: HashId) -> Self {
        Pss(PssParams::for_hash(hash))
    }

    fn takes_null(self) -> bool {
        match self {
            RsaPkcs1(_) | Pkcs1Sha1 => true,
            Ecdsa(_) | MlDsa(_) | Pss(_) | PssShake128 | PssShake256 => false,
        }
    }

    /// Read a signature identifier. Unknown OIDs remain inspectable after
    /// checking the parameter grammar, including the legacy PKCS#1 arc.
    pub fn read(id: &AlgorithmIdentifier<'_>) -> Result<Option<Self>, PssParamsError> {
        if id.oid() == oid::ID_RSASSA_PSS {
            if id.raw_parameters().is_none() {
                return Err(PssParamsError::UnsupportedAlgorithm);
            }
            return PssParams::from_algorithm(id).map(|p| Some(Pss(p)));
        }
        let known = Self::from_oid(id.oid());
        let null = known.map_or_else(
            || {
                id.oid()
                    .below(oid::PKCS1_ARC)
                    .and_then(<[u8]>::split_last)
                    .is_some_and(|(_, before)| before.iter().all(|octet| octet & 0x80 != 0))
            },
            Self::takes_null,
        );
        if null {
            id.null_or_nothing()?;
        } else {
            id.no_parameters()?;
        }
        Ok(known)
    }

    /// Encode the complete DER AlgorithmIdentifier.
    pub fn algorithm_identifier(self) -> Vec<u8> {
        let encoded;
        let params = if let Pss(p) = self {
            encoded = p.element();
            Parameters::Encoded(&encoded)
        } else if self.takes_null() {
            Parameters::Null
        } else {
            Parameters::Absent
        };
        algorithm_identifier(self.oid(), params)
    }

    /// Check the key kind, restrictions and encoding capacity before arithmetic.
    pub fn with_key(self, key: &AnyPublicKey) -> Result<Fitting<&AnyPublicKey>, KeyMismatch> {
        self.fit(key)
    }

    pub(crate) fn with_owned_key(
        self,
        key: AnyPublicKey,
    ) -> Result<Fitting<AnyPublicKey>, KeyMismatch> {
        self.fit(key)
    }

    // Keep this private. Only immutable borrows and owned keys may
    // witness a fit, never a caller-defined Borrow that can change keys.
    fn fit<Storage: core::borrow::Borrow<AnyPublicKey>>(
        self,
        material: Storage,
    ) -> Result<Fitting<Storage>, KeyMismatch> {
        use AnyPublicKey as K;
        let key = material.borrow();
        let fits = match (self, key) {
            (Pkcs1Sha1, K::Rsa(k)) => k.pkcs1_capacity::<Sha1>(),
            (RsaPkcs1(hash), K::Rsa(k)) => with_digest!(hash, D => k.pkcs1_capacity::<D>()),
            (Pss(p), K::Rsa(k) | K::RsaPss(k, _)) => {
                if let K::RsaPss(_, restriction) = key
                    && !restriction.permits_params(&p)
                {
                    return Err(KeyMismatch::Restriction);
                }
                with_pss!(p, spec => spec.capacity(k))
            }
            (PssShake128 | PssShake256, K::RsaPss(_, PssRestriction::Restricted(_))) => {
                return Err(KeyMismatch::Restriction);
            }
            (PssShake128, K::Rsa(k) | K::RsaPss(k, _)) => shake128().capacity(k),
            (PssShake256, K::Rsa(k) | K::RsaPss(k, _)) => shake256().capacity(k),
            (Ecdsa(_), K::Ecdsa(_)) => Ok(()),
            (MlDsa(set), K::MlDsa(k)) if set == k.parameter_set() => Ok(()),
            _ => return Err(KeyMismatch::Kind),
        };
        fits.map_err(KeyMismatch::NoRoom)?;
        Ok(Fitting {
            algorithm: self,
            key: material,
        })
    }

    /// Fit a local key. Protocol restrictions on its certificate apply separately.
    pub fn with_signer(self, key: SigningKeyRef<'_>) -> Result<Signer<'_>, KeyMismatch> {
        if matches!(self, Pkcs1Sha1 | PssShake128 | PssShake256) {
            return Err(KeyMismatch::VerificationOnly);
        }
        let pair = self.fit(key.public_key())?;
        Ok(Signer { key, pair })
    }
}

/// Reason a key cannot implement the requested algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMismatch {
    /// This algorithm is supported only for verification.
    VerificationOnly,
    /// Wrong key type or parameter set.
    Kind,
    /// A certified key restriction excludes the parameters.
    Restriction,
    /// The encoding cannot fit in the modulus.
    NoRoom(rsa::SignError),
}

/// A verified association of algorithm and public key.
#[derive(Clone, Copy, Debug)]
pub struct Fitting<K> {
    algorithm: SignatureAlgorithm,
    key: K,
}

/// A failure after fitting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Invalid RSA signature.
    Rsa(rsa::VerifyError),
    /// Malformed ECDSA signature.
    Encoding(ec::SignatureError),
    /// Invalid ECDSA signature.
    Ec(ec::VerificationFailed),
    /// Invalid ML-DSA signature.
    MlDsa(mldsa::VerifyError),
}

impl Fitting<AnyPublicKey> {
    pub(crate) fn borrowed(&self) -> Fitting<&AnyPublicKey> {
        Fitting {
            algorithm: self.algorithm,
            key: &self.key,
        }
    }
}

impl<'a> Fitting<&'a AnyPublicKey> {
    /// Exact algorithm, including the PSS mask and salt.
    pub fn algorithm(self) -> SignatureAlgorithm {
        self.algorithm
    }
    /// Key, including certification restrictions.
    pub fn key(self) -> &'a AnyPublicKey {
        self.key
    }
    /// Verify an encoded signature over a message.
    pub fn verify(self, message: &[u8], signature: Signature<'_>) -> Result<(), VerifyError> {
        use AnyPublicKey as K;
        match (self.algorithm, self.key) {
            (Pkcs1Sha1, K::Rsa(k)) => k.verify_pkcs1v15::<Sha1>(message, signature),
            (RsaPkcs1(hash), K::Rsa(k)) => {
                with_digest!(hash, D => k.verify_pkcs1v15::<D>(message, signature))
            }
            (Pss(p), K::Rsa(k) | K::RsaPss(k, _)) => {
                with_pss!(p, spec => spec.verify(k, message, signature))
            }
            (PssShake128, K::Rsa(k) | K::RsaPss(k, _)) => shake128().verify(k, message, signature),
            (PssShake256, K::Rsa(k) | K::RsaPss(k, _)) => shake256().verify(k, message, signature),
            (Ecdsa(hash), K::Ecdsa(k)) => {
                let sig = ec::EcdsaSignature::from_der(signature.0, k.curve())
                    .map_err(VerifyError::Encoding)?;
                return with_digest!(hash, D => k.verify::<D>(message, &sig))
                    .map_err(VerifyError::Ec);
            }
            (MlDsa(_), K::MlDsa(k)) => {
                let sig = mldsa::MlDsaSignature::from_bytes(k.parameter_set(), signature.0)
                    .map_err(|e| VerifyError::MlDsa(e.into()))?;
                return k
                    .verify(message, &sig)
                    .map_err(|e| VerifyError::MlDsa(e.into()));
            }
            _ => unreachable!("fitted key"),
        }
        .map_err(VerifyError::Rsa)
    }
}

/// A local signing key fitted to one algorithm.
pub struct Signer<'a> {
    key: SigningKeyRef<'a>,
    pair: Fitting<AnyPublicKey>,
}

/// Whether to verify the whole encoded RSA signature as well as the mandatory private operation check.
#[derive(Clone, Copy)]
pub enum SelfCheck {
    /// Check the private operation.
    PrivateOperation,
    /// Additionally verify the encoded RSA signature.
    RsaSignature,
}

/// A local signing failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// Verification-only algorithm or missing randomness.
    Unsupported,
    /// Random generator failed.
    Entropy(RngError),
    /// No deterministic ECDSA nonce yielded a signature.
    Ecdsa(crate::rng::NonceExhausted),
    /// RSA signing failed.
    Rsa(rsa::SignError),
    /// ML-DSA signing failed.
    MlDsa(mldsa::SignError),
}

impl From<rsa::SignError> for SignError {
    fn from(e: rsa::SignError) -> Self {
        match e {
            rsa::SignError::Entropy(e) => Self::Entropy(e),
            e => Self::Rsa(e),
        }
    }
}

impl Signer<'_> {
    /// Inspect the fitted public key and exact algorithm before signing.
    pub fn pair(&self) -> Fitting<&AnyPublicKey> {
        self.pair.borrowed()
    }

    /// Sign with fresh randomness when the algorithm needs it.
    pub fn sign(
        &self,
        message: &[u8],
        rng: Option<&mut impl CryptoRng>,
        check: SelfCheck,
    ) -> Result<Vec<u8>, SignError> {
        self.make(message, rng, check, false)
    }

    /// The digest-length issuance profile uses a reproducible PSS salt.
    /// Other profiles and RSA blinding draw fresh randomness.
    pub fn issue(
        &self,
        message: &[u8],
        rng: &mut impl CryptoRng,
        check: SelfCheck,
    ) -> Result<Vec<u8>, SignError> {
        self.make(message, Some(rng), check, true)
    }

    fn make(
        &self,
        message: &[u8],
        rng: Option<&mut impl CryptoRng>,
        check: SelfCheck,
        issuance: bool,
    ) -> Result<Vec<u8>, SignError> {
        use SigningKeyRef as K;
        let signature = match (self.pair.algorithm, self.key) {
            (RsaPkcs1(hash), K::Rsa(k)) => {
                let rng = rng.ok_or(SignError::Unsupported)?;
                with_digest!(hash, D => k.sign_pkcs1v15_with_rng::<D, _>(message, rng))?
            }
            (Pss(p), K::Rsa(k)) => {
                let rng = rng.ok_or(SignError::Unsupported)?;
                if issuance && p == PssParams::for_hash(p.hash()) {
                    with_digest!(p.hash(), D => sign_pss_deterministic::<D>(k, message, rng))?
                } else {
                    with_pss!(p, spec => spec.sign(k, message, rng))?
                }
            }
            (Ecdsa(hash), K::Ecdsa(k)) => {
                return with_digest!(hash, D => k.sign::<D>(message))
                    .map(|s| s.to_der())
                    .map_err(SignError::Ecdsa);
            }
            (MlDsa(_), K::MlDsa(k)) => {
                return k
                    .try_sign(rng.ok_or(SignError::Unsupported)?, message)
                    .map(mldsa::MlDsaSignature::into_bytes)
                    .map_err(|e| match e {
                        mldsa::SignError::Entropy(e) => SignError::Entropy(e),
                        e => SignError::MlDsa(e),
                    });
            }
            _ => return Err(SignError::Unsupported),
        };
        if matches!(check, SelfCheck::RsaSignature) {
            self.pair()
                .verify(message, Signature(&signature))
                .map_err(|_| SignError::Rsa(rsa::SignError::SelfCheck))?;
        }
        Ok(signature)
    }
}
fn sign_pss_deterministic<D: crate::hash::IdentifiedDigest>(
    key: &RsaPrivateKey,
    tbs: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, SignError> {
    let seed = Sha256::digest(&key.public_key().to_pkcs1_der());
    let nonce = Sha256::digest(tbs);
    let mut drbg = crate::rng::HmacDrbg::<Sha256>::instantiate(crate::rng::DrbgInput {
        seed: seed.as_ref(),
        nonce: nonce.as_ref(),
        personalization: b"straumr x509 RSASSA-PSS salt",
    });
    let mut salt = D::zeroed_output();
    drbg.try_fill_bytes(salt.as_mut())
        .map_err(SignError::Entropy)?;
    Ok(DigestPss::<D>::sign_with_salt(key, tbs, &salt, rng)?)
}

const _: () = {
    let ids = SignatureAlgorithm::IDENTIFIERS;
    let mut i = 0;
    while i < ids.len() {
        let mut j = 0;
        while j < i {
            let (a, b) = (ids[i].body(), ids[j].body());
            if a.len() == b.len() {
                let mut k = 0;
                while k < a.len() && a[k] == b[k] {
                    k += 1;
                }
                assert!(k != a.len(), "duplicate signature algorithm OID");
            }
            j += 1;
        }
        i += 1;
    }
};

#[cfg(test)]
#[test]
fn every_identifier_round_trips() {
    for &oid in SignatureAlgorithm::IDENTIFIERS {
        let algorithm = if oid == oid::ID_RSASSA_PSS {
            Pss(PssParams::new(
                crate::rsa::PssDigests {
                    message: HashId::Sha384,
                    mask: HashId::Sha256,
                },
                0,
            ))
        } else {
            SignatureAlgorithm::from_oid(oid).unwrap()
        };
        let der = algorithm.algorithm_identifier();
        let id = AlgorithmIdentifier::from_der(&der).unwrap();
        assert_eq!(id.oid(), oid);
        assert_eq!(SignatureAlgorithm::read(&id), Ok(Some(algorithm)));
    }
}

#[test]
fn signing_and_verification_fit_the_same_exact_encoding() {
    let key = crate::test_util::rsa_test_key_a();
    let mut rng = crate::test_util::drbg(b"signature", b"pss");
    let public = AnyPublicKey::Rsa(key.public_key().clone());
    let private = SigningKeyRef::Rsa(&key);
    let profile = |salt| {
        Pss(PssParams::new(
            crate::rsa::PssDigests {
                message: HashId::Sha256,
                mask: HashId::Sha384,
            },
            salt,
        ))
    };
    let maximum = key
        .public_key()
        .modulus()
        .bit_len()
        .saturating_sub(1)
        .div_ceil(8)
        - 34;
    let maximum = u32::try_from(maximum).unwrap();
    for salt in [0, 32, maximum] {
        let algorithm = profile(salt);
        let signer = algorithm.with_signer(private).unwrap();
        let signature = signer
            .sign(b"message", Some(&mut rng), SelfCheck::RsaSignature)
            .unwrap();
        let pair = algorithm.with_key(&public).unwrap();
        assert_eq!(pair.algorithm(), signer.pair().algorithm());
        pair.verify(b"message", Signature(&signature)).unwrap();
        let standard = SignatureAlgorithm::rsa_pss(HashId::Sha256)
            .with_key(&public)
            .unwrap();
        assert!(standard.verify(b"message", Signature(&signature)).is_err());
    }
    let too_long = profile(maximum + 1);
    let error = too_long.with_key(&public).unwrap_err();
    assert!(matches!(error, KeyMismatch::NoRoom(_)));
    assert_eq!(too_long.with_signer(private).err(), Some(error));
}

impl core::fmt::Display for KeyMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Kind => "signature requires a different kind of key or parameter set",
            Self::Restriction => "signature parameters violate a key restriction",
            Self::NoRoom(_) => "signature encoding exceeds the RSA modulus capacity",
            Self::VerificationOnly => "algorithm is only available for verification",
        })
    }
}
impl core::error::Error for KeyMismatch
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        if let Self::NoRoom(error) = self {
            Some(error)
        } else {
            None
        }
    }
}
impl straumr_base::QuotesNobody for KeyMismatch {}
impl core::fmt::Display for SignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "signing mode does not support this algorithm",
            Self::Entropy(_) => "signing could not obtain randomness",
            Self::Ecdsa(_) => "ECDSA signing failed",
            Self::Rsa(_) => "RSA signing failed",
            Self::MlDsa(_) => "ML-DSA signing failed",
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
            Self::Unsupported => None,
            Self::Entropy(e) => Some(e),
            Self::Ecdsa(e) => Some(e),
            Self::Rsa(e) => Some(e),
            Self::MlDsa(e) => Some(e),
        }
    }
}
impl straumr_base::QuotesNobody for SignError {}
impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Encoding(_) => "malformed ECDSA signature",
            Self::Ec(_) => "ECDSA verification failed",
            Self::Rsa(_) => "RSA verification failed",
            Self::MlDsa(_) => "ML-DSA verification failed",
        })
    }
}
impl core::error::Error for VerifyError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Encoding(e) => Some(e),
            Self::Ec(e) => Some(e),
            Self::Rsa(e) => Some(e),
            Self::MlDsa(e) => Some(e),
        }
    }
}
impl straumr_base::QuotesNobody for VerifyError {}
