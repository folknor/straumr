//! A registry of digital-signature algorithms, and a whitelist policy
//! controlling which algorithms a verifier accepts.
//!
//! The static table `ALGORITHMS` holds `SignatureAlgorithm` trait objects. Each entry knows
//!   * a closed identifier with a stable spelling (e.g. `AlgorithmId::EcdsaP256Sha256`) for policy
//!     whitelisting,
//!   * the X.509 `AlgorithmIdentifier` OIDs it matches (a single algorithm
//!     may match several),
//!   * a `verify(key, message, signature)` method over an already-parsed
//!     [`AnyPublicKey`]. Registry entries never parse SPKI.
//!
//! Lookups scan the static slice linearly.
//!
//! The identifier of an X.509 signature does not always name an entry by itself.
//! [`resolve()`] finds it for the identifier and the key, and [`verify`] verifies with it.
//!
//! What a TLS `SignatureScheme` stands for depends on the version, and is answered in
//! one place, [`find_by_tls_scheme`], for what is offered and what is checked alike.
//!
//! # Whitelist policy
//!
//! `SignaturePolicy` enforces a strict **whitelist**:
//! adding an algorithm to `ALGORITHMS` does NOT auto-permit it; the caller
//! has to add the id explicitly. The shipped default
//! `SignaturePolicy::modern` permits the modern IANA-blessed set -
//! RSA-PSS, RSA PKCS#1 and ECDSA, with a floor of 2048 bits for RSA. X.509
//! signature OIDs select the ECDSA hash independently of the curve. TLS 1.3
//! `CertificateVerify` schemes bind a curve and hash together.
//!
//! # Key admission
//!
//! Which keys are acceptable at all has one owner:
//! [`SignaturePolicy::admit_key`]. A key is parsed under the structural
//! bounds of [`RsaPolicy::LEGACY`](straumr_crypto::rsa::RsaPolicy::LEGACY) (sanity
//! only: 256 to 16384 bits) by [`SignaturePolicy::key_from_spki`], and then
//! judged by the policy: some signature that is permitted for the use can be
//! made with it, and an RSA modulus is within `min_rsa_bits` and
//! [`SignaturePolicy::MAX_RSA_BITS`]. Curves have no floor: they are permitted
//! by name. An Ed25519 key does not even parse: nothing here authenticates with it.

mod ec;
pub(crate) use ec::ecdsa_scheme;
mod mldsa;
mod resolve;
pub use resolve::{resolve, verify};
mod rsa;

use crate::tls::ProtocolVersion;
pub use crate::tls::codec::SignatureScheme;
use crate::x509::{Error, SignatureParams};
use alloc::vec::Vec;
use straumr_crypto::der::Oid;
use straumr_crypto::ec::CurveId;
use straumr_crypto::hash::HashId;
use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
use straumr_crypto::rsa::BoxedRsaPublicKey;

const DEFAULT_MIN_RSA_BITS: u32 = 2048;

/// A signature algorithm straumr-tls can verify.
///
/// Implementors are zero-sized types in this module's `rsa`, `ec` and `mldsa`
/// submodules that delegate to the primitive's `verify` method under an
/// already-parsed key.
pub trait SignatureAlgorithm: Sync + 'static {
    /// Stable identifier for whitelisting (e.g. `AlgorithmId::EcdsaP256Sha256`).
    fn id(&self) -> AlgorithmId;

    /// X.509 signature `AlgorithmIdentifier` OIDs that map to this entry. A
    /// single algorithm may match multiple OIDs (legacy aliases); the slice
    /// is empty when the OID alone cannot select an entry, as for PSS
    /// with a parameterized hash.
    fn x509_oids(&self) -> &'static [Oid<'static>];

    /// Verifies `signature` over `message` under `key`, with the entry's
    /// default parameters - for the RSA-PSS entries, the TLS 1.3 profile
    /// (MGF1 over the entry's digest, salt as long as the digest). A key of
    /// another type, a different ML-DSA set or ECDSA curve, or an `id-RSASSA-PSS`
    /// key whose restriction the entry cannot satisfy is
    /// [`Error::UnsupportedAlgorithm`].
    ///
    /// No key-size policy is applied here: that is
    /// [`SignaturePolicy::permits`]'s job.
    fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error>;

    /// Like [`verify`](Self::verify), but with the parameters an X.509
    /// signature `AlgorithmIdentifier` carried ([`SignatureParams`]).
    ///
    /// Only RSASSA-PSS has parameters that matter (RFC 4055 §3.1): the
    /// `rsa-pss-*` entries verify with the signature's MGF1 digest (any
    /// SHA-2, equal to the message digest or not - RFC 8017 §8.1) and salt
    /// length, after checking that its message digest is the entry's and
    /// its trailer field is 1. Every other entry accepts
    /// [`SignatureParams::None`] only (the default implementation), and
    /// every entry refuses parameters meant for another algorithm with
    /// [`Error::UnsupportedAlgorithm`].
    fn verify_with_params(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
        params: SignatureParams,
    ) -> Result<(), Error> {
        match params {
            SignatureParams::None => self.verify(key, message, signature),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
}

macro_rules! registry {
    ($($module:ident::$entry:ident => $name:literal,)+) => {
        /// Closed identity of a supported signature algorithm.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum AlgorithmId {
            $(#[doc = $name] $entry,)+
        }
        impl AlgorithmId {
            /// The stable configuration spelling.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$entry => $name,)+ }
            }
        }
        impl core::str::FromStr for AlgorithmId {
            type Err = Error;
            fn from_str(name: &str) -> Result<Self, Self::Err> {
                match name { $($name => Ok(Self::$entry),)+ _ => Err(Error::UnsupportedAlgorithm) }
            }
        }
        impl core::fmt::Display for AlgorithmId {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(self.as_str())
            }
        }
        /// Every supported signature algorithm.
        pub static ALGORITHMS: &[&'static dyn SignatureAlgorithm] = &[$(&$module::$entry,)+];
        /// Resolve a registry identifier.
        pub fn find_by_id(id: AlgorithmId) -> &'static dyn SignatureAlgorithm {
            match id { $(AlgorithmId::$entry => &$module::$entry,)+ }
        }
    }
}
registry! {
    // Legacy SHA-1 / RSA - opt-in only.
    rsa::Pkcs1Sha1 => "rsa-pkcs1-sha1",
    rsa::Pkcs1Sha256 => "rsa-pkcs1-sha256",
    rsa::Pkcs1Sha384 => "rsa-pkcs1-sha384",
    rsa::Pkcs1Sha512 => "rsa-pkcs1-sha512",
    rsa::PssRsaeSha256 => "rsa-pss-rsae-sha256",
    rsa::PssRsaeSha384 => "rsa-pss-rsae-sha384",
    rsa::PssRsaeSha512 => "rsa-pss-rsae-sha512",
    // RSA-PSS with a PSS-key-restricted SPKI (`id-RSASSA-PSS`), one entry
    // per SHA-2 digest. None carries an X.509 OID: `id-RSASSA-PSS` does not
    // name a digest by itself, so `resolve` takes an `id-RSASSA-PSS` signature
    // to the entry for the digest its `RSASSA-PSS-params` name.
    rsa::PssPssSha256 => "rsa-pss-pss-sha256",
    rsa::PssPssSha384 => "rsa-pss-pss-sha384",
    rsa::PssPssSha512 => "rsa-pss-pss-sha512",
    // RSA-PSS with SHAKE as hash and MGF (RFC 8702), OID-keyed. Not on
    // `modern()`; explicit opt-in.
    rsa::PssShake128 => "rsa-pss-shake128",
    rsa::PssShake256 => "rsa-pss-shake256",
    // OID-keyed ECDSA entries (X.509 chain dispatch).
    ec::EcdsaSha256AnyCurve => "ecdsa-with-sha256",
    ec::EcdsaSha384AnyCurve => "ecdsa-with-sha384",
    ec::EcdsaSha512AnyCurve => "ecdsa-with-sha512",
    // Strict curve/hash-pair ECDSA entries (TLS 1.3 scheme dispatch and what a
    // policy is made of). Cross-hash entries have no TLS 1.3 scheme.
    ec::EcdsaP256Sha256 => "ecdsa-secp256r1-sha256",
    ec::EcdsaP384Sha384 => "ecdsa-secp384r1-sha384",
    ec::EcdsaP521Sha512 => "ecdsa-secp521r1-sha512",
    ec::EcdsaP256Sha384 => "ecdsa-secp256r1-sha384",
    ec::EcdsaP256Sha512 => "ecdsa-secp256r1-sha512",
    ec::EcdsaP384Sha256 => "ecdsa-secp384r1-sha256",
    ec::EcdsaP384Sha512 => "ecdsa-secp384r1-sha512",
    ec::EcdsaP521Sha256 => "ecdsa-secp521r1-sha256",
    ec::EcdsaP521Sha384 => "ecdsa-secp521r1-sha384",
    mldsa::MlDsa44 => "ml-dsa-44",
    mldsa::MlDsa65 => "ml-dsa-65",
    mldsa::MlDsa87 => "ml-dsa-87",
}

/// Looks up a registry entry by the OID of an X.509 `AlgorithmIdentifier`.
pub fn find_by_oid(oid: Oid<'_>) -> Option<&'static dyn SignatureAlgorithm> {
    for algo in ALGORITHMS {
        for entry in algo.x509_oids() {
            if *entry == oid {
                return Some(*algo);
            }
        }
    }
    None
}

/// The schemes this crate can verify, in the order they are offered.
pub(crate) const SCHEMES: [SignatureScheme; 15] = [
    SignatureScheme::MLDSA87,
    SignatureScheme::MLDSA65,
    SignatureScheme::MLDSA44,
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ECDSA_SECP521R1_SHA512,
    // Both PSS families have all three digests. A PSS key may pin one.
    SignatureScheme::RSA_PSS_RSAE_SHA256,
    SignatureScheme::RSA_PSS_RSAE_SHA384,
    SignatureScheme::RSA_PSS_RSAE_SHA512,
    SignatureScheme::RSA_PSS_PSS_SHA256,
    SignatureScheme::RSA_PSS_PSS_SHA384,
    SignatureScheme::RSA_PSS_PSS_SHA512,
    // Some TLS 1.2 servers with an RSA key sign nothing else (Mbed TLS).
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

/// The registry entry that a TLS signature scheme stands for in `version`, or `None`
/// for one that is not defined there or that nothing here verifies.
///
/// In TLS 1.2 a scheme is a hash and a kind of key (RFC 5246 §7.4.1.4.1), so an ECDSA
/// one goes with any curve: a P-384 key may sign with `(sha256, ecdsa)`, which
/// wolfSSL does. TLS 1.3 gave the same code points one curve each (RFC 8446 §4.2.3),
/// and keeps RSA PKCS#1 v1.5 for the signatures of certificates. Nothing here
/// verifies EdDSA or Brainpool. The [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/#tls-signaturescheme)
/// assigns ML-DSA-44, -65 and -87 to 0x0904, 0x0905 and 0x0906 for TLS 1.3.
pub fn find_by_tls_scheme(
    version: ProtocolVersion,
    usage: Use,
    scheme: SignatureScheme,
) -> Option<&'static dyn SignatureAlgorithm> {
    use AlgorithmId as Id;
    let tls12 = match version {
        ProtocolVersion::TLSv1_2 => true,
        ProtocolVersion::TLSv1_3 => false,
        _ => return None,
    };
    let pkcs1 = |id| (tls12 || usage == Use::Chain).then_some(id);
    let ecdsa = |any, pair| Some(if tls12 { any } else { pair });
    let id = match scheme {
        SignatureScheme::MLDSA44 if !tls12 => Some(Id::MlDsa44),
        SignatureScheme::MLDSA65 if !tls12 => Some(Id::MlDsa65),
        SignatureScheme::MLDSA87 if !tls12 => Some(Id::MlDsa87),
        SignatureScheme::ECDSA_SECP256R1_SHA256 => {
            ecdsa(Id::EcdsaSha256AnyCurve, Id::EcdsaP256Sha256)
        }
        SignatureScheme::ECDSA_SECP384R1_SHA384 => {
            ecdsa(Id::EcdsaSha384AnyCurve, Id::EcdsaP384Sha384)
        }
        SignatureScheme::ECDSA_SECP521R1_SHA512 => {
            ecdsa(Id::EcdsaSha512AnyCurve, Id::EcdsaP521Sha512)
        }
        SignatureScheme::RSA_PSS_RSAE_SHA256 => Some(Id::PssRsaeSha256),
        SignatureScheme::RSA_PSS_RSAE_SHA384 => Some(Id::PssRsaeSha384),
        SignatureScheme::RSA_PSS_RSAE_SHA512 => Some(Id::PssRsaeSha512),
        SignatureScheme::RSA_PSS_PSS_SHA256 => Some(Id::PssPssSha256),
        SignatureScheme::RSA_PSS_PSS_SHA384 => Some(Id::PssPssSha384),
        SignatureScheme::RSA_PSS_PSS_SHA512 => Some(Id::PssPssSha512),
        SignatureScheme::RSA_PKCS1_SHA256 => pkcs1(Id::Pkcs1Sha256),
        SignatureScheme::RSA_PKCS1_SHA384 => pkcs1(Id::Pkcs1Sha384),
        SignatureScheme::RSA_PKCS1_SHA512 => pkcs1(Id::Pkcs1Sha512),
        _ => None,
    };
    id.map(find_by_id)
}

/// The schemes that a TLS 1.2 `CertificateRequest` has to list for this signature on
/// a certificate, or `None` if the wire has no name for it. For PSS that depends on
/// the kind of key that made it, so if `issuer` is not known both have to be there.
pub(crate) fn tls12_names(
    algorithm: &crate::x509::SignatureAlgorithmIdentifier<'_>,
    issuer: Option<&AnyPublicKey>,
) -> Option<Vec<SignatureScheme>> {
    const RSA_PKCS1_SHA1: SignatureScheme = SignatureScheme(0x0201);
    if let Some(params) = algorithm.pss_params() {
        // The schemes are for one mask and one length of the salt.
        if *params != straumr_crypto::keys::PssParams::for_hash(params.hash) {
            return None;
        }
        let (rsae, pss) = match params.hash {
            HashId::Sha256 => (
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_PSS_SHA256,
            ),
            HashId::Sha384 => (
                SignatureScheme::RSA_PSS_RSAE_SHA384,
                SignatureScheme::RSA_PSS_PSS_SHA384,
            ),
            HashId::Sha512 => (
                SignatureScheme::RSA_PSS_RSAE_SHA512,
                SignatureScheme::RSA_PSS_PSS_SHA512,
            ),
        };
        return Some(match issuer {
            Some(AnyPublicKey::Rsa(_)) => alloc::vec![rsae],
            Some(AnyPublicKey::RsaPss(..)) => alloc::vec![pss],
            // A namesake with a key of another kind says nothing of who made it.
            Some(AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_))
            | None => alloc::vec![rsae, pss],
        });
    }
    let entry = find_by_oid(algorithm.oid())?;
    if entry.id() == AlgorithmId::Pkcs1Sha1 {
        return Some(alloc::vec![RSA_PKCS1_SHA1]);
    }
    let means = |scheme: &SignatureScheme| {
        find_by_tls_scheme(ProtocolVersion::TLSv1_2, Use::Chain, *scheme)
            .is_some_and(|meant| meant.id() == entry.id())
    };
    let name = SCHEMES.into_iter().find(means)?;
    Some(alloc::vec![name])
}

/// The curve and hash pairs that an ECDSA entry for any curve is made of, or the
/// entry itself.
pub(crate) fn operations(id: &AlgorithmId) -> &[AlgorithmId] {
    use AlgorithmId as Id;
    match id {
        Id::EcdsaSha256AnyCurve => &[
            Id::EcdsaP256Sha256,
            Id::EcdsaP384Sha256,
            Id::EcdsaP521Sha256,
        ],
        Id::EcdsaSha384AnyCurve => &[
            Id::EcdsaP256Sha384,
            Id::EcdsaP384Sha384,
            Id::EcdsaP521Sha384,
        ],
        Id::EcdsaSha512AnyCurve => &[
            Id::EcdsaP256Sha512,
            Id::EcdsaP384Sha512,
            Id::EcdsaP521Sha512,
        ],
        id => core::slice::from_ref(id),
    }
}

/// The curve of a pair.
pub(crate) fn curve(id: AlgorithmId) -> Option<CurveId> {
    use AlgorithmId as Id;
    match id {
        Id::EcdsaP256Sha256 | Id::EcdsaP256Sha384 | Id::EcdsaP256Sha512 => Some(CurveId::P256),
        Id::EcdsaP384Sha256 | Id::EcdsaP384Sha384 | Id::EcdsaP384Sha512 => Some(CurveId::P384),
        Id::EcdsaP521Sha256 | Id::EcdsaP521Sha384 | Id::EcdsaP521Sha512 => Some(CurveId::P521),
        _ => None,
    }
}

/// What a signature of the entry `id` by `key` is, for a policy to judge: the pair for
/// an ECDSA one. `None` if such a key makes no such signature. The parameters of a PSS
/// signature are fixed in a handshake (RFC 8446 §4.2.3), so there a key that
/// demands others does not fit. A certificate states its own mask and salt, which
/// [`SignatureAlgorithm::verify_with_params`] looks at, but not another hash than the
/// key's.
pub(crate) fn operation(usage: Use, id: AlgorithmId, key: &AnyPublicKey) -> Option<AlgorithmId> {
    use AlgorithmId as Id;
    let pss = |hash| match key {
        AnyPublicKey::RsaPss(_, PssRestriction::Restricted(params)) if usage == Use::Chain => {
            params.hash == hash && params.trailer_field == 1
        }
        AnyPublicKey::RsaPss(_, restriction) => restriction.permits(hash),
        AnyPublicKey::Rsa(_)
        | AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::X25519(_)
        | AnyPublicKey::MlDsa(_) => false,
    };
    if let Some(set) = mldsa::parameter_set(id) {
        return matches!(key, AnyPublicKey::MlDsa(k) if k.parameter_set() == set).then_some(id);
    }
    let fits = match id {
        Id::Pkcs1Sha1
        | Id::Pkcs1Sha256
        | Id::Pkcs1Sha384
        | Id::Pkcs1Sha512
        | Id::PssRsaeSha256
        | Id::PssRsaeSha384
        | Id::PssRsaeSha512 => matches!(key, AnyPublicKey::Rsa(_)),
        Id::PssPssSha256 => pss(HashId::Sha256),
        Id::PssPssSha384 => pss(HashId::Sha384),
        Id::PssPssSha512 => pss(HashId::Sha512),
        Id::PssShake128 | Id::PssShake256 => {
            matches!(
                key,
                AnyPublicKey::Rsa(_) | AnyPublicKey::RsaPss(_, PssRestriction::Unrestricted)
            )
        }
        _ => {
            let AnyPublicKey::Ecdsa(key) = key else {
                return None;
            };
            let mut pairs = operations(&id).iter().copied();
            return pairs.find(|&pair| curve(pair) == Some(key.curve()));
        }
    };
    fits.then_some(id)
}

/// Whether the modulus has room for a signature of the entry `id`, in the shortest form
/// that is possible with a salt of at least `min_salt` octets. TLS and the SHAKE
/// profiles require a digest-length salt. Parameterized X.509 PSS can use the shortest
/// salt the issuer allows. Its exact length is checked during verification.
pub(crate) fn rsa_fits(
    usage: Use,
    id: AlgorithmId,
    key: &BoxedRsaPublicKey,
    min_salt: u32,
) -> bool {
    use AlgorithmId as Id;
    use straumr_crypto::hash::{Sha1, Sha256, Sha384, Sha512, Shake128, Shake256};
    use straumr_crypto::rsa::{Mgf1Scheme, PssHasher, PssSalt, PssSpec, ShakeScheme};

    fn pss<S: PssHasher>(key: &BoxedRsaPublicKey, salt: PssSalt, min_salt: usize) -> bool {
        let spec = PssSpec::<S>::new(salt);
        spec.salt_len() >= min_salt && spec.fits(key)
    }

    let Ok(min_salt) = usize::try_from(min_salt) else {
        return false;
    };
    let salt = match usage {
        Use::Handshake => PssSalt::Digest,
        Use::Chain => PssSalt::Exact(min_salt),
    };
    match id {
        Id::Pkcs1Sha1 => key.fits_pkcs1v15::<Sha1>(),
        Id::Pkcs1Sha256 => key.fits_pkcs1v15::<Sha256>(),
        Id::Pkcs1Sha384 => key.fits_pkcs1v15::<Sha384>(),
        Id::Pkcs1Sha512 => key.fits_pkcs1v15::<Sha512>(),
        Id::PssRsaeSha256 | Id::PssPssSha256 => pss::<Mgf1Scheme<Sha256>>(key, salt, min_salt),
        Id::PssRsaeSha384 | Id::PssPssSha384 => pss::<Mgf1Scheme<Sha384>>(key, salt, min_salt),
        Id::PssRsaeSha512 | Id::PssPssSha512 => pss::<Mgf1Scheme<Sha512>>(key, salt, min_salt),
        Id::PssShake128 => pss::<ShakeScheme<Shake128>>(key, PssSalt::Digest, min_salt),
        Id::PssShake256 => pss::<ShakeScheme<Shake256>>(key, PssSalt::Digest, min_salt),
        _ => false,
    }
}

fn has_room(usage: Use, id: AlgorithmId, key: &AnyPublicKey) -> bool {
    match key {
        AnyPublicKey::Rsa(k) | AnyPublicKey::RsaPss(k, PssRestriction::Unrestricted) => {
            rsa_fits(usage, id, k, 0)
        }
        AnyPublicKey::RsaPss(k, PssRestriction::Restricted(params)) => {
            rsa_fits(usage, id, k, params.salt_len)
        }
        // Only a modulus can be too short. What else such a key cannot do is asked elsewhere.
        AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_) => true,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignatureRefusal {
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
    /// The algorithm would do, and the key that signed is not admitted.
    DisallowedKey,
}

impl From<SignatureRefusal> for Error {
    fn from(refusal: SignatureRefusal) -> Self {
        match refusal {
            SignatureRefusal::UnsupportedAlgorithm => Self::UnsupportedAlgorithm,
            SignatureRefusal::DisallowedAlgorithm => Self::DisallowedAlgorithm,
            SignatureRefusal::DisallowedKey => Self::DisallowedKey,
        }
    }
}

impl SignaturePolicy {
    /// Resolve the signature with the actual issuer key (including PSS
    /// restrictions) before consulting the certificate-path policy.
    pub(crate) fn check_chain_signature(
        &self,
        key: &AnyPublicKey,
        algorithm: &crate::x509::SignatureAlgorithmIdentifier<'_>,
    ) -> Result<(), SignatureRefusal> {
        let algo = resolve(key, algorithm).ok_or(SignatureRefusal::UnsupportedAlgorithm)?;
        match operation(Use::Chain, algo.id(), key) {
            // Whether the key is at fault, or this signature of a good one.
            Some(operation) => match self.check(Use::Chain, operation, key) {
                Err(SignatureRefusal::DisallowedAlgorithm)
                    if self.permits_some(Use::Chain, algo.id())
                        && self.admit_key(Use::Chain, key).is_err() =>
                {
                    Err(SignatureRefusal::DisallowedKey)
                }
                verdict => verdict,
            },
            // A namesake of the issuer with a key of another kind. That the
            // signature is not by it is for the verification to say, which
            // refuses the pair.
            None if !self.permits_some(Use::Chain, algo.id()) => {
                Err(SignatureRefusal::DisallowedAlgorithm)
            }
            None => self
                .admit_key(Use::Chain, key)
                .map_err(|_| SignatureRefusal::DisallowedKey),
        }
    }

    /// Whether an [`operation`] with `key` is permitted, the algorithm before the
    /// key.
    pub(crate) fn check(
        &self,
        usage: Use,
        operation: AlgorithmId,
        key: &AnyPublicKey,
    ) -> Result<(), SignatureRefusal> {
        if !self.contains(usage, operation) {
            return Err(SignatureRefusal::DisallowedAlgorithm);
        }
        if self.admits_size(key) && has_room(usage, operation, key) {
            Ok(())
        } else {
            Err(SignatureRefusal::DisallowedKey)
        }
    }
}

mod policy {
    use super::{
        AlgorithmId, AnyPublicKey, CurveId, DEFAULT_MIN_RSA_BITS, Error, SignatureAlgorithm,
    };
    use alloc::vec::Vec;
    use straumr_crypto::rsa::RsaPolicy;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    /// The protocol operation for which permission is requested.
    pub enum Use {
        /// TLS handshake signature.
        Handshake,
        /// Certificate, CRL or OCSP signature.
        Chain,
    }

    /// Whitelist policy controlling which signature algorithms a verifier
    /// accepts. Adding an algorithm to [`super::ALGORITHMS`] does NOT
    /// auto-permit it; the caller must explicitly add it here with
    /// [`Self::permit`].
    ///
    /// See [`SignaturePolicy::modern`] for the default permissions and key
    /// sizes. X.509 ECDSA signatures select the hash independently of the
    /// curve. TLS 1.3 `CertificateVerify` requires matched curve/hash pairs.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SignaturePolicy {
        // Sorted by unique registry id and use for binary search. An entry for
        // ECDSA with any curve is here as its pairs, so that whoever permits
        // the same has the same policy.
        permitted: Vec<(AlgorithmId, Use)>,
        /// Minimum acceptable RSA modulus length, in bits. Above
        /// [`MAX_RSA_BITS`](Self::MAX_RSA_BITS) no RSA key is acceptable.
        pub min_rsa_bits: u32,
    }

    impl SignaturePolicy {
        /// What a public peer needs. Handshakes: RSA-PSS, RSA PKCS#1 with SHA-256
        /// and SHA-384, and ECDSA with P-256 or P-384 and either of these hashes.
        /// Chains besides: RSA PKCS#1 and ECDSA with SHA-512, and P-521, each hash
        /// with each curve. RSA keys have 2048 bits at least.
        ///
        /// ECDSA with SHA-512 is left out of handshakes because one number in a
        /// ClientHello for both versions would ask for P-521 in TLS 1.3 and for any
        /// curve in TLS 1.2.
        pub fn modern() -> Self {
            use super::{ec, rsa};
            let permitted: &[&dyn SignatureAlgorithm] = &[
                &rsa::Pkcs1Sha256,
                &rsa::Pkcs1Sha384,
                &rsa::PssRsaeSha256,
                &rsa::PssRsaeSha384,
                &rsa::PssRsaeSha512,
                &rsa::PssPssSha256,
                &rsa::PssPssSha384,
                &rsa::PssPssSha512,
                &ec::EcdsaP256Sha256,
                &ec::EcdsaP256Sha384,
                &ec::EcdsaP384Sha256,
                &ec::EcdsaP384Sha384,
            ];
            let mut policy = Self::empty();
            for algo in permitted {
                policy.insert(algo.id(), Use::Handshake);
                policy.insert(algo.id(), Use::Chain);
            }
            let chains: &[&dyn SignatureAlgorithm] = &[
                &rsa::Pkcs1Sha512,
                &ec::EcdsaSha256AnyCurve,
                &ec::EcdsaSha384AnyCurve,
                &ec::EcdsaSha512AnyCurve,
            ];
            for algo in chains {
                policy.insert(algo.id(), Use::Chain);
            }
            policy
        }

        /// What is left where both ends are ours. Handshakes: ECDSA with P-384 and
        /// SHA-384. Chains: P-384 with SHA-256, SHA-384 or SHA-512. No RSA, no P-521 and
        /// no curve of 256 bits.
        pub fn private() -> Self {
            let mut policy = Self::empty();
            policy.insert(AlgorithmId::EcdsaP384Sha384, Use::Handshake);
            for id in [
                AlgorithmId::EcdsaP384Sha256,
                AlgorithmId::EcdsaP384Sha384,
                AlgorithmId::EcdsaP384Sha512,
            ] {
                policy.insert(id, Use::Chain);
            }
            policy
        }

        /// The same without any signature by a key on `banned`.
        pub(crate) fn without_curve(mut self, banned: CurveId) -> Self {
            self.permitted
                .retain(|&(id, _)| super::curve(id) != Some(banned));
            self
        }

        /// Whether a key on `curve` can make a signature that is permitted here.
        pub(crate) fn permits_curve(&self, usage: Use, curve: CurveId) -> bool {
            let mut permitted = self.permitted.iter();
            permitted.any(|&(id, with)| with == usage && super::curve(id) == Some(curve))
        }

        /// An empty policy - accepts nothing. Build it up by chaining
        /// [`SignaturePolicy::permit`]. The key-size floor is the
        /// `modern()` one: 2048 bits for RSA.
        pub fn empty() -> Self {
            SignaturePolicy {
                permitted: Vec::new(),
                min_rsa_bits: DEFAULT_MIN_RSA_BITS,
            }
        }

        fn insert(&mut self, id: AlgorithmId, usage: Use) {
            for &operation in super::operations(&id) {
                let entry = (operation, usage);
                if let Err(index) = self.permitted.binary_search(&entry) {
                    self.permitted.insert(index, entry);
                }
            }
        }

        pub(super) fn contains(&self, usage: Use, operation: AlgorithmId) -> bool {
            self.permitted.binary_search(&(operation, usage)).is_ok()
        }

        /// Whether a signature of this entry can be acceptable with some key.
        pub(crate) fn permits_some(&self, usage: Use, id: AlgorithmId) -> bool {
            super::operations(&id)
                .iter()
                .any(|&operation| self.has(usage, operation))
        }

        /// Whether this very [`operation`](super::operation) is permitted with
        /// some key.
        pub(crate) fn has(&self, usage: Use, operation: AlgorithmId) -> bool {
            let possible = super::curve(operation).is_some()
                || super::mldsa::parameter_set(operation).is_some()
                || !self.rsa_sizes().is_empty();
            possible && self.contains(usage, operation)
        }

        fn rsa_sizes(&self) -> core::ops::RangeInclusive<u32> {
            let floor = u32::try_from(RsaPolicy::LEGACY.min_bits).unwrap_or(u32::MAX);
            floor.max(self.min_rsa_bits)..=Self::MAX_RSA_BITS
        }

        /// Permit this algorithm for both handshake and chain signatures. An
        /// entry for ECDSA with any curve permits its hash with each of them, as
        /// the entries for the pairs do together.
        pub fn permit(mut self, id: AlgorithmId) -> Self {
            self.insert(id, Use::Handshake);
            self.insert(id, Use::Chain);
            self
        }

        /// Parse a configuration name, rejecting unknown algorithms.
        pub fn try_permit(self, id: &str) -> Result<Self, Error> {
            Ok(self.permit(id.parse()?))
        }

        /// Overrides the RSA-modulus-bit floor.
        pub fn with_min_rsa_bits(mut self, bits: u32) -> Self {
            self.min_rsa_bits = bits;
            self
        }

        /// The largest RSA modulus, in bits, any policy admits. Every
        /// Montgomery multiplication is quadratic in the modulus width, so
        /// this bounds what a peer-chosen key costs per verification; the
        /// structural parse ceiling ([`RsaPolicy::max_bits`]) is above it.
        pub const MAX_RSA_BITS: u32 = {
            const BITS: u32 = 8192;
            // No key is generated that no policy would admit.
            assert!(RsaPolicy::GENERATION.max_bits == BITS as usize);
            BITS
        };

        /// Whether a signature of this entry by this key is acceptable for this
        /// use. A key that makes no such signatures never is. The entry for
        /// ECDSA with any curve is judged as the pair that the key makes of it.
        pub fn permits(
            &self,
            usage: Use,
            algo: &dyn SignatureAlgorithm,
            key: &AnyPublicKey,
        ) -> bool {
            super::operation(usage, algo.id(), key)
                .is_some_and(|operation| self.check(usage, operation, key).is_ok())
        }

        /// The one answer to "is this key acceptable for this use at all": a
        /// permitted signature can be made with it, and if it is an RSA key
        /// (`rsaEncryption` or `id-RSASSA-PSS`), its modulus has at least
        /// `min_rsa_bits` (and never fewer than [`RsaPolicy::LEGACY`]'s floor,
        /// the smallest key any parser here reads) and at most
        /// [`MAX_RSA_BITS`](Self::MAX_RSA_BITS). Anything else
        /// is [`Error::DisallowedKey`].
        pub fn admit_key(&self, usage: Use, key: &AnyPublicKey) -> Result<(), Error> {
            let signs = self.permitted.iter().any(|&(id, permitted)| {
                permitted == usage
                    && super::operation(usage, id, key) == Some(id)
                    && super::has_room(usage, id, key)
            });
            if signs && self.admits_size(key) {
                Ok(())
            } else {
                Err(Error::DisallowedKey)
            }
        }

        pub(super) fn admits_size(&self, key: &AnyPublicKey) -> bool {
            match key {
                AnyPublicKey::Rsa(k) | AnyPublicKey::RsaPss(k, _) => {
                    u32::try_from(k.modulus().bit_len())
                        .is_ok_and(|bits| self.rsa_sizes().contains(&bits))
                }
                // Only RSA has a modulus. Whether the key makes a permitted signature is
                // asked elsewhere.
                AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_) => true,
            }
        }

        /// Parses `spki` under the structural bounds of
        /// [`RsaPolicy::LEGACY`] and then [`admit_key`](Self::admit_key)s
        /// the result: the one way a key this policy will judge is read,
        /// so the parse never refuses a key the policy would admit.
        pub fn key_from_spki(&self, usage: Use, spki: &[u8]) -> Result<AnyPublicKey, Error> {
            let key = AnyPublicKey::from_spki_der_with_rsa_policy(spki, &RsaPolicy::LEGACY)?;
            self.admit_key(usage, &key)?;
            Ok(key)
        }
    }

    impl SignaturePolicy {
        /// Whether it permits on certificates what [`modern`](Self::modern) does, sizes
        /// included. A verifier that is not told of a policy can stand for that and no
        /// other.
        pub(crate) fn has_public_chains(&self) -> bool {
            let public = Self::modern();
            let chains = |policy: &Self| -> Vec<AlgorithmId> {
                let chain = policy
                    .permitted
                    .iter()
                    .filter(|(_, with)| *with == Use::Chain);
                chain.map(|(id, _)| *id).collect()
            };
            self.min_rsa_bits == public.min_rsa_bits && chains(self) == chains(&public)
        }
    }

    impl Default for SignaturePolicy {
        fn default() -> Self {
            Self::modern()
        }
    }
}

pub use policy::SignaturePolicy;
pub use policy::Use;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// The lookups are first-match linear scans over `ALGORITHMS`, so a
    /// duplicated id or X.509 OID would make
    /// dispatch depend on slice order - the exact bug the PSS-RSAE entries
    /// once had when they also listed the PKCS#1 `sha*WithRSAEncryption`
    /// OIDs. Every key must be unique across the whole table, and looking an
    /// entry up by each of its own keys must return that entry.
    #[test]
    fn registry_keys_are_unique_and_round_trip() {
        let mut ids: Vec<AlgorithmId> = Vec::new();
        let mut oids: Vec<Oid<'_>> = Vec::new();
        for algo in ALGORITHMS {
            let id = algo.id();
            assert!(!id.as_str().is_empty(), "empty id");
            assert!(!ids.contains(&id), "duplicate id {id}");
            ids.push(id);
            assert_eq!(id.as_str().parse::<AlgorithmId>(), Ok(id));
            assert_eq!(find_by_id(id).id(), id);
            for &oid in algo.x509_oids() {
                assert!(!oids.contains(&oid), "{id}: duplicate OID {oid:?}");
                oids.push(oid);
                assert_eq!(find_by_oid(oid).unwrap().id(), id, "OID {oid:?}");
            }
        }
        // Unknown keys resolve to nothing rather than to a neighbour.
        assert!("".parse::<AlgorithmId>().is_err());
        assert!(find_by_oid(straumr_crypto::oid!(1, 2, 840, 113549, 1, 1)).is_none());
    }

    #[test]
    fn lookup_by_oid_and_scheme() {
        // X.509 OID for ecdsa-with-SHA256 dispatches through the OID-keyed
        // any-curve entry (the strict pair entries have no X.509 OIDs).
        let algo = find_by_oid(straumr_crypto::oid!(1, 2, 840, 10045, 4, 3, 2))
            .expect("ecdsa-with-SHA256");
        assert_eq!(algo.id(), AlgorithmId::EcdsaSha256AnyCurve);
    }

    /// Every code point there is, in both versions and uses. RFC 5246 names a hash
    /// for ECDSA and RFC 8446 a curve too, and TLS 1.3 has PKCS#1 v1.5 in
    /// certificates alone. ML-DSA is for TLS 1.3 alone. SHA-1, EdDSA and Brainpool are nowhere.
    #[test]
    fn a_tls_scheme_has_one_meaning_for_a_version_and_use() {
        use AlgorithmId as Id;
        let both = [
            (0x0804, Id::PssRsaeSha256),
            (0x0805, Id::PssRsaeSha384),
            (0x0806, Id::PssRsaeSha512),
            (0x0809, Id::PssPssSha256),
            (0x080a, Id::PssPssSha384),
            (0x080b, Id::PssPssSha512),
        ];
        let pkcs1 = [
            (0x0401, Id::Pkcs1Sha256),
            (0x0501, Id::Pkcs1Sha384),
            (0x0601, Id::Pkcs1Sha512),
        ];
        let any = [
            (0x0403, Id::EcdsaSha256AnyCurve),
            (0x0503, Id::EcdsaSha384AnyCurve),
            (0x0603, Id::EcdsaSha512AnyCurve),
        ];
        let pq = [
            (0x0904, Id::MlDsa44),
            (0x0905, Id::MlDsa65),
            (0x0906, Id::MlDsa87),
        ];
        let pairs = [
            (0x0403, Id::EcdsaP256Sha256),
            (0x0503, Id::EcdsaP384Sha384),
            (0x0603, Id::EcdsaP521Sha512),
        ];
        let (tls12, tls13) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
        for (version, usage, expected) in [
            (tls12, Use::Handshake, [&both[..], &pkcs1, &any].concat()),
            (tls12, Use::Chain, [&both[..], &pkcs1, &any].concat()),
            (tls13, Use::Handshake, [&both[..], &pairs, &pq].concat()),
            (tls13, Use::Chain, [&both[..], &pkcs1, &pairs, &pq].concat()),
            (ProtocolVersion::TLSv1_1, Use::Handshake, Vec::new()),
        ] {
            for code in 0..=u16::MAX {
                let scheme = SignatureScheme(code);
                let found = find_by_tls_scheme(version, usage, scheme);
                let known = expected.iter().find(|(c, _)| *c == code).map(|(_, id)| *id);
                assert_eq!(
                    found.map(SignatureAlgorithm::id),
                    known,
                    "{version:?} {code:#x}"
                );
                // Whatever can be verified can be offered.
                assert!(known.is_none() || SCHEMES.contains(&scheme));
            }
        }
    }

    /// An entry for any curve and those for its pairs say the same, one by one and
    /// all together, and a key is judged as the pair it makes.
    #[test]
    fn a_policy_is_made_of_curve_and_hash_pairs() {
        use AlgorithmId as Id;
        let any = SignaturePolicy::empty().permit(Id::EcdsaSha256AnyCurve);
        let pairs = SignaturePolicy::empty()
            .permit(Id::EcdsaP521Sha256)
            .permit(Id::EcdsaP256Sha256)
            .permit(Id::EcdsaP384Sha256);
        assert_eq!(any, pairs);
        assert!(
            SignaturePolicy::modern()
                .permit(Id::EcdsaP384Sha256)
                .has_public_chains()
        );
        let mut rng = crate::test_util::drbg(b"pairs", b"n");
        let [p256, p384] = [CurveId::P256, CurveId::P384].map(|curve| {
            let key =
                straumr_crypto::ec::BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            AnyPublicKey::Ecdsa(key.public_key())
        });
        let one = SignaturePolicy::empty().permit(Id::EcdsaP256Sha256);
        for usage in [Use::Handshake, Use::Chain] {
            for (id, key, by_one, by_any) in [
                (Id::EcdsaSha256AnyCurve, &p256, true, true),
                (Id::EcdsaSha256AnyCurve, &p384, false, true),
                (Id::EcdsaP256Sha256, &p256, true, true),
                (Id::EcdsaP256Sha256, &p384, false, false),
                (Id::EcdsaP384Sha256, &p384, false, true),
                (Id::EcdsaSha384AnyCurve, &p256, false, false),
            ] {
                let algo = find_by_id(id);
                assert_eq!(one.permits(usage, algo, key), by_one, "{id}");
                assert_eq!(any.permits(usage, algo, key), by_any, "{id}");
            }
        }
        // A key of another kind makes no such signature.
        let rsa = AnyPublicKey::Rsa(rsa_key_of(2048));
        assert!(!any.permits(Use::Chain, find_by_id(Id::EcdsaSha256AnyCurve), &rsa));
    }

    /// The parameters that a PSS key demands can rule out the ones a TLS scheme
    /// has, and a certificate can still use them.
    #[test]
    fn a_pss_key_with_other_parameters_signs_certificates_only() {
        use straumr_crypto::keys::{PssParams, PssRestriction};
        let mut params = PssParams::for_hash(HashId::Sha256);
        params.salt_len = 48;
        let demanding = AnyPublicKey::RsaPss(rsa_key_of(2048), PssRestriction::Restricted(params));
        let (policy, algo) = (
            SignaturePolicy::modern(),
            find_by_id(AlgorithmId::PssPssSha256),
        );
        assert!(policy.permits(Use::Chain, algo, &demanding));
        assert!(!policy.permits(Use::Handshake, algo, &demanding));
    }

    /// A key is admitted only if some permitted signature is possible with it.
    #[test]
    fn a_pss_key_is_held_to_its_own_hash() {
        use straumr_crypto::keys::PssParams;
        let sha256 = SignaturePolicy::empty().permit(AlgorithmId::PssPssSha256);
        let shake = SignaturePolicy::empty().permit(AlgorithmId::PssShake128);
        let with = |restriction| AnyPublicKey::RsaPss(rsa_key_of(2048), restriction);
        let mut long_salt = PssParams::for_hash(HashId::Sha256);
        long_salt.salt_len = 222;
        let mut wrong_trailer = long_salt;
        wrong_trailer.trailer_field = 2;
        let mut too_long = long_salt;
        too_long.salt_len += 1;
        for (key, by_sha256, by_shake) in [
            (with(PssRestriction::Unrestricted), true, true),
            (with(PssRestriction::for_hash(HashId::Sha256)), true, false),
            (with(PssRestriction::for_hash(HashId::Sha384)), false, false),
            (with(PssRestriction::Restricted(long_salt)), true, false),
            (with(PssRestriction::Restricted(too_long)), false, false),
            (
                with(PssRestriction::Restricted(wrong_trailer)),
                false,
                false,
            ),
        ] {
            assert_eq!(sha256.admit_key(Use::Chain, &key).is_ok(), by_sha256);
            assert_eq!(
                sha256.permits(Use::Chain, find_by_id(AlgorithmId::PssPssSha256), &key),
                by_sha256
            );
            assert_eq!(shake.admit_key(Use::Chain, &key).is_ok(), by_shake);
        }
    }

    /// What a server has to list for a certificate, for every kind of signature.
    #[test]
    fn a_certificate_needs_the_scheme_of_the_key_that_signed_it() {
        use crate::x509::SignatureAlgorithmIdentifier as Algorithm;
        use straumr_crypto::algorithm_oid;
        use straumr_crypto::keys::PssParams;
        let rsa = AnyPublicKey::Rsa(rsa_key_of(2048));
        let pss = AnyPublicKey::RsaPss(rsa_key_of(2048), PssRestriction::Unrestricted);
        let names = |algorithm: &Algorithm, issuer: Option<&AnyPublicKey>| {
            let names = tls12_names(algorithm, issuer);
            names.map(|names| names.iter().map(|s| s.0).collect::<Vec<_>>())
        };
        let by_oid = |oid: Oid<'_>| names(&Algorithm::from_oid(oid), None);
        assert_eq!(by_oid(algorithm_oid::SHA1_WITH_RSA).unwrap(), [0x0201]);
        assert_eq!(by_oid(algorithm_oid::SHA256_WITH_RSA).unwrap(), [0x0401]);
        assert_eq!(by_oid(algorithm_oid::ECDSA_WITH_SHA256).unwrap(), [0x0403]);
        assert_eq!(by_oid(algorithm_oid::ECDSA_WITH_SHA512).unwrap(), [0x0603]);
        assert_eq!(by_oid(algorithm_oid::ID_ED25519), None);
        let mut params = PssParams::for_hash(HashId::Sha256);
        let sha256 = Algorithm::rsa_pss(params);
        assert_eq!(names(&sha256, Some(&rsa)).unwrap(), [0x0804]);
        assert_eq!(names(&sha256, Some(&pss)).unwrap(), [0x0809]);
        assert_eq!(names(&sha256, None).unwrap(), [0x0804, 0x0809]);
        params.salt_len = 20;
        assert_eq!(names(&Algorithm::rsa_pss(params), Some(&rsa)), None);
    }

    #[test]
    fn modern_policy_permits_default_set() {
        let policy = SignaturePolicy::modern();
        for id in [
            AlgorithmId::Pkcs1Sha256,
            AlgorithmId::Pkcs1Sha384,
            AlgorithmId::PssRsaeSha256,
            AlgorithmId::PssRsaeSha384,
            AlgorithmId::PssRsaeSha512,
            AlgorithmId::EcdsaP256Sha256,
            AlgorithmId::EcdsaP384Sha384,
        ] {
            let algo = find_by_id(id);
            assert!(
                policy.permits_some(Use::Handshake, algo.id()),
                "modern() should permit {id}"
            );
        }
    }

    /// Everything that is permitted where both ends are ours, and where P-256 is taken
    /// away from the public set.
    #[test]
    fn no_signature_of_a_256_bit_curve_is_left() {
        let permitted = |policy: &SignaturePolicy, usage| -> Vec<&str> {
            let ids = ALGORITHMS.iter().map(|algo| algo.id());
            ids.filter(|&id| operations(&id) == [id] && policy.has(usage, id))
                .map(AlgorithmId::as_str)
                .collect()
        };
        let private = SignaturePolicy::private();
        assert_eq!(
            permitted(&private, Use::Handshake),
            ["ecdsa-secp384r1-sha384"]
        );
        assert_eq!(
            permitted(&private, Use::Chain),
            [
                "ecdsa-secp384r1-sha384",
                "ecdsa-secp384r1-sha256",
                "ecdsa-secp384r1-sha512"
            ]
        );
        assert_eq!(private.clone().without_curve(CurveId::P256), private);
        let modern = SignaturePolicy::modern();
        let without = modern.clone().without_curve(CurveId::P256);
        for usage in [Use::Handshake, Use::Chain] {
            let mut expected = permitted(&modern, usage);
            expected.retain(|name| !name.contains("secp256r1"));
            assert_eq!(permitted(&without, usage), expected);
            assert!(modern.permits_curve(usage, CurveId::P256));
            assert!(!without.permits_curve(usage, CurveId::P256));
            assert!(without.permits_curve(usage, CurveId::P384));
        }
        // Another curve, and one that is permitted in one use alone.
        assert_eq!(
            private.without_curve(CurveId::P384),
            SignaturePolicy::empty()
        );
        assert!(modern.permits_curve(Use::Chain, CurveId::P521));
        assert!(!modern.permits_curve(Use::Handshake, CurveId::P521));
        let without = modern.without_curve(CurveId::P521);
        assert!(!without.permits_curve(Use::Chain, CurveId::P521));
        assert!(without.permits_curve(Use::Chain, CurveId::P256));
    }

    #[test]
    fn policy_equality_is_set_equality_including_key_floors() {
        let modern = SignaturePolicy::modern();
        let a = SignaturePolicy::empty()
            .permit(AlgorithmId::Pkcs1Sha384)
            .permit(AlgorithmId::EcdsaP384Sha384);
        let b = SignaturePolicy::empty()
            .permit(AlgorithmId::EcdsaP384Sha384)
            .permit(AlgorithmId::Pkcs1Sha384)
            .permit(AlgorithmId::EcdsaP384Sha384);
        assert_eq!(a, b);
        assert!(
            modern
                .clone()
                .permit(AlgorithmId::EcdsaP384Sha384)
                .has_public_chains()
        );
        // It is permitted on certificates already, and a handshake is another matter.
        assert!(
            modern
                .clone()
                .permit(AlgorithmId::Pkcs1Sha512)
                .has_public_chains()
        );
        assert!(!modern.clone().with_min_rsa_bits(4096).has_public_chains());
        assert!(!modern.permit(AlgorithmId::Pkcs1Sha1).has_public_chains());
    }

    #[test]
    fn sha512_pkcs1_handshake_verification_requires_explicit_opt_in() {
        let algo = find_by_id(AlgorithmId::Pkcs1Sha512);
        let key = AnyPublicKey::Rsa(rsa_key_of(2048));
        for (policy, handshake) in [
            (SignaturePolicy::modern(), false),
            (SignaturePolicy::empty().permit(algo.id()), true),
            (SignaturePolicy::modern().permit(algo.id()), true),
        ] {
            assert_eq!(policy.permits(Use::Handshake, algo, &key), handshake);
            assert!(policy.permits(Use::Chain, algo, &key));
        }
        assert!(!SignaturePolicy::empty().permits(Use::Chain, algo, &key));
    }

    #[test]
    fn empty_policy_permits_nothing_until_opt_in() {
        let algo = find_by_id(AlgorithmId::EcdsaP384Sha384);
        let policy = SignaturePolicy::empty();
        assert!(!policy.permits_some(Use::Handshake, algo.id()));
        let policy = policy.permit(AlgorithmId::EcdsaP384Sha384);
        assert!(policy.permits_some(Use::Handshake, algo.id()));
    }

    #[test]
    fn try_permit_rejects_unknown_id() {
        let algo = find_by_id(AlgorithmId::EcdsaP384Sha384);
        assert!("ecdsa-secp384r1-typo".parse::<AlgorithmId>().is_err());
        assert!(matches!(
            SignaturePolicy::empty().try_permit("ecdsa-secp384r1-typo"),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            SignaturePolicy::empty().try_permit(""),
            Err(Error::UnsupportedAlgorithm)
        ));
        // No algorithm here is Ed25519.
        assert!(matches!(
            SignaturePolicy::empty().try_permit("ed25519"),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(find_by_oid(straumr_crypto::algorithm_oid::ID_ED25519).is_none());
        let policy = SignaturePolicy::empty()
            .try_permit("ecdsa-secp384r1-sha384")
            .unwrap()
            .try_permit("ecdsa-secp384r1-sha384")
            .unwrap();
        assert!(policy.permits_some(Use::Handshake, algo.id()));
    }

    /// Every `x509::CertSigner` variant issues a self-signed certificate
    /// whose `signatureAlgorithm` OID resolves to a registry entry that
    /// verifies the certificate under its own subject key (for
    /// `id-RSASSA-PSS`, the entry the signature's parameters select), and
    /// the default `modern()` policy's verdict on that entry is the
    /// documented one for each built-in signer.
    #[test]
    fn every_cert_signer_verifies_through_registry_and_policy() {
        use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        use straumr_crypto::rsa::BoxedRsaPrivateKey;

        let mut rng = crate::test_util::drbg(b"registry-all-signers", b"nonce");
        let name = DistinguishedName::common_name("registry.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let policy = SignaturePolicy::modern();

        let rsa = crate::test_util::rsa_test_key_a();
        let rsa = BoxedRsaPrivateKey::from_pkcs1_der(&rsa.to_pkcs1_der()).unwrap();
        let ec: alloc::vec::Vec<BoxedEcdsaPrivateKey> =
            [CurveId::P256, CurveId::P384, CurveId::P521]
                .into_iter()
                .map(|c| BoxedEcdsaPrivateKey::try_generate(c, &mut rng).unwrap())
                .collect();

        // (signer, registry id the signature AlgorithmIdentifier must resolve
        // to under the subject key, permitted by modern()).
        let cases: alloc::vec::Vec<(CertSigner<'_>, AlgorithmId, bool)> = alloc::vec![
            (CertSigner::Rsa(&rsa), AlgorithmId::Pkcs1Sha256, true),
            (
                CertSigner::RsaPss(&rsa, straumr_crypto::hash::HashId::Sha256),
                AlgorithmId::PssPssSha256,
                true
            ),
            (
                CertSigner::RsaPss(&rsa, straumr_crypto::hash::HashId::Sha384),
                AlgorithmId::PssPssSha384,
                true
            ),
            (
                CertSigner::RsaPss(&rsa, straumr_crypto::hash::HashId::Sha512),
                AlgorithmId::PssPssSha512,
                true
            ),
            (
                CertSigner::Ecdsa(&ec[0]),
                AlgorithmId::EcdsaSha256AnyCurve,
                true
            ),
            (
                CertSigner::Ecdsa(&ec[1]),
                AlgorithmId::EcdsaSha384AnyCurve,
                true
            ),
            (
                CertSigner::Ecdsa(&ec[2]),
                AlgorithmId::EcdsaSha512AnyCurve,
                true
            ),
        ];

        for (signer, id, permitted) in &cases {
            let cert =
                Certificate::self_signed_general(signer, &name, &validity, 1, false, &[]).unwrap();
            let subject = cert.subject_public_key().unwrap();
            // The subject key the certificate carries is the signer's key.
            assert_eq!(
                subject.to_spki_der(),
                signer.public_key().to_spki_der(),
                "{id}"
            );
            cert.verify_signature_with(&subject)
                .unwrap_or_else(|e| panic!("{id}: {e:?}"));
            let alg = cert.signature_algorithm().unwrap();
            let algo = resolve(&subject, &alg)
                .unwrap_or_else(|| panic!("{id}: signature algorithm not in registry"));
            assert_eq!(algo.id(), *id);
            // Every OID but `id-RSASSA-PSS` (whose digest lives in the
            // parameters) also resolves by bare OID lookup.
            if alg.oid() != straumr_crypto::algorithm_oid::ID_RSASSA_PSS {
                assert_eq!(find_by_oid(alg.oid()).unwrap().id(), *id);
            } else {
                assert!(find_by_oid(alg.oid()).is_none());
            }
            assert_eq!(
                policy.permits(Use::Chain, algo, &subject),
                *permitted,
                "modern() verdict for {id}"
            );
            // Tampering with the TBS breaks verification through the same path.
            let mut der = cert.to_der().to_vec();
            let flip = der.len() / 2;
            der[flip] ^= 0x01;
            if let Ok(bad) = Certificate::from_der(der) {
                assert!(bad.verify_signature_with(&subject).is_err(), "{id}");
            }
        }
    }

    /// An RSA public key with a `bits`-bit modulus `2^(bits-1) + 1` and
    /// `e = 65537`, built under bounds wide enough for every size tested.
    /// Admission reads only the modulus width, so the value need not be a
    /// real RSA modulus.
    fn rsa_key_of(bits: usize) -> straumr_crypto::rsa::BoxedRsaPublicKey {
        let mut n = alloc::vec![0u8; bits.div_ceil(8)];
        n[0] = 1 << ((bits - 1) % 8);
        *n.last_mut().unwrap() |= 1;
        let wide = straumr_crypto::rsa::RsaPolicy {
            min_bits: 16,
            max_bits: 20_000,
            ..straumr_crypto::rsa::RsaPolicy::DEFAULT
        };
        straumr_crypto::rsa::BoxedRsaPublicKey::try_new_with_policy(
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&n),
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&[1, 0, 1]),
            &wide,
        )
        .unwrap()
    }

    #[test]
    fn rsa_contract_signature_capacity() {
        use AlgorithmId as Id;
        // The smallest bit length that leaves enough encoded octets.
        for (id, usage, minimum) in [
            (Id::Pkcs1Sha256, Use::Handshake, 489),
            (Id::PssRsaeSha256, Use::Handshake, 522),
            (Id::PssPssSha512, Use::Handshake, 1034),
            (Id::PssRsaeSha256, Use::Chain, 266),
            (Id::PssShake128, Use::Chain, 522),
            (Id::PssShake256, Use::Chain, 1034),
        ] {
            let policy = SignaturePolicy::empty().permit(id).with_min_rsa_bits(0);
            for bits in [minimum - 1, minimum] {
                let key = if id == Id::PssPssSha512 {
                    AnyPublicKey::RsaPss(rsa_key_of(bits), PssRestriction::Unrestricted)
                } else {
                    AnyPublicKey::Rsa(rsa_key_of(bits))
                };
                let fits = bits == minimum;
                assert_eq!(
                    policy.permits(usage, find_by_id(id), &key),
                    fits,
                    "{id} {bits}"
                );
                assert_eq!(policy.admit_key(usage, &key).is_ok(), fits, "{id} {bits}");
            }
        }
    }

    /// `admit_key` is the one key-size answer: RSA within
    /// [`min_rsa_bits`, `MAX_RSA_BITS`] in both forms, never below the
    /// structural parse floor even when `min_rsa_bits` is lower, and
    /// `key_from_spki` agrees with it on every key it can parse.
    #[test]
    fn admit_key_owns_the_rsa_size_range() {
        use straumr_crypto::keys::PssRestriction;
        let modern = SignaturePolicy::modern();
        let lowered = SignaturePolicy::modern().with_min_rsa_bits(0);
        let ceiling = SignaturePolicy::MAX_RSA_BITS as usize;
        for (bits, by_modern, by_lowered) in [
            (100, false, false),
            (255, false, false),
            // Nothing that is signed fits into it.
            (256, false, false),
            (512, false, true),
            (1024, false, true),
            (2047, false, true),
            (2048, true, true),
            (ceiling, true, true),
            (ceiling + 1, false, false),
            (16384, false, false),
        ] {
            let k = rsa_key_of(bits);
            for key in [
                AnyPublicKey::Rsa(k.clone()),
                AnyPublicKey::RsaPss(k, PssRestriction::Unrestricted),
            ] {
                assert_eq!(
                    modern.admit_key(Use::Chain, &key).is_ok(),
                    by_modern,
                    "{bits}"
                );
                assert_eq!(
                    lowered.admit_key(Use::Chain, &key).is_ok(),
                    by_lowered,
                    "{bits}"
                );
                if (256..=16384).contains(&bits) {
                    let spki = key.to_spki_der();
                    assert_eq!(
                        modern.key_from_spki(Use::Chain, &spki).is_ok(),
                        by_modern,
                        "{bits}"
                    );
                    assert_eq!(
                        lowered.key_from_spki(Use::Chain, &spki).is_ok(),
                        by_lowered,
                        "{bits}"
                    );
                }
            }
        }
        let algo = find_by_id(AlgorithmId::Pkcs1Sha256);
        let key = AnyPublicKey::Rsa(rsa_key_of(2048));
        assert!(modern.permits(Use::Handshake, algo, &key));
        assert!(
            !modern
                .clone()
                .with_min_rsa_bits(4096)
                .permits(Use::Handshake, algo, &key)
        );
        // A key the whitelist does not name is refused whatever its size.
        assert!(!SignaturePolicy::empty().permits(Use::Handshake, algo, &key));
    }

    /// Keys no entry verifies under are not admitted, and the chain-only
    /// PKCS#1 SHA-512 allowance needs an admitted `rsaEncryption` key.
    #[test]
    fn admit_key_refuses_other_key_types_and_sha512_needs_plain_rsa() {
        use straumr_crypto::keys::PssRestriction;
        let policy = SignaturePolicy::modern();
        let x25519 = AnyPublicKey::X25519(straumr_crypto::ec::X25519PublicKey::from_bytes([9; 32]));
        assert_eq!(
            policy.admit_key(Use::Chain, &x25519),
            Err(Error::DisallowedKey)
        );
        // An Ed25519 SubjectPublicKeyInfo names no key this crate has.
        let ed25519 = straumr_crypto::der::encode_sequence(
            &[
                straumr_crypto::der::encode_sequence(&straumr_crypto::der::encode_oid(
                    straumr_crypto::algorithm_oid::ID_ED25519,
                )),
                straumr_crypto::der::encode_bit_string(&[9; 32]),
            ]
            .concat(),
        );
        assert_eq!(
            policy.key_from_spki(Use::Chain, &ed25519).err(),
            Some(Error::UnsupportedAlgorithm)
        );

        let sha512 = find_by_id(AlgorithmId::Pkcs1Sha512);
        let k = rsa_key_of(2048);
        assert!(!policy.permits(Use::Handshake, sha512, &AnyPublicKey::Rsa(k.clone())));
        assert!(policy.permits(Use::Chain, sha512, &AnyPublicKey::Rsa(k.clone())));
        assert!(!policy.permits(
            Use::Chain,
            sha512,
            &AnyPublicKey::RsaPss(k, PssRestriction::Unrestricted)
        ));
        assert!(!policy.permits(Use::Chain, sha512, &AnyPublicKey::Rsa(rsa_key_of(1024))));
        let ec = AnyPublicKey::Ecdsa(crate::test_util::p384_key(b"registry").public_key());
        assert!(!policy.permits(Use::Chain, sha512, &ec));
    }
}
