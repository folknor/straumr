//! A registry of digital-signature algorithms, and a whitelist policy
//! controlling which algorithms a verifier accepts.
//!
//! [`AlgorithmId`] is a closed list of names with a stable spelling (e.g.
//! `ecdsa-secp256r1-sha256`), by which a policy permits them. What a name stands for is
//! written once, beside it, and everything else follows from that: the OID, the TLS scheme,
//! the keys that fit and how a signature is verified. A verification works on an
//! already-parsed [`AnyPublicKey`] and never parses SPKI.
//!
//! The identifier of an X.509 signature does not always name an algorithm by itself.
//! [`resolve()`] finds it for the identifier and the key, and [`verify`] verifies with it.
//!
//! What a TLS `SignatureScheme` stands for depends on the version, and is answered in
//! one place, [`find_by_tls_scheme`], for what is offered and what is checked alike.
//!
//! # Whitelist policy
//!
//! `SignaturePolicy` enforces a strict **whitelist**:
//! that an algorithm is in [`AlgorithmId::ALL`] does NOT permit it; the caller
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

// A new kind of algorithm has to get an answer everywhere here.
#![deny(clippy::wildcard_enum_match_arm)]

mod algorithm;
mod ec;
mod mldsa;
mod resolve;
mod rsa;
mod scheme;
pub use algorithm::{AlgorithmId, UnknownAlgorithm};
pub(crate) use algorithm::{Kind, Operation, RsaForm, ecdsa_oid, operation, operations, pkcs1_oid};
pub use resolve::{resolve, verify};
pub use scheme::find_by_tls_scheme;
pub(crate) use scheme::{SCHEMES, ecdsa_scheme, mldsa_scheme, tls12_names};

pub use crate::tls::codec::SignatureScheme;
use crate::x509::Error;
use straumr_crypto::der::Oid;
use straumr_crypto::ec::CurveId;
use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
use straumr_crypto::rsa::RsaPublicKey;
use straumr_crypto::with_digest;

use crate::x509::limits::DEFAULT_MIN_RSA_BITS;

/// Looks up an algorithm by the OID of an X.509 `AlgorithmIdentifier`.
pub fn find_by_oid(oid: Oid<'_>) -> Option<AlgorithmId> {
    let mut all = AlgorithmId::ALL.iter().copied();
    all.find(|id| id.x509_oid() == Some(oid))
}

/// Whether the modulus has room for a signature of this kind, in the shortest form
/// that is possible with a salt of at least `min_salt` octets. TLS and the SHAKE
/// profiles require a digest-length salt. Parameterized X.509 PSS can use the shortest
/// salt the issuer allows. Its exact length is checked during verification. No modulus has
/// room for a signature that is not RSA's.
pub(crate) fn rsa_fits(
    usage: Use,
    operation: Operation,
    key: &RsaPublicKey,
    min_salt: u32,
) -> bool {
    use straumr_crypto::hash::{Sha1, Shake128, Shake256};
    use straumr_crypto::rsa::{Mgf1Scheme, PssHasher, PssSalt, PssSpec, ShakeScheme};

    fn pss<S: PssHasher>(key: &RsaPublicKey, salt: PssSalt, min_salt: usize) -> bool {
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
    match operation {
        Operation::Pkcs1Sha1 => key.fits_pkcs1v15::<Sha1>(),
        Operation::Pkcs1(hash) => with_digest!(hash, D => key.fits_pkcs1v15::<D>()),
        Operation::Pss(_, hash) => {
            with_digest!(hash, D => pss::<Mgf1Scheme<D>>(key, salt, min_salt))
        }
        Operation::PssShake128 => pss::<ShakeScheme<Shake128>>(key, PssSalt::Digest, min_salt),
        Operation::PssShake256 => pss::<ShakeScheme<Shake256>>(key, PssSalt::Digest, min_salt),
        Operation::Ecdsa(..) | Operation::MlDsa(_) => false,
    }
}

fn has_room(usage: Use, operation: Operation, key: &AnyPublicKey) -> bool {
    match key {
        AnyPublicKey::Rsa(k) | AnyPublicKey::RsaPss(k, PssRestriction::Unrestricted) => {
            rsa_fits(usage, operation, k, 0)
        }
        AnyPublicKey::RsaPss(k, PssRestriction::Restricted(params)) => {
            rsa_fits(usage, operation, k, params.salt_len)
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
    /// Assess a link already verified by the platform. No local operation
    /// follows to reject a namesake of the wrong key type. For PSS-only
    /// keys require explicit parameters as evidence of the platform's
    /// choice, even for unrestricted keys and fixed SHAKE identifiers.
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(crate) fn check_verified_link(
        &self,
        key: &AnyPublicKey,
        algorithm: &crate::x509::SignatureAlgorithmIdentifier<'_>,
    ) -> Result<(), SignatureRefusal> {
        let unsupported = SignatureRefusal::UnsupportedAlgorithm;
        let entry = resolve(key, algorithm).ok_or(unsupported)?;
        if matches!(key, AnyPublicKey::RsaPss(..)) && algorithm.pss_params().is_none() {
            return Err(unsupported);
        }
        let op = operation(Use::Chain, entry, key).ok_or(unsupported)?;
        self.check(Use::Chain, op, key)
    }

    /// Resolve the signature with the actual issuer key (including PSS
    /// restrictions) before consulting the certificate-path policy.
    pub(crate) fn check_chain_signature(
        &self,
        key: &AnyPublicKey,
        algorithm: &crate::x509::SignatureAlgorithmIdentifier<'_>,
    ) -> Result<(), SignatureRefusal> {
        let algo = resolve(key, algorithm).ok_or(SignatureRefusal::UnsupportedAlgorithm)?;
        match operation(Use::Chain, algo, key) {
            // Whether the key is at fault, or this signature of a good one.
            Some(operation) => match self.check(Use::Chain, operation, key) {
                Err(SignatureRefusal::DisallowedAlgorithm)
                    if self.permits_some(Use::Chain, algo)
                        && self.admit_key(Use::Chain, key).is_err() =>
                {
                    Err(SignatureRefusal::DisallowedKey)
                }
                verdict => verdict,
            },
            // A namesake of the issuer with a key of another kind. That the
            // signature is not by it is for the verification to say, which
            // refuses the pair.
            None if !self.permits_some(Use::Chain, algo) => {
                Err(SignatureRefusal::DisallowedAlgorithm)
            }
            None => self
                .admit_key(Use::Chain, key)
                .map_err(|_| SignatureRefusal::DisallowedKey),
        }
    }

    /// Whether an [`Operation`] with `key` is permitted, the algorithm before the
    /// key.
    pub(crate) fn check(
        &self,
        usage: Use,
        operation: Operation,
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
    use super::{AlgorithmId, AnyPublicKey, CurveId, DEFAULT_MIN_RSA_BITS, Error, Operation};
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
    /// accepts. That an algorithm is in [`AlgorithmId::ALL`] does NOT
    /// permit it; the caller must explicitly add it here with
    /// [`Self::permit`].
    ///
    /// See [`SignaturePolicy::modern`] for the default permissions and key
    /// sizes. X.509 ECDSA signatures select the hash independently of the
    /// curve. TLS 1.3 `CertificateVerify` requires matched curve/hash pairs.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SignaturePolicy {
        // Sorted by name and use for binary search. ECDSA with any curve is here as its
        // pairs, so that whoever permits the same has the same policy.
        permitted: Vec<(Operation, Use)>,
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
            use AlgorithmId as Id;
            let mut policy = Self::empty();
            for id in [
                Id::Pkcs1Sha256,
                Id::Pkcs1Sha384,
                Id::PssRsaeSha256,
                Id::PssRsaeSha384,
                Id::PssRsaeSha512,
                Id::PssPssSha256,
                Id::PssPssSha384,
                Id::PssPssSha512,
                Id::EcdsaP256Sha256,
                Id::EcdsaP256Sha384,
                Id::EcdsaP384Sha256,
                Id::EcdsaP384Sha384,
            ] {
                policy = policy.permit(id);
            }
            for id in [
                Id::Pkcs1Sha512,
                Id::EcdsaSha256AnyCurve,
                Id::EcdsaSha384AnyCurve,
                Id::EcdsaSha512AnyCurve,
            ] {
                policy.insert(id, Use::Chain);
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
                .retain(|(operation, _)| operation.curve() != Some(banned));
            self
        }

        /// Whether a key on `curve` can make a signature that is permitted here.
        pub(crate) fn permits_curve(&self, usage: Use, curve: CurveId) -> bool {
            let mut permitted = self.permitted.iter();
            permitted.any(|(operation, with)| *with == usage && operation.curve() == Some(curve))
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
            for operation in super::operations(id) {
                if usage == Use::Handshake && !operation.in_handshake() {
                    continue;
                }
                if let Err(index) = self.position(usage, operation) {
                    self.permitted.insert(index, (operation, usage));
                }
            }
        }

        /// Where this is among `permitted`, or where it would be.
        fn position(&self, usage: Use, operation: Operation) -> Result<usize, usize> {
            let at = |&(operation, usage): &(Operation, Use)| (operation.id(), usage);
            self.permitted
                .binary_search_by_key(&at(&(operation, usage)), at)
        }

        pub(super) fn contains(&self, usage: Use, operation: Operation) -> bool {
            self.position(usage, operation).is_ok()
        }

        /// Whether a signature of this algorithm can be acceptable with some key.
        pub(crate) fn permits_some(&self, usage: Use, id: AlgorithmId) -> bool {
            super::operations(id).any(|operation| self.has(usage, operation))
        }

        /// Profile membership before any key size floor is applied.
        pub(crate) fn has_rsa(&self) -> bool {
            self.permitted.iter().any(|(op, _)| op.is_rsa())
        }

        /// Whether this very [`Operation`] is permitted with
        /// some key.
        pub(crate) fn has(&self, usage: Use, operation: Operation) -> bool {
            let possible = !operation.is_rsa() || !self.rsa_sizes().is_empty();
            possible && self.contains(usage, operation)
        }

        fn rsa_sizes(&self) -> core::ops::RangeInclusive<u32> {
            let floor = u32::try_from(RsaPolicy::LEGACY.min_bits).unwrap_or(u32::MAX);
            floor.max(self.min_rsa_bits)..=Self::MAX_RSA_BITS
        }

        /// Permit this algorithm for chains and, if a supported TLS version has a
        /// handshake scheme for it, for handshakes. ECDSA with any curve permits
        /// its hash with each of them, as the pairs do together.
        pub fn permit(mut self, id: AlgorithmId) -> Self {
            self.insert(id, Use::Handshake);
            self.insert(id, Use::Chain);
            self
        }

        /// Parse a configuration name, rejecting unknown algorithms.
        pub fn try_permit(self, id: &str) -> Result<Self, super::UnknownAlgorithm> {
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
            let bits = crate::x509::limits::MAX_RSA_BITS;
            // No key is generated that no policy would admit.
            assert!(RsaPolicy::GENERATION.max_bits == bits as usize);
            bits
        };

        /// Whether a signature of this algorithm by this key is acceptable for this
        /// use. A key that makes no such signatures never is. ECDSA with any curve
        /// is judged as the pair that the key makes of it.
        pub fn permits(&self, usage: Use, id: AlgorithmId, key: &AnyPublicKey) -> bool {
            super::operation(usage, id, key)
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
            let signs = self.permitted.iter().any(|&(operation, permitted)| {
                permitted == usage
                    && operation.fits(usage, key)
                    && super::has_room(usage, operation, key)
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
            let chains = |policy: &Self| -> Vec<Operation> {
                let chain = policy
                    .permitted
                    .iter()
                    .filter(|(_, with)| *with == Use::Chain);
                chain.map(|(operation, _)| *operation).collect()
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
    use crate::tls::ProtocolVersion;
    use alloc::vec::Vec;
    use straumr_crypto::hash::HashId;

    /// The lookup takes the first algorithm that has an OID, so a second one with
    /// the same would never be found. For the schemes that is checked when they are compiled.
    #[test]
    fn an_oid_names_one_algorithm() {
        let mut oids: Vec<Oid<'_>> = Vec::new();
        for &id in AlgorithmId::ALL {
            if let Some(oid) = id.x509_oid() {
                assert!(!oids.contains(&oid), "{id}: duplicate OID {oid:?}");
                oids.push(oid);
                assert_eq!(find_by_oid(oid), Some(id));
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
        assert_eq!(algo, AlgorithmId::EcdsaSha256AnyCurve);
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
                let scheme = SignatureScheme::numbered(code);
                let found = find_by_tls_scheme(version, usage, scheme);
                let known = expected.iter().find(|(c, _)| *c == code).map(|(_, id)| *id);
                assert_eq!(found, known, "{version:?} {code:#x}");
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
            let key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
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
                assert_eq!(one.permits(usage, id, key), by_one, "{id}");
                assert_eq!(any.permits(usage, id, key), by_any, "{id}");
            }
        }
        // A key of another kind makes no such signature.
        let rsa = AnyPublicKey::Rsa(rsa_key_of(2048));
        assert!(!any.permits(Use::Chain, Id::EcdsaSha256AnyCurve, &rsa));
    }

    /// The parameters that a PSS key demands can rule out the ones a TLS scheme
    /// has, and a certificate can still use them.
    #[test]
    fn a_pss_key_with_other_parameters_signs_certificates_only() {
        use straumr_crypto::keys::{PssParams, PssRestriction};
        let mut params = PssParams::for_hash(HashId::Sha256);
        params.salt_len = 48;
        let demanding = AnyPublicKey::RsaPss(rsa_key_of(2048), PssRestriction::Restricted(params));
        let (policy, algo) = (SignaturePolicy::modern(), AlgorithmId::PssPssSha256);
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
                sha256.permits(Use::Chain, AlgorithmId::PssPssSha256, &key),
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
            names.map(|names| names.iter().map(|s| s.codepoint()).collect::<Vec<_>>())
        };
        let by_oid = |oid: Oid<'_>| names(&Algorithm::from_oid(oid).unwrap(), None);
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
        assert_eq!(
            SignaturePolicy::modern().min_rsa_bits,
            crate::x509::limits::DEFAULT_MIN_RSA_BITS
        );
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
            let algo = id;
            assert!(
                policy.permits_some(Use::Handshake, algo),
                "modern() should permit {id}"
            );
        }
    }

    /// Everything that is permitted where both ends are ours, and where P-256 is taken
    /// away from the public set.
    #[test]
    fn no_signature_of_a_256_bit_curve_is_left() {
        let permitted = |policy: &SignaturePolicy, usage| -> Vec<&str> {
            let all = AlgorithmId::ALL.iter().filter_map(|id| id.kind().one());
            all.filter(|&operation| policy.has(usage, operation))
                .map(|operation| operation.id().as_str())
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
        let algo = AlgorithmId::Pkcs1Sha512;
        let key = AnyPublicKey::Rsa(rsa_key_of(2048));
        for (policy, handshake) in [
            (SignaturePolicy::modern(), false),
            (SignaturePolicy::empty().permit(algo), true),
            (SignaturePolicy::modern().permit(algo), true),
        ] {
            assert_eq!(policy.permits(Use::Handshake, algo, &key), handshake);
            assert!(policy.permits(Use::Chain, algo, &key));
        }
        assert!(!SignaturePolicy::empty().permits(Use::Chain, algo, &key));
    }

    #[test]
    fn empty_policy_permits_nothing_until_opt_in() {
        let algo = AlgorithmId::EcdsaP384Sha384;
        let policy = SignaturePolicy::empty();
        assert!(!policy.permits_some(Use::Handshake, algo));
        let policy = policy.permit(AlgorithmId::EcdsaP384Sha384);
        assert!(policy.permits_some(Use::Handshake, algo));
    }

    #[test]
    fn try_permit_rejects_unknown_id() {
        let message = alloc::format!("{}", "marker-invalid".parse::<AlgorithmId>().unwrap_err());
        assert!(!message.contains("marker-invalid"));
        for &id in AlgorithmId::ALL {
            assert_eq!(id.as_str().parse(), Ok(id));
            assert!(message.contains(id.as_str()));
        }
        let algo = AlgorithmId::EcdsaP384Sha384;
        assert!("ecdsa-secp384r1-typo".parse::<AlgorithmId>().is_err());
        assert!(matches!(
            SignaturePolicy::empty().try_permit("ecdsa-secp384r1-typo"),
            Err(UnknownAlgorithm)
        ));
        assert!(matches!(
            SignaturePolicy::empty().try_permit(""),
            Err(UnknownAlgorithm)
        ));
        // No algorithm here is Ed25519.
        assert!(matches!(
            SignaturePolicy::empty().try_permit("ed25519"),
            Err(UnknownAlgorithm)
        ));
        assert!(find_by_oid(straumr_crypto::algorithm_oid::ID_ED25519).is_none());
        let policy = SignaturePolicy::empty()
            .try_permit("ecdsa-secp384r1-sha384")
            .unwrap()
            .try_permit("ecdsa-secp384r1-sha384")
            .unwrap();
        assert!(policy.permits_some(Use::Handshake, algo));
    }

    /// Every `x509::CertSigner` variant issues a self-signed certificate
    /// whose `signatureAlgorithm` OID resolves to a registry entry that
    /// verifies the certificate under its own subject key (for
    /// `id-RSASSA-PSS`, the entry the signature's parameters select), and
    /// the default `modern()` policy's verdict on that entry is the
    /// documented one for each built-in signer.
    #[test]
    fn every_cert_signer_verifies_through_registry_and_policy() {
        use crate::x509::{CertSigner, Certificate, DistinguishedName};
        use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

        let mut rng = crate::test_util::drbg(b"registry-all-signers", b"nonce");
        let name = DistinguishedName::common_name("registry.example");
        let validity = crate::test_dates::validity();
        let policy = SignaturePolicy::modern();

        let rsa = crate::test_util::rsa_test_key_a();
        let ec: alloc::vec::Vec<EcdsaPrivateKey> = [CurveId::P256, CurveId::P384, CurveId::P521]
            .into_iter()
            .map(|c| EcdsaPrivateKey::try_generate(c, &mut rng).unwrap())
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
            let cert = Certificate::self_signed_general(
                signer,
                &name,
                &validity,
                1,
                crate::x509::DeclaredRole::EndEntity,
                &[],
            )
            .unwrap();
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
            assert_eq!(algo, *id);
            // Every OID but `id-RSASSA-PSS` (whose digest lives in the
            // parameters) also resolves by bare OID lookup.
            if alg.oid() != straumr_crypto::algorithm_oid::ID_RSASSA_PSS {
                assert_eq!(find_by_oid(alg.oid()).unwrap(), *id);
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
    fn rsa_key_of(bits: usize) -> straumr_crypto::rsa::RsaPublicKey {
        let mut n = alloc::vec![0u8; bits.div_ceil(8)];
        n[0] = 1 << ((bits - 1) % 8);
        *n.last_mut().unwrap() |= 1;
        let wide = straumr_crypto::rsa::RsaPolicy {
            min_bits: 16,
            max_bits: 20_000,
            ..straumr_crypto::rsa::RsaPolicy::DEFAULT
        };
        straumr_crypto::rsa::RsaPublicKey::try_new_with_policy(
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&n),
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&[1, 0, 1]),
            &wide,
        )
        .unwrap()
    }

    #[test]
    fn chain_only_algorithms_cannot_admit_a_handshake_key() {
        use AlgorithmId as Id;
        let key = AnyPublicKey::Rsa(rsa_key_of(2048));
        let spki = key.to_spki_der();
        for id in [Id::Pkcs1Sha1, Id::PssShake128, Id::PssShake256] {
            let policy = SignaturePolicy::empty().permit(id);
            assert!(policy.permits(Use::Chain, id, &key));
            policy.key_from_spki(Use::Chain, &spki).unwrap();
            assert!(!policy.permits_some(Use::Handshake, id));
            assert!(!policy.permits(Use::Handshake, id, &key));
            assert_eq!(
                policy.key_from_spki(Use::Handshake, &spki).err(),
                Some(Error::DisallowedKey)
            );
        }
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
                assert_eq!(policy.permits(usage, id, &key), fits, "{id} {bits}");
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
        let algo = AlgorithmId::Pkcs1Sha256;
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

        let sha512 = AlgorithmId::Pkcs1Sha512;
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
