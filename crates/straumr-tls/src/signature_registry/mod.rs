//! A registry of digital-signature algorithms, and a whitelist policy
//! controlling which algorithms a verifier accepts.
//!
//! `straumr-tls`'s X.509 chain validation and TLS 1.3 `CertificateVerify` paths
//! used to each carry a hand-rolled `match` on the algorithm identifier (an
//! OID for X.509, a `SignatureScheme` code point for TLS). The two switches
//! duplicated dispatch logic and only handled the subset they were wired for.
//!
//! This module replaces both with a single static table - `ALGORITHMS` - of
//! `SignatureAlgorithm` trait objects. Each entry knows
//!   * a stable string id (e.g. `"ecdsa-secp256r1-sha256"`) for policy
//!     whitelisting,
//!   * the X.509 `AlgorithmIdentifier` OIDs it matches (a single algorithm
//!     may match several),
//!   * the TLS 1.3 `SignatureScheme` code points it implements (often empty),
//!   * a `verify(key, message, signature)` method over an already-parsed
//!     [`AnyPublicKey`](crate::x509::AnyPublicKey). The SPKI is walked once,
//!     by [`crate::x509::AnyPublicKey`], and never by an entry.
//!
//! The slice is small (≈10-20 entries) and linear scans cost a few nanoseconds
//! - dwarfed by the actual asymmetric verification. There is no `HashMap`, no
//!   `OnceLock`, no init order: the registry is `&'static`.
//!
//! # Whitelist policy
//!
//! `SignaturePolicy` enforces a strict **whitelist**:
//! adding an algorithm to `ALGORITHMS` does NOT auto-permit it; the caller
//! has to add the id explicitly. The shipped default
//! `SignaturePolicy::modern` permits the modern IANA-blessed set -
//! RSA-PSS, RSA PKCS#1, ECDSA and Ed25519, with default floors of
//! 2048 bits for RSA and 256 bits for the ECDSA group order. X.509 signature
//! OIDs select the ECDSA hash independently of the curve. TLS 1.3
//! `CertificateVerify` schemes bind a curve and hash together.
//!
//! # Key admission
//!
//! Which keys are acceptable at all has one owner:
//! [`SignaturePolicy::admit_key`]. A key is parsed under the structural
//! bounds of [`RsaPolicy::LEGACY`](crate::rsa::RsaPolicy::LEGACY) (sanity
//! only: 256 to 16384 bits) by [`SignaturePolicy::key_from_spki`], and then
//! judged by the policy: RSA modulus within `min_rsa_bits` and
//! [`SignaturePolicy::MAX_RSA_BITS`], ECDSA on a named curve whose group
//! order meets `min_ec_bits`, Ed25519; nothing else.

mod ec;
mod rsa;

pub use crate::tls::codec::SignatureScheme;
use crate::x509::{AnyPublicKey, Error, SignatureParams};

pub(crate) const DEFAULT_MIN_RSA_BITS: u32 = 2048;

/// A signature algorithm straumr-tls can verify.
///
/// Implementors are zero-sized types in this module's `rsa` and `ec`
/// submodules that delegate to the primitive's `verify` method under an
/// already-parsed key.
pub trait SignatureAlgorithm: Sync + 'static {
    /// Stable identifier for whitelisting (e.g. `"ecdsa-secp256r1-sha256"`).
    fn id(&self) -> &'static str;

    /// X.509 signature `AlgorithmIdentifier` OIDs that map to this entry. A
    /// single algorithm may match multiple OIDs (legacy aliases); the slice
    /// is non-empty for any algorithm reachable from an X.509 chain.
    fn x509_oids(&self) -> &'static [&'static [u64]];

    /// TLS 1.3 `SignatureScheme` code points (RFC 8446 §4.2.3) for this
    /// entry. May be empty (e.g. the OID-keyed ECDSA entries, only used in
    /// chains).
    fn tls_schemes(&self) -> &'static [SignatureScheme];

    /// Verifies `signature` over `message` under `key`, with the entry's
    /// default parameters - for the RSA-PSS entries, the TLS 1.3 profile
    /// (MGF1 over the entry's digest, salt as long as the digest). A key of
    /// another type, an ECDSA key on another curve, or an `id-RSASSA-PSS`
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

/// All signature algorithms straumr-tls knows. Lookups are linear; the slice
/// is small so this is cheap.
pub static ALGORITHMS: &[&'static dyn SignatureAlgorithm] = &[
    // Legacy SHA-1 / RSA - opt-in only.
    &rsa::Pkcs1Sha1,
    &rsa::Pkcs1Sha256,
    &rsa::Pkcs1Sha384,
    &rsa::Pkcs1Sha512,
    &rsa::PssRsaeSha256,
    &rsa::PssRsaeSha384,
    &rsa::PssRsaeSha512,
    // RSA-PSS with a PSS-key-restricted SPKI (`id-RSASSA-PSS`), one entry
    // per SHA-2 digest. None carries an X.509 OID: `id-RSASSA-PSS` does not
    // name a digest by itself, so `AnyPublicKey::signature_algorithm` routes
    // an `id-RSASSA-PSS` signature to the entry for the digest its
    // `RSASSA-PSS-params` name.
    &rsa::PssPssSha256,
    &rsa::PssPssSha384,
    &rsa::PssPssSha512,
    // RSA-PSS with SHAKE as hash and MGF (RFC 8702), OID-keyed. Not on
    // `modern()`; explicit opt-in.
    &rsa::PssShake128,
    &rsa::PssShake256,
    // OID-keyed ECDSA entries (X.509 chain dispatch).
    &ec::EcdsaSha256AnyCurve,
    &ec::EcdsaSha384AnyCurve,
    &ec::EcdsaSha512AnyCurve,
    // Strict curve/hash-pair ECDSA entries (TLS scheme dispatch, fine-grained
    // policy whitelisting). Matched-pair entries carry an IANA TLS scheme;
    // cross-hash entries are policy-only.
    &ec::EcdsaP256Sha256,
    &ec::EcdsaP384Sha384,
    &ec::EcdsaP521Sha512,
    &ec::EcdsaP256Sha384,
    &ec::EcdsaP256Sha512,
    &ec::EcdsaP384Sha256,
    &ec::EcdsaP384Sha512,
    &ec::EcdsaP521Sha256,
    &ec::EcdsaP521Sha384,
    &ec::Ed25519,
];

/// Looks up a registry entry by X.509 `AlgorithmIdentifier` OID arcs.
pub fn find_by_oid(oid: &[u64]) -> Option<&'static dyn SignatureAlgorithm> {
    for algo in ALGORITHMS {
        for entry in algo.x509_oids() {
            if *entry == oid {
                return Some(*algo);
            }
        }
    }
    None
}

/// Looks up a registry entry by TLS 1.3 `SignatureScheme` code point.
pub fn find_by_tls_scheme(scheme: SignatureScheme) -> Option<&'static dyn SignatureAlgorithm> {
    for algo in ALGORITHMS {
        for entry in algo.tls_schemes() {
            if *entry == scheme {
                return Some(*algo);
            }
        }
    }
    None
}

/// Looks up a registry entry by its stable identifier.
pub fn find_by_id(id: &str) -> Option<&'static dyn SignatureAlgorithm> {
    for algo in ALGORITHMS {
        if algo.id() == id {
            return Some(*algo);
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignatureRefusal {
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
}

impl SignaturePolicy {
    /// Resolve the signature with the actual issuer key (including PSS
    /// restrictions) before consulting the certificate-path policy.
    pub(crate) fn check_chain_signature(
        &self,
        key: &AnyPublicKey,
        algorithm: &crate::x509::SignatureAlgorithmIdentifier,
    ) -> Result<(), SignatureRefusal> {
        let algo = key
            .signature_algorithm(algorithm)
            .ok_or(SignatureRefusal::UnsupportedAlgorithm)?;
        if !self.permits_certificate(algo, key) {
            return Err(SignatureRefusal::DisallowedAlgorithm);
        }
        Ok(())
    }
}

mod policy {
    use super::{
        AnyPublicKey, DEFAULT_MIN_RSA_BITS, Error, SignatureAlgorithm, SignatureScheme, find_by_id,
    };
    use crate::rsa::RsaPolicy;
    use alloc::vec::Vec;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(crate) enum Use {
        Handshake,
        Chain,
    }

    /// Whitelist policy controlling which signature algorithms a verifier
    /// accepts. Adding an algorithm to [`super::ALGORITHMS`] does NOT
    /// auto-permit it; the caller must explicitly add it here with
    /// [`Self::permit`].
    ///
    /// The shipped default - [`SignaturePolicy::modern`] - accepts exactly the
    /// modern IANA-blessed set: RSA-PKCS1 / RSA-PSS-RSAE with SHA-256/384/512,
    /// ECDSA (any supported curve of at least 256-bit group order for X.509
    /// chain signatures; matched curve/hash pairs over P-256/P-384/P-521 for
    /// TLS 1.3 `CertificateVerify`), and Ed25519. RSA keys must be at
    /// least 2048 bits.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SignaturePolicy {
        // Sorted by unique registry id and use. Trait objects for zero-sized
        // implementations cannot be compared by their data pointers.
        permitted: Vec<(&'static str, Use)>,
        /// Minimum acceptable RSA modulus length, in bits.
        pub min_rsa_bits: u32,
        /// Minimum bit length of the ECDSA curve's group order.
        pub min_ec_bits: u32,
    }

    impl SignaturePolicy {
        /// Allows RSA PKCS#1 with SHA-256 and SHA-384, RSA-PSS and ECDSA
        /// with SHA-256/384/512, and Ed25519. X.509 chain signatures can
        /// also use RSA PKCS#1 with SHA-512. The default key floors are
        /// 2048 bits for RSA and 256 bits for the ECDSA group order.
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
                &ec::EcdsaSha256AnyCurve,
                &ec::EcdsaSha384AnyCurve,
                &ec::EcdsaSha512AnyCurve,
                &ec::EcdsaP256Sha256,
                &ec::EcdsaP384Sha384,
                &ec::EcdsaP521Sha512,
                &ec::Ed25519,
            ];
            let mut policy = Self::empty();
            for algo in permitted {
                policy.insert(algo.id(), Use::Handshake);
                policy.insert(algo.id(), Use::Chain);
            }
            policy.insert(rsa::Pkcs1Sha512.id(), Use::Chain);
            policy
        }

        /// An empty policy - accepts nothing. Build it up by chaining
        /// [`SignaturePolicy::permit`]. The key-size floors are the
        /// `modern()` ones (RSA ≥ 2048 bits, EC ≥ 256-bit order).
        pub fn empty() -> Self {
            SignaturePolicy {
                permitted: Vec::new(),
                min_rsa_bits: DEFAULT_MIN_RSA_BITS,
                min_ec_bits: 256,
            }
        }

        fn insert(&mut self, id: &'static str, usage: Use) {
            let entry = (id, usage);
            if let Err(index) = self.permitted.binary_search(&entry) {
                self.permitted.insert(index, entry);
            }
        }

        /// Adds an algorithm by id for both handshake and chain signatures.
        /// Ignores unknown ids and duplicates. In particular, explicitly
        /// permitting PKCS#1 SHA-512 enables TLS 1.2 verification too.
        ///
        /// Because an unknown id is silently dropped, a typo in a hand-written
        /// allow-list (`"ecdsa-secp256r1-sha255"`) leaves the policy quietly
        /// narrower than intended. Use [`try_permit`](Self::try_permit) -
        /// which fails on an unknown id - whenever the id comes from
        /// configuration or user input rather than a literal in the source.
        pub fn permit(mut self, id: &str) -> Self {
            if let Some(algo) = find_by_id(id) {
                self.insert(algo.id(), Use::Handshake);
                self.insert(algo.id(), Use::Chain);
            }
            self
        }

        /// [`permit`](Self::permit) that rejects an unknown id with
        /// [`Error::UnsupportedAlgorithm`] instead of ignoring it, so a typo
        /// in an allow-list is an error rather than an invisible narrowing of
        /// the policy. Duplicates are still ignored. Prefer this for ids that
        /// come from configuration files, CLI flags, or any other user input.
        pub fn try_permit(self, id: &str) -> Result<Self, Error> {
            if find_by_id(id).is_none() {
                return Err(Error::UnsupportedAlgorithm);
            }
            Ok(self.permit(id))
        }

        /// Overrides the RSA-modulus-bit floor.
        pub fn with_min_rsa_bits(mut self, bits: u32) -> Self {
            self.min_rsa_bits = bits;
            self
        }

        /// Overrides the minimum bit length of the ECDSA group order.
        pub fn with_min_ec_bits(mut self, bits: u32) -> Self {
            self.min_ec_bits = bits;
            self
        }

        /// The largest RSA modulus, in bits, any policy admits. Every
        /// Montgomery multiplication is quadratic in the modulus width, so
        /// this bounds what a peer-chosen key costs per verification; the
        /// structural parse ceiling ([`RsaPolicy::max_bits`]) is above it.
        pub const MAX_RSA_BITS: u32 = 8192;

        fn allows(
            &self,
            usage: Use,
            algo: &dyn SignatureAlgorithm,
            key: Option<&AnyPublicKey>,
        ) -> bool {
            self.permitted.binary_search(&(algo.id(), usage)).is_ok()
                && key.is_none_or(|key| {
                    self.admit_key(key).is_ok()
                        && (algo.id() != super::rsa::Pkcs1Sha512.id()
                            || matches!(key, AnyPublicKey::Rsa(_)))
                })
        }

        /// Handshake allow-list membership before a peer key is available.
        pub fn permits_algorithm(&self, algo: &dyn SignatureAlgorithm) -> bool {
            self.allows(Use::Handshake, algo, None)
        }

        /// Handshake signature policy. The registry verifier checks that
        /// the key type and signature parameters fit the algorithm.
        pub fn permits(&self, algo: &dyn SignatureAlgorithm, key: &AnyPublicKey) -> bool {
            self.allows(Use::Handshake, algo, Some(key))
        }

        /// The one answer to "is this key acceptable at all": an RSA key
        /// (`rsaEncryption` or `id-RSASSA-PSS`) whose modulus is at least
        /// `min_rsa_bits` (and never below [`RsaPolicy::LEGACY`]'s floor,
        /// the smallest key any parser here reads) and at most
        /// [`MAX_RSA_BITS`](Self::MAX_RSA_BITS); an ECDSA key on a named
        /// curve whose group order has at least `min_ec_bits` bits; an
        /// Ed25519 key. Anything else - X25519, explicit curve parameters -
        /// is [`Error::UnsupportedAlgorithm`].
        pub fn admit_key(&self, key: &AnyPublicKey) -> Result<(), Error> {
            let floor = u32::try_from(RsaPolicy::LEGACY.min_bits)
                .unwrap_or(u32::MAX)
                .max(self.min_rsa_bits);
            let admitted = match key {
                AnyPublicKey::Rsa(k) | AnyPublicKey::RsaPss(k, _) => {
                    u32::try_from(k.modulus().bit_len())
                        .is_ok_and(|bits| (floor..=Self::MAX_RSA_BITS).contains(&bits))
                }
                AnyPublicKey::Ecdsa(k) => k.curve().order_bits() >= self.min_ec_bits,
                AnyPublicKey::Ed25519(_) => true,
                _ => false,
            };
            if admitted {
                Ok(())
            } else {
                Err(Error::UnsupportedAlgorithm)
            }
        }

        /// Parses `spki` under the structural bounds of
        /// [`RsaPolicy::LEGACY`] and then [`admit_key`](Self::admit_key)s
        /// the result: the one way a key this policy will judge is read,
        /// so the parse never refuses a key the policy would admit.
        pub fn key_from_spki(&self, spki: &[u8]) -> Result<AnyPublicKey, Error> {
            let key = AnyPublicKey::from_spki_der_with_rsa_policy(spki, &RsaPolicy::LEGACY)?;
            self.admit_key(&key)?;
            Ok(key)
        }
    }

    impl SignaturePolicy {
        pub(crate) fn advertises(&self, scheme: SignatureScheme, usage: Use) -> bool {
            // PKCS#1 SHA-512 has no TLS 1.3 handshake dispatch entry.
            // TLS 1.2 can verify it on explicit opt-in but never offers it.
            let algo = match (usage, scheme) {
                (Use::Chain, SignatureScheme::RSA_PKCS1_SHA512) => {
                    Some(&super::rsa::Pkcs1Sha512 as &dyn SignatureAlgorithm)
                }
                _ => super::find_by_tls_scheme(scheme),
            };
            algo.is_some_and(|algo| self.allows(usage, algo, None))
        }

        /// Certificate, CRL and OCSP signature policy.
        pub(crate) fn permits_certificate(
            &self,
            algo: &dyn SignatureAlgorithm,
            key: &AnyPublicKey,
        ) -> bool {
            self.allows(Use::Chain, algo, Some(key))
        }

        pub(crate) fn is_modern(&self) -> bool {
            *self == Self::modern()
        }
    }

    impl Default for SignaturePolicy {
        fn default() -> Self {
            Self::modern()
        }
    }
}

pub use policy::SignaturePolicy;
pub(crate) use policy::Use;

#[cfg(test)]
mod tests {
    use super::*;

    /// The lookups are first-match linear scans over `ALGORITHMS`, so a
    /// duplicated id, X.509 OID, or TLS scheme code point would make
    /// dispatch depend on slice order - the exact bug the PSS-RSAE entries
    /// once had when they also listed the PKCS#1 `sha*WithRSAEncryption`
    /// OIDs. Every key must be unique across the whole table, and looking an
    /// entry up by each of its own keys must return that entry.
    #[test]
    fn registry_keys_are_unique_and_round_trip() {
        use alloc::vec::Vec;
        let mut ids: Vec<&str> = Vec::new();
        let mut oids: Vec<&[u64]> = Vec::new();
        let mut schemes: Vec<SignatureScheme> = Vec::new();
        for algo in ALGORITHMS {
            let id = algo.id();
            assert!(!id.is_empty(), "empty id");
            assert!(!ids.contains(&id), "duplicate id {id}");
            ids.push(id);
            assert_eq!(find_by_id(id).unwrap().id(), id);
            for oid in algo.x509_oids() {
                assert!(!oids.contains(oid), "{id}: duplicate OID {oid:?}");
                oids.push(oid);
                assert_eq!(find_by_oid(oid).unwrap().id(), id, "OID {oid:?}");
            }
            for &scheme in algo.tls_schemes() {
                assert!(
                    !schemes.contains(&scheme),
                    "{id}: duplicate TLS scheme {scheme:?}"
                );
                schemes.push(scheme);
                assert_eq!(
                    find_by_tls_scheme(scheme).unwrap().id(),
                    id,
                    "scheme {scheme:?}"
                );
            }
        }
        // Unknown keys resolve to nothing rather than to a neighbour.
        assert!(find_by_id("").is_none());
        assert!(find_by_oid(&[]).is_none());
        assert!(find_by_oid(&[1, 2, 840, 113549, 1, 1]).is_none());
        assert!(find_by_tls_scheme(SignatureScheme(0x0000)).is_none());
    }

    #[test]
    fn registry_has_modern_entries() {
        assert!(find_by_id("rsa-pkcs1-sha256").is_some());
        assert!(find_by_id("rsa-pss-rsae-sha256").is_some());
        assert!(find_by_id("ecdsa-secp256r1-sha256").is_some());
        assert!(find_by_id("ecdsa-secp384r1-sha384").is_some());
        assert!(find_by_id("ecdsa-secp521r1-sha512").is_some());
        assert!(find_by_id("ed25519").is_some());
    }

    #[test]
    fn lookup_by_oid_and_scheme() {
        // X.509 OID for ecdsa-with-SHA256 dispatches through the OID-keyed
        // any-curve entry (the strict pair entries have no X.509 OIDs).
        let algo = find_by_oid(&[1, 2, 840, 10045, 4, 3, 2]).expect("ecdsa-with-SHA256");
        assert_eq!(algo.id(), "ecdsa-with-sha256");
        // TLS scheme for ecdsa_secp256r1_sha256 dispatches through the strict
        // pair entry.
        let algo = find_by_tls_scheme(SignatureScheme(0x0403)).expect("ecdsa_secp256r1_sha256");
        assert_eq!(algo.id(), "ecdsa-secp256r1-sha256");
        // TLS scheme for rsa_pss_rsae_sha256.
        let algo = find_by_tls_scheme(SignatureScheme(0x0804)).expect("rsa_pss_rsae_sha256");
        assert_eq!(algo.id(), "rsa-pss-rsae-sha256");
        // TLS scheme for rsa_pss_pss_sha384.
        let algo = find_by_tls_scheme(SignatureScheme(0x080A)).expect("rsa_pss_pss_sha384");
        assert_eq!(algo.id(), "rsa-pss-pss-sha384");
    }

    #[test]
    fn modern_policy_permits_default_set() {
        let policy = SignaturePolicy::modern();
        for id in [
            "rsa-pkcs1-sha256",
            "rsa-pkcs1-sha384",
            "rsa-pss-rsae-sha256",
            "rsa-pss-rsae-sha384",
            "rsa-pss-rsae-sha512",
            "ecdsa-secp256r1-sha256",
            "ecdsa-secp384r1-sha384",
            "ecdsa-secp521r1-sha512",
            "ed25519",
        ] {
            let algo = find_by_id(id).unwrap();
            assert!(
                policy.permits_algorithm(algo),
                "modern() should permit {id}"
            );
        }
    }

    #[test]
    fn policy_equality_is_set_equality_including_key_floors() {
        let modern = SignaturePolicy::modern();
        let a = SignaturePolicy::empty()
            .permit("rsa-pkcs1-sha384")
            .permit("ed25519");
        let b = SignaturePolicy::empty()
            .permit("ed25519")
            .permit("rsa-pkcs1-sha384")
            .permit("ed25519");
        assert_eq!(a, b);
        assert!(modern.clone().permit("ed25519").is_modern());
        assert!(!modern.clone().permit("rsa-pkcs1-sha512").is_modern());
        assert!(!modern.clone().with_min_ec_bits(384).is_modern());
        assert!(!modern.clone().with_min_rsa_bits(4096).is_modern());
        assert!(!modern.permit("rsa-pkcs1-sha1").is_modern());
    }

    #[test]
    fn sha512_pkcs1_handshake_verification_requires_explicit_opt_in() {
        let algo = find_by_id("rsa-pkcs1-sha512").unwrap();
        let key = AnyPublicKey::Rsa(rsa_key_of(2048));
        for (policy, handshake) in [
            (SignaturePolicy::modern(), false),
            (SignaturePolicy::empty().permit(algo.id()), true),
            (SignaturePolicy::modern().permit(algo.id()), true),
        ] {
            assert!(!policy.advertises(SignatureScheme(0x0601), Use::Handshake));
            assert!(policy.advertises(SignatureScheme(0x0601), Use::Chain));
            assert_eq!(policy.permits(algo, &key), handshake);
            assert!(policy.permits_certificate(algo, &key));
        }
        assert!(!SignaturePolicy::empty().advertises(SignatureScheme(0x0601), Use::Chain));
        assert!(!SignaturePolicy::empty().permits_certificate(algo, &key));
    }

    #[test]
    fn empty_policy_permits_nothing_until_opt_in() {
        let algo = find_by_id("ed25519").unwrap();
        let policy = SignaturePolicy::empty();
        assert!(!policy.permits_algorithm(algo));
        let policy = policy.permit("ed25519");
        assert!(policy.permits_algorithm(algo));
    }

    /// `permit` drops an unknown id on the floor (so a typo'd allow-list is
    /// silently narrower than intended); `try_permit` reports it. Known ids
    /// behave identically on both, duplicates included.
    #[test]
    fn try_permit_rejects_unknown_id() {
        let algo = find_by_id("ed25519").unwrap();
        // The silent form: the typo is invisible, the policy stays empty.
        assert!(
            !SignaturePolicy::empty()
                .permit("ed25519-typo")
                .permits_algorithm(algo)
        );
        assert!(matches!(
            SignaturePolicy::empty().try_permit("ed25519-typo"),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            SignaturePolicy::empty().try_permit(""),
            Err(Error::UnsupportedAlgorithm)
        ));
        let policy = SignaturePolicy::empty()
            .try_permit("ed25519")
            .unwrap()
            .try_permit("ed25519")
            .unwrap();
        assert!(policy.permits_algorithm(algo));
    }

    /// Every `x509::CertSigner` variant issues a self-signed certificate
    /// whose `signatureAlgorithm` OID resolves to a registry entry that
    /// verifies the certificate under its own subject key (for
    /// `id-RSASSA-PSS`, the entry the signature's parameters select), and
    /// the default `modern()` policy's verdict on that entry is the
    /// documented one for each built-in signer.
    #[test]
    fn every_cert_signer_verifies_through_registry_and_policy() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId, Ed25519PrivateKey};
        use crate::hash::Sha256;
        use crate::rng::HmacDrbg;
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::{CertSigner, Certificate, DistinguishedName, PssHash, Time, Validity};

        let mut rng = HmacDrbg::<Sha256>::new(b"registry-all-signers", b"nonce", &[]);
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
        let ed25519 = Ed25519PrivateKey::generate(&mut rng);

        // (signer, registry id the signature AlgorithmIdentifier must resolve
        // to under the subject key, permitted by modern()).
        let cases: alloc::vec::Vec<(CertSigner<'_>, &str, bool)> = alloc::vec![
            (CertSigner::Rsa(&rsa), "rsa-pkcs1-sha256", true),
            (
                CertSigner::RsaPss(&rsa, PssHash::Sha256),
                "rsa-pss-pss-sha256",
                true
            ),
            (
                CertSigner::RsaPss(&rsa, PssHash::Sha384),
                "rsa-pss-pss-sha384",
                true
            ),
            (
                CertSigner::RsaPss(&rsa, PssHash::Sha512),
                "rsa-pss-pss-sha512",
                true
            ),
            (CertSigner::Ecdsa(&ec[0]), "ecdsa-with-sha256", true),
            (CertSigner::Ecdsa(&ec[1]), "ecdsa-with-sha384", true),
            (CertSigner::Ecdsa(&ec[2]), "ecdsa-with-sha512", true),
            (CertSigner::Ed25519(&ed25519), "ed25519", true),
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
            let algo = subject
                .signature_algorithm(&alg)
                .unwrap_or_else(|| panic!("{id}: signature algorithm not in registry"));
            assert_eq!(algo.id(), *id);
            // Every OID but `id-RSASSA-PSS` (whose digest lives in the
            // parameters) also resolves by bare OID lookup.
            if alg.oid() != crate::x509::oid::ID_RSASSA_PSS {
                assert_eq!(find_by_oid(alg.oid()).unwrap().id(), *id);
            } else {
                assert!(find_by_oid(alg.oid()).is_none());
            }
            assert_eq!(
                policy.permits(algo, &subject),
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
    fn rsa_key_of(bits: usize) -> crate::rsa::BoxedRsaPublicKey {
        let mut n = alloc::vec![0u8; bits.div_ceil(8)];
        n[0] = 1 << ((bits - 1) % 8);
        *n.last_mut().unwrap() |= 1;
        let wide = crate::rsa::RsaPolicy {
            min_bits: 16,
            max_bits: 20_000,
            ..crate::rsa::RsaPolicy::DEFAULT
        };
        crate::rsa::BoxedRsaPublicKey::try_new_with_policy(
            crate::bignum::BoxedUint::from_be_bytes(&n),
            crate::bignum::BoxedUint::from_be_bytes(&[1, 0, 1]),
            &wide,
        )
        .unwrap()
    }

    /// `admit_key` is the one key-size answer: RSA within
    /// [`min_rsa_bits`, `MAX_RSA_BITS`] in both forms, never below the
    /// structural parse floor even when `min_rsa_bits` is lower, and
    /// `key_from_spki` agrees with it on every key it can parse.
    #[test]
    fn admit_key_owns_the_rsa_size_range() {
        use crate::x509::PssRestriction;
        let modern = SignaturePolicy::modern();
        let lowered = SignaturePolicy::modern().with_min_rsa_bits(0);
        let ceiling = SignaturePolicy::MAX_RSA_BITS as usize;
        for (bits, by_modern, by_lowered) in [
            (100, false, false),
            (255, false, false),
            (256, false, true),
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
                assert_eq!(modern.admit_key(&key).is_ok(), by_modern, "{bits}");
                assert_eq!(lowered.admit_key(&key).is_ok(), by_lowered, "{bits}");
                if (256..=16384).contains(&bits) {
                    let spki = key.to_spki_der();
                    assert_eq!(modern.key_from_spki(&spki).is_ok(), by_modern, "{bits}");
                    assert_eq!(lowered.key_from_spki(&spki).is_ok(), by_lowered, "{bits}");
                }
            }
        }
        let algo = find_by_id("rsa-pkcs1-sha256").unwrap();
        let key = AnyPublicKey::Rsa(rsa_key_of(2048));
        assert!(modern.permits(algo, &key));
        assert!(!modern.clone().with_min_rsa_bits(4096).permits(algo, &key));
        // A key the whitelist does not name is refused whatever its size.
        assert!(!SignaturePolicy::empty().permits(algo, &key));
    }

    /// Keys no entry verifies under are not admitted, and the chain-only
    /// PKCS#1 SHA-512 allowance needs an admitted `rsaEncryption` key.
    #[test]
    fn admit_key_refuses_other_key_types_and_sha512_needs_plain_rsa() {
        use crate::rng::HmacDrbg;
        use crate::x509::PssRestriction;
        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"admit-types", b"n", &[]);
        let policy = SignaturePolicy::modern();
        let x25519 = AnyPublicKey::X25519(crate::ec::X25519PublicKey::from_bytes([9; 32]));
        assert_eq!(policy.admit_key(&x25519), Err(Error::UnsupportedAlgorithm));
        let ed =
            AnyPublicKey::Ed25519(crate::ec::Ed25519PrivateKey::generate(&mut rng).public_key());
        policy.admit_key(&ed).unwrap();

        let sha512 = find_by_id("rsa-pkcs1-sha512").unwrap();
        let k = rsa_key_of(2048);
        assert!(!policy.permits(sha512, &AnyPublicKey::Rsa(k.clone())));
        assert!(policy.permits_certificate(sha512, &AnyPublicKey::Rsa(k.clone())));
        assert!(!policy.permits_certificate(
            sha512,
            &AnyPublicKey::RsaPss(k, PssRestriction::Unrestricted)
        ));
        assert!(!policy.permits_certificate(sha512, &AnyPublicKey::Rsa(rsa_key_of(1024))));
        assert!(!policy.permits_certificate(sha512, &ed));
    }
}
