//! Cipher-suite parameters: the mapping from a wire `CipherSuite` to its hash
//! and AEAD.

use super::schedule::HashAlg;
use crate::tls::{ProtocolVersion, codec::CipherSuite};
use alloc::vec::Vec;
use straumr_crypto::cipher::AeadAlgorithm;

/// The record-protection AEAD of a cipher suite. The key length alone does not
/// identify it - AES-256-GCM and ChaCha20-Poly1305 both take a 32-byte key - so
/// the AEAD is named explicitly.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum AeadAlg {
    /// AES-128 in GCM.
    Aes128Gcm,
    /// AES-256 in GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
}

impl AeadAlg {
    /// What computes it.
    pub(crate) const fn algorithm(self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305 => AeadAlgorithm::ChaCha20Poly1305,
        }
    }

    /// The AEAD of a suite that a key is for.
    ///
    /// Every algorithm belongs to a suite today. One that does not has to make
    /// this return an `Option`, and not some other algorithm's limits.
    pub(crate) const fn of(algorithm: AeadAlgorithm) -> Self {
        match algorithm {
            AeadAlgorithm::Aes128Gcm => Self::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm => Self::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305 => Self::ChaCha20Poly1305,
        }
    }

    /// The most records one key may protect on the write side, in TLS
    /// records of at most 2^14 plaintext bytes - the hard ceiling both the
    /// TLS 1.2 and the TLS 1.3 record crypters enforce (RFC 8446 §5.5,
    /// RFC 9325 §4.4, which recommends the same AES-GCM limit for 1.2).
    ///
    /// - AES-GCM: 2^24.5 ≈ 23 726 566 full-size records.
    /// - ChaCha20-Poly1305: none below the 64-bit sequence number, which
    ///   wraps first (RFC 8446 §5.5).
    ///
    /// This is a TLS-layer fact (it is counted in TLS records), which is why
    /// it lives here and not on the primitives in `straumr_crypto::cipher`; their own
    /// per-message caps sit orders of magnitude above a TLS record.
    pub(crate) const fn max_tls_write_records_per_key(self) -> u64 {
        match self {
            AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => 23_726_566,
            AeadAlg::ChaCha20Poly1305 => u64::MAX,
        }
    }
}

/// The TLS 1.2 suite's authentication family.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SigKind {
    Ecdsa,
    Rsa,
}

/// The parameters of a supported TLS cipher suite.
#[derive(Copy, Clone)]
pub(crate) struct SuiteParams {
    pub(crate) id: SupportedCipherSuite,
    /// The wire identifier.
    pub(crate) suite: CipherSuite,
    /// The handshake/HKDF hash.
    pub(crate) hash: HashAlg,
    /// The record-protection AEAD.
    pub(crate) aead: AeadAlg,
    /// The TLS 1.2 authentication family, when fixed by the suite.
    pub(crate) sig_kind: Option<SigKind>,
    /// The IANA suite name.
    pub(crate) name: &'static str,
}

impl SuiteParams {
    /// Builds a [`RecordCrypter`](super::aead::RecordCrypter) for this suite
    /// keyed from `secret`, supplying the suite's hash, AEAD, and key length in
    /// one call instead of spelling all three out at every key-install site.
    pub(crate) fn crypter(&self, secret: &super::schedule::Secret) -> super::aead::RecordCrypter {
        super::aead::RecordCrypter::new(self.hash, self.aead, secret)
    }
}

macro_rules! implemented_suites {
    ($($variant:ident => ($wire:ident, $hash:ident, $aead:ident, $sig:expr, $name:literal)),+ $(,)?) => {
        /// A cipher suite implemented by the TLS engines.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum SupportedCipherSuite {
            $(#[doc = $name]
            $variant,)+
        }

        impl SupportedCipherSuite {
            /// All implemented suites, grouped by version. The order is fixed
            /// and is not a preference: without a configured list, an endpoint
            /// ranks the suites by what this CPU runs fast.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// Recognizes an implemented suite by wire code point.
            pub fn from_codepoint(codepoint: u16) -> Option<Self> {
                match CipherSuite(codepoint) {
                    $(CipherSuite::$wire => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// The TLS cipher suite code point.
            pub fn codepoint(self) -> u16 {
                self.params().suite.0
            }

            /// The IANA registry name.
            pub fn name(self) -> &'static str {
                self.params().name
            }

            /// The TLS version that negotiates this suite.
            pub fn version(self) -> ProtocolVersion {
                self.params().version()
            }

            pub(crate) fn params(self) -> SuiteParams {
                SUITES[self as usize]
            }
        }

        const SUITES: [SuiteParams; SupportedCipherSuite::ALL.len()] = [
            $(SuiteParams {
                id: SupportedCipherSuite::$variant,
                suite: CipherSuite::$wire,
                hash: HashAlg::$hash,
                aead: AeadAlg::$aead,
                sig_kind: $sig,
                name: $name,
            },)+
        ];
    };
}

implemented_suites! {
    Aes128GcmSha256 => (AES_128_GCM_SHA256, Sha256, Aes128Gcm, None, "TLS_AES_128_GCM_SHA256"),
    Aes256GcmSha384 => (AES_256_GCM_SHA384, Sha384, Aes256Gcm, None, "TLS_AES_256_GCM_SHA384"),
    ChaCha20Poly1305Sha256 => (CHACHA20_POLY1305_SHA256, Sha256, ChaCha20Poly1305, None, "TLS_CHACHA20_POLY1305_SHA256"),
    EcdheEcdsaAes128GcmSha256 => (TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, Sha256, Aes128Gcm, Some(SigKind::Ecdsa), "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    EcdheRsaAes128GcmSha256 => (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, Sha256, Aes128Gcm, Some(SigKind::Rsa), "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    EcdheEcdsaChaCha20Poly1305Sha256 => (TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, Sha256, ChaCha20Poly1305, Some(SigKind::Ecdsa), "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    EcdheRsaChaCha20Poly1305Sha256 => (TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, Sha256, ChaCha20Poly1305, Some(SigKind::Rsa), "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    EcdheEcdsaAes256GcmSha384 => (TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, Sha384, Aes256Gcm, Some(SigKind::Ecdsa), "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    EcdheRsaAes256GcmSha384 => (TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, Sha384, Aes256Gcm, Some(SigKind::Rsa), "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
}

impl core::fmt::Debug for SuiteParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name)
    }
}

impl SuiteParams {
    pub(crate) const fn version(self) -> ProtocolVersion {
        if self.sig_kind.is_some() {
            ProtocolVersion::TLSv1_2
        } else {
            ProtocolVersion::TLSv1_3
        }
    }
}

impl SupportedCipherSuite {
    /// Diagnostic name for a peer offer, including legacy CBC suites
    /// that can never be selected.
    pub fn offer_name(id: u16) -> &'static str {
        if let Some(suite) = Self::from_codepoint(id) {
            return suite.name();
        }
        CipherSuite(id).legacy_offer_name()
    }
}

pub(crate) fn lookup_tls12(suite: CipherSuite) -> Option<SuiteParams> {
    lookup_any(suite).filter(|params| params.version() == ProtocolVersion::TLSv1_2)
}

/// Registry lookup for any implemented suite.
pub(crate) fn lookup_any(suite: CipherSuite) -> Option<SuiteParams> {
    SupportedCipherSuite::from_codepoint(suite.0).map(SupportedCipherSuite::params)
}

/// Looks up the parameters for a TLS 1.3 wire suite.
pub(crate) fn lookup(suite: CipherSuite) -> Option<SuiteParams> {
    lookup_any(suite).filter(|params| params.version() == ProtocolVersion::TLSv1_3)
}

/// Every suite of a version, in the order an endpoint prefers them when no
/// list is configured.
pub(crate) fn default_suites(version: ProtocolVersion) -> Vec<SuiteParams> {
    ranked(version, straumr_crypto::cipher::aes_gcm_accelerated())
}

/// Prefers AES-GCM at either key size when it runs on hardware instructions,
/// and ChaCha20-Poly1305 when it does not. Measured on x86-64, where the
/// constant-time software AES-GCM is many times slower than ChaCha20; the
/// same policy is applied elsewhere. Equal ranks keep the registry order,
/// ECDSA before RSA.
fn ranked(version: ProtocolVersion, aes_gcm_accelerated: bool) -> Vec<SuiteParams> {
    let mut suites: Vec<_> = SUITES
        .into_iter()
        .filter(|params| params.version() == version)
        .collect();
    suites.sort_by_key(|params| match params.aead {
        AeadAlg::Aes128Gcm => 1,
        AeadAlg::Aes256Gcm => 2,
        AeadAlg::ChaCha20Poly1305 if aes_gcm_accelerated => 3,
        AeadAlg::ChaCha20Poly1305 => 0,
    });
    suites
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written out, since two of them take keys of the same length: exchanged
    /// in both directions, they would run under each other's limits.
    #[test]
    fn a_suite_and_its_algorithm_name_each_other() {
        for (alg, algorithm) in [
            (AeadAlg::Aes128Gcm, AeadAlgorithm::Aes128Gcm),
            (AeadAlg::Aes256Gcm, AeadAlgorithm::Aes256Gcm),
            (AeadAlg::ChaCha20Poly1305, AeadAlgorithm::ChaCha20Poly1305),
        ] {
            assert!(alg.algorithm() == algorithm);
            assert!(AeadAlg::of(algorithm) == alg);
        }
    }

    #[test]
    fn implemented_suites_round_trip_and_partition_by_version() {
        for &suite in SupportedCipherSuite::ALL {
            assert_eq!(
                SupportedCipherSuite::from_codepoint(suite.codepoint()),
                Some(suite)
            );
            let params = lookup_any(CipherSuite(suite.codepoint())).unwrap();
            assert_eq!(params.name, suite.name());
            assert!(
                default_suites(suite.version())
                    .iter()
                    .any(|row| row.suite == params.suite)
            );
            assert_eq!(
                lookup(params.suite).is_some(),
                suite.version() == ProtocolVersion::TLSv1_3
            );
        }
        assert_eq!(default_suites(ProtocolVersion::TLSv1_2).len(), 6);
        assert_eq!(default_suites(ProtocolVersion::TLSv1_3).len(), 3);
        assert_eq!(
            SupportedCipherSuite::offer_name(0x002f),
            "TLS_RSA_WITH_AES_128_CBC_SHA"
        );
        assert_eq!(SupportedCipherSuite::from_codepoint(0x002f), None);
        assert_eq!(SupportedCipherSuite::from_codepoint(0x009c), None);
        assert_eq!(SupportedCipherSuite::from_codepoint(0x1304), None);
        assert_eq!(SupportedCipherSuite::from_codepoint(0x5600), None);
        assert_eq!(SupportedCipherSuite::from_codepoint(0x00ff), None);
    }

    #[test]
    fn default_order_follows_the_aes_gcm_backend() {
        use SupportedCipherSuite as S;
        let ids = |version, accelerated| -> Vec<S> {
            ranked(version, accelerated).iter().map(|p| p.id).collect()
        };
        let aes13 = [S::Aes128GcmSha256, S::Aes256GcmSha384];
        let chacha13 = [S::ChaCha20Poly1305Sha256];
        let aes12 = [
            S::EcdheEcdsaAes128GcmSha256,
            S::EcdheRsaAes128GcmSha256,
            S::EcdheEcdsaAes256GcmSha384,
            S::EcdheRsaAes256GcmSha384,
        ];
        let chacha12 = [
            S::EcdheEcdsaChaCha20Poly1305Sha256,
            S::EcdheRsaChaCha20Poly1305Sha256,
        ];
        let (v12, v13) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
        assert_eq!(ids(v13, true), [&aes13[..], &chacha13].concat());
        assert_eq!(ids(v13, false), [&chacha13[..], &aes13].concat());
        assert_eq!(ids(v12, true), [&aes12[..], &chacha12].concat());
        assert_eq!(ids(v12, false), [&chacha12[..], &aes12].concat());
    }
}
