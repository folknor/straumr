//! Cipher-suite parameters: the mapping from a wire `CipherSuite` to its hash
//! and AEAD.

use super::schedule::HashAlg;
use crate::tls::ProtocolVersion;
use crate::tls::codec::{CipherSuite, legacy_suite_name};
use alloc::vec::Vec;
use straumr_crypto::cipher::AeadAlgorithm;

/// The TLS 1.2 suite's authentication family.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SigKind {
    Ecdsa,
    Rsa,
}

impl SigKind {
    /// A PSS-restricted leaf still authenticates ECDHE-RSA. The signature
    /// registry enforces its restrictions on the actual proof.
    pub(crate) fn of(key: &straumr_crypto::keys::AnyPublicKey) -> Option<Self> {
        use straumr_crypto::keys::AnyPublicKey::*;
        match key {
            Ecdsa(_) => Some(Self::Ecdsa),
            Rsa(_) | RsaPss(..) => Some(Self::Rsa),
            MlDsa(_) | X25519(_) => None,
        }
    }
    pub(crate) fn certificate_type(self) -> u8 {
        use crate::tls::codec::handshake12::{ECDSA_SIGN, RSA_SIGN};
        match self {
            Self::Rsa => RSA_SIGN,
            Self::Ecdsa => ECDSA_SIGN,
        }
    }
    pub(crate) fn accepts(self, scheme: crate::tls::codec::SignatureScheme) -> bool {
        match self {
            Self::Rsa => scheme.is_rsa(),
            Self::Ecdsa => scheme.is_ecdsa(),
        }
    }
}

/// The parameters of a supported TLS cipher suite.
#[derive(Copy, Clone)]
pub(crate) struct SuiteParams<V = Family> {
    fields: Parameters,
    family: V,
}
#[derive(Clone, Copy)]
pub(crate) enum Family {
    Tls12(SigKind),
    Tls13,
}
pub(crate) type Suite12 = SuiteParams<SigKind>;
pub(crate) type Suite13 = SuiteParams<()>;
impl<V> core::ops::Deref for SuiteParams<V> {
    type Target = Parameters;
    fn deref(&self) -> &Parameters {
        &self.fields
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Parameters {
    pub(crate) id: SupportedCipherSuite,
    /// The wire identifier.
    pub(crate) suite: CipherSuite,
    /// The handshake/HKDF hash.
    pub(crate) hash: HashAlg,
    /// The record-protection AEAD.
    pub(crate) aead: AeadAlgorithm,
    /// The IANA suite name.
    pub(crate) name: &'static str,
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
                Self::ALL.iter().copied().find(|suite| suite.codepoint() == codepoint)
            }

            /// The TLS cipher suite code point.
            pub fn codepoint(self) -> u16 {
                self.params().suite.codepoint()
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
            $(SuiteParams {family:$sig,fields:Parameters{
                id: SupportedCipherSuite::$variant,
                suite: CipherSuite::$wire,
                hash: HashAlg::$hash,
                aead: AeadAlgorithm::$aead,
                name: $name,
            }},)+
        ];
    };
}

implemented_suites! {
    Aes128GcmSha256 => (AES_128_GCM_SHA256, Sha256, Aes128Gcm, Family::Tls13, "TLS_AES_128_GCM_SHA256"),
    Aes256GcmSha384 => (AES_256_GCM_SHA384, Sha384, Aes256Gcm, Family::Tls13, "TLS_AES_256_GCM_SHA384"),
    ChaCha20Poly1305Sha256 => (CHACHA20_POLY1305_SHA256, Sha256, ChaCha20Poly1305, Family::Tls13, "TLS_CHACHA20_POLY1305_SHA256"),
    EcdheEcdsaAes128GcmSha256 => (TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, Sha256, Aes128Gcm, Family::Tls12(SigKind::Ecdsa), "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    EcdheRsaAes128GcmSha256 => (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, Sha256, Aes128Gcm, Family::Tls12(SigKind::Rsa), "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    EcdheEcdsaChaCha20Poly1305Sha256 => (TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, Sha256, ChaCha20Poly1305, Family::Tls12(SigKind::Ecdsa), "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    EcdheRsaChaCha20Poly1305Sha256 => (TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, Sha256, ChaCha20Poly1305, Family::Tls12(SigKind::Rsa), "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    EcdheEcdsaAes256GcmSha384 => (TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, Sha384, Aes256Gcm, Family::Tls12(SigKind::Ecdsa), "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    EcdheRsaAes256GcmSha384 => (TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, Sha384, Aes256Gcm, Family::Tls12(SigKind::Rsa), "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
}

const _: () = {
    let mut i = 0;
    while i < SUITES.len() {
        let mut j = 0;
        while j < i {
            assert!(SUITES[i].fields.suite.codepoint() != SUITES[j].fields.suite.codepoint());
            j += 1;
        }
        i += 1;
    }
};
impl<V> core::fmt::Debug for SuiteParams<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name)
    }
}

impl Suite12 {
    pub(crate) fn authentication(self) -> SigKind {
        self.family
    }
}
impl SuiteParams {
    pub(crate) const fn version(self) -> ProtocolVersion {
        match self.family {
            Family::Tls12(_) => ProtocolVersion::TLSv1_2,
            Family::Tls13 => ProtocolVersion::TLSv1_3,
        }
    }
    pub(crate) fn tls12(self) -> Option<Suite12> {
        match self.family {
            Family::Tls12(family) => Some(SuiteParams {
                fields: self.fields,
                family,
            }),
            Family::Tls13 => None,
        }
    }
    pub(crate) fn tls13(self) -> Option<Suite13> {
        match self.family {
            Family::Tls13 => Some(SuiteParams {
                fields: self.fields,
                family: (),
            }),
            Family::Tls12(_) => None,
        }
    }
    pub(crate) fn authentication(self) -> Option<SigKind> {
        self.tls12().map(Suite12::authentication)
    }
}

impl SupportedCipherSuite {
    /// Diagnostic name for a peer offer, including legacy CBC suites
    /// that can never be selected.
    pub fn offer_name(id: u16) -> &'static str {
        Self::from_codepoint(id).map_or_else(|| legacy_suite_name(id), Self::name)
    }
}

pub(crate) fn lookup_tls12(suite: CipherSuite) -> Option<Suite12> {
    lookup_any(suite).and_then(SuiteParams::tls12)
}

/// Registry lookup for any implemented suite.
pub(crate) fn lookup_any(suite: CipherSuite) -> Option<SuiteParams> {
    SupportedCipherSuite::from_codepoint(suite.codepoint()).map(SupportedCipherSuite::params)
}

/// Looks up the parameters for a TLS 1.3 wire suite.
pub(crate) fn lookup(suite: CipherSuite) -> Option<Suite13> {
    lookup_any(suite).and_then(SuiteParams::tls13)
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
        AeadAlgorithm::Aes128Gcm => 1,
        AeadAlgorithm::Aes256Gcm => 2,
        AeadAlgorithm::ChaCha20Poly1305 if aes_gcm_accelerated => 3,
        AeadAlgorithm::ChaCha20Poly1305 => 0,
    });
    suites
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_suite_uses_its_named_cipher() {
        use SupportedCipherSuite::*;
        for &suite in SupportedCipherSuite::ALL {
            let expected = match suite {
                Aes128GcmSha256 | EcdheEcdsaAes128GcmSha256 | EcdheRsaAes128GcmSha256 => {
                    AeadAlgorithm::Aes128Gcm
                }
                Aes256GcmSha384 | EcdheEcdsaAes256GcmSha384 | EcdheRsaAes256GcmSha384 => {
                    AeadAlgorithm::Aes256Gcm
                }
                ChaCha20Poly1305Sha256
                | EcdheEcdsaChaCha20Poly1305Sha256
                | EcdheRsaChaCha20Poly1305Sha256 => AeadAlgorithm::ChaCha20Poly1305,
            };
            assert_eq!(suite.params().aead, expected);
        }
    }

    #[test]
    fn implemented_suites_round_trip_and_partition_by_version() {
        for &suite in SupportedCipherSuite::ALL {
            assert_eq!(
                SupportedCipherSuite::from_codepoint(suite.codepoint()),
                Some(suite)
            );
            let params = suite.params();
            assert_eq!(lookup_any(params.suite).unwrap().id, suite);
            assert_eq!(
                lookup_tls12(params.suite).is_some(),
                suite.version() == ProtocolVersion::TLSv1_2
            );
            assert_ne!(params.tls12().is_some(), params.tls13().is_some());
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
