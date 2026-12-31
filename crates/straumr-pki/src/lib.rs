//! X.509 certificates, trust stores and path verification, without a connection.
//!
//! [`x509`] reads and issues certificates, requests, CRLs and OCSP responses. A
//! [`CertificatePolicy`] over a [`RootCertStore`] judges chains, and [`Trust`] does so for a chain
//! that came with stapled responses. `SystemTrust`, with the feature `system-trust`, is for a TLS
//! stack that leaves servers to the system.
// `no_std` with an explicit `extern crate std`: the crate needs std (files, locks) and does not
// build without it, but every std path is spelled out rather than taken from the prelude.
#![no_std]
#![deny(unsafe_code)]
extern crate alloc;
// Keep the built-in test attribute unambiguous for source scanners.
#[cfg_attr(test, macro_use(vec, format))]
extern crate std;

mod ident;
mod known;
#[doc(hidden)]
pub mod local;
pub mod model;
// What a peer sends must not end in a panic: docs/lints.md. Tests are left out, and so is the
// library as they are built with it.
#[cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]
mod pki;
mod refusal;
mod roots;
pub mod signature_registry;
#[cfg(feature = "system-trust")]
#[doc(hidden)]
pub mod system;
pub mod telemetry;
pub mod x509;

pub use ident::{DnsName, ReferenceName, ReferenceNameError};
#[doc(hidden)]
pub use known::known;
pub use model::{ChainIndex, ExtraRootIndex, IdentityIndex, OcspIndex, PlatformCode};
pub use pki::ocsp::{OcspCheckError, OcspCheckOptions, OcspSigner, VerifiedStaple};
pub use pki::{
    Admission, CertChain, CertificatePolicy, CertificateReason, CertificateRejection, ChainRules,
    Checked, ClientPurpose, CrlInputIndex, CrlLimits, CrlRefreshError, CrlSkips, CrlStore,
    IssuerPolicy, Judgement, NameForm, OcspRefusal, PathLimit, PemBlockIndex, PemCrls,
    PemCrlsError, PresentedEntry, RootCertStore, ServerPurpose, StoreError, Trust, VerifiedPath,
    registry_suffix,
};
/// What straumr-tls asks for while a handshake is under way.
#[doc(hidden)]
pub use pki::{
    ChainBudget, DelegateKey, DelegateLeaf, MAX_CERTIFICATE_BYTES, MAX_CERTIFICATE_ENTRIES,
    MAX_CHAIN_BYTES, MAX_SIGNATURE_CHECKS, StapledCrl, UncheckedKey,
};
pub use refusal::{CertificateError, Classification};
pub use roots::{
    CertSha1, CertSha256, InvalidFingerprint, PemIndex, PemRoots, PemRootsError, RootsError,
    SkippedPem, SpkiSha256,
};
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub use roots::{
    LoadStop, NativeRoots, RootLimit, RootPlan, RootRequirement, RootSetting, RootSourceIndex,
    SkipReason, Skipped,
};
#[cfg(feature = "webpki-roots")]
pub use roots::{SkippedRoot, WebpkiRoots};
/// The cryptography, for the keys and digests that this crate takes and returns.
pub use straumr_crypto;
#[cfg(feature = "system-trust")]
pub use system::{
    ExtraRootError, ExtraRootFault, PlatformAnswer, PlatformCall, PlatformError, PlatformInput,
    SystemTrust, SystemTrustError,
};

/// Whether a server has to be the one that was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameCheck {
    /// Require a match against the independently supplied reference name.
    Required,
    /// Explicit exemption for callers that authenticate the name separately.
    Exempt,
}

/// Settings that cannot be used together, or evidence of one's own that nobody could use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The [`IssuerPolicy`] accepts P-256 issuers, and the signature policy permits no
    /// signature by such a key.
    IssuerConflict,
    /// The CRL that a server is to staple cannot be used.
    StapledCrl(x509::CrlError),
    /// It has no `nextUpdate`, so it vouches for no certificate.
    StapledCrlUndated,
}
impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IssuerConflict => f.write_str("issuer policy conflicts with signature policy"),
            Self::StapledCrl(e) => e.fmt(f),
            Self::StapledCrlUndated => f.write_str("stapled CRL has no nextUpdate"),
        }
    }
}
impl core::error::Error for ConfigError where Self: Send + Sync + 'static {}

#[cfg(test)]
mod test_dates;
// The same file as in straumr-crypto, over the public API alone.
#[cfg(test)]
#[path = "../../straumr-crypto/src/test_util.rs"]
mod test_util;

/// Compiles the examples of the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
