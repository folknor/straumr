//! X.509 certificates, trust stores and path verification.
#![no_std]
#![deny(unsafe_code)]
extern crate alloc;
#[cfg_attr(test, macro_use(vec, format))]
extern crate std;
mod ident;
mod known;
pub mod local;
pub use known::known;
pub mod model;
mod refusal;
mod roots;
pub mod signature_registry;
pub mod telemetry;
pub mod x509;
pub use ident::{DnsName, ReferenceName, ReferenceNameError};
pub use model::{ChainIndex, ExtraRootIndex, OcspIndex, PlatformCode};
pub use refusal::{CertificateError, Classification};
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
pub use pki::ocsp::{OcspCheckError, OcspCheckOptions, OcspSigner, VerifiedStaple};
pub use pki::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameCheck {
    /// Require a match against the independently supplied reference name.
    Required,
    /// Explicit exemption for callers that authenticate the name separately.
    Exempt,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    IssuerConflict,
    StapledCrl(x509::CrlError),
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
#[cfg(feature = "system-trust")]
pub mod system;
#[cfg(feature = "system-trust")]
pub use system::{
    ExtraRootError, ExtraRootFault, PlatformAnswer, PlatformCall, PlatformError, PlatformInput,
    SystemTrust, SystemTrustError, SystemVerifier, VerifierError,
};

#[cfg(test)]
mod test_dates;
// The same file as in straumr-crypto, over the public API alone.
#[cfg(test)]
#[path = "../../straumr-crypto/src/test_util.rs"]
mod test_util;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
