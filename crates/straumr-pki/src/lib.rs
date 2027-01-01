//! X.509 certificates, trust stores and path verification, without a connection.
//!
//! [`x509`] reads certificates, CRLs and OCSP responses, and reads and writes requests. A
//! [`CertificatePolicy`] over a [`RootCertStore`] judges chains, and [`CertificatePolicyRef`] does so for a chain
//! that came with stapled responses. An [`issue::Issuer`] signs certificates, CRLs and OCSP responses. `SystemTrust`, with the feature `system-trust`, is for a TLS
//! stack that leaves servers to the system.
// `no_std` with an explicit `extern crate std`: the crate needs std (files, locks) and does not
// build without it, but every std path is spelled out rather than taken from the prelude.
#![no_std]
#![deny(unsafe_code)]
extern crate alloc;
extern crate std;
// Keep the built-in test attribute unambiguous for source scanners.
#[cfg(test)]
#[macro_use(vec)]
extern crate std as test_macros;

// The modules are layers, each of which uses only those before it:
//
// 1. `x509`, `signature_registry`, `ident` and `fingerprint`: what is written in a document, whether a
//    signature is right, and how a document is encoded for signing.
// 2. `pki`, with `roots`, `system` and `local`: what a document is worth to whoever relies on it.
// 3. `issue`: what an issuer may sign. It asks the rules of `pki`, or it would sign what nobody accepts.
//
// The textlints `pki-layer-documents` and `pki-layer-judgement` hold them to it, but for tests. Each
// layer has its numbers in a `limits.rs` of its own.
//
// The first layer is no crate of its own. A CA needs the rules of the second as much as a client does,
// so only a reader of requests could leave it out. The border would have to publish the evidence that the
// layers hand to each other within this crate, such as the fields of an admitted certificate and the exact
// bytes of a signature, which nobody outside may put together. `OcspResponse::check_for_cert` and its kin
// could not be methods any more.
mod fingerprint;
#[deny(
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
mod ident;
pub mod issue;
#[doc(hidden)]
pub mod local;
pub mod model;
// Peer input goes through the document readers, the registry and the verifier.
// These modules have the same panic lints, also in test builds (docs/lints.md).
#[deny(
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
mod pki;
mod refusal;
mod roots;
#[deny(
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
pub mod signature_registry;
#[cfg(feature = "system-trust")]
#[doc(hidden)]
pub mod system;
pub mod telemetry;
#[deny(
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
pub mod x509;

pub use fingerprint::{CertSha1, CertSha256, InvalidFingerprint, SpkiSha256};
pub use ident::{DnsName, ReferenceName, ReferenceNameError, RegistrySuffix, registry_suffix};
pub use model::{ChainIndex, ExtraRootIndex, IdentityIndex, OcspIndex, PlatformCode};
pub use pki::ocsp::{OcspCheckError, OcspCheckOptions, OcspSigner, VerifiedStaple};
pub use pki::{
    Admission, CertChain, CertificatePolicy, CertificatePolicyRef, CertificateReason,
    CertificateRejection, ChainRules, Checked, ClientPurpose, CrlInputIndex, CrlLimits,
    CrlRefreshError, CrlSkips, CrlStore, DistrustList, IssuerPolicy, Judgement, NameForm,
    OcspRefusal, PathLimit, PemCrls, PemCrlsError, PresentedEntry, RootCertStore, ServerPurpose,
    StoreError, VerifiedPath,
};
/// What straumr-tls asks for while a handshake is under way.
#[doc(hidden)]
pub use pki::{
    ChainBudget, DelegateKey, DelegateLeaf, MAX_CERTIFICATE_BYTES, MAX_CERTIFICATE_ENTRIES,
    MAX_CHAIN_BYTES, MAX_SIGNATURE_CHECKS, StapledCrl, UncheckedKey,
};
pub use refusal::{CertificateError, Classification};
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub use roots::{
    InstalledRootsError, InstalledRootsReason, LoadStop, NativeRoots, RootBase, RootLimit,
    RootLoadReport, RootPlan, RootRequirement, RootSetting, RootSourceIndex, SkipReason, Skipped,
};
pub use roots::{PemRoots, PemRootsError, RootsError};
#[cfg(feature = "webpki-roots")]
pub use roots::{SkippedRoot, WebpkiRoots};
/// The printers of an error with its causes: for whoever may read all of it, and for a log.
pub use straumr_base::{OperatorError, WithCauses};
/// The cryptography, for the keys and digests that this crate takes and returns.
pub use straumr_crypto;
#[cfg(feature = "system-trust")]
pub use system::{
    ExtraRootError, ExtraRootFault, PlatformAnswer, PlatformCall, PlatformError, PlatformInput,
    SystemTrust, SystemTrustError,
};
pub use x509::bundle::{PemIndex, SkippedPem};

/// Whether a server has to be the one that was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameCheck {
    /// Require a match against the independently supplied reference name.
    Required,
    /// Explicit exemption for callers that authenticate the name separately.
    Exempt,
}
impl NameCheck {
    /// This choice for the server that was asked for.
    pub fn of(self, name: &ReferenceName) -> ExpectedName<'_> {
        match self {
            Self::Required => ExpectedName::Required(name),
            Self::Exempt => ExpectedName::Exempt(name),
        }
    }
}

/// The server that was asked for, and whether its certificate has to be for that name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedName<'a> {
    /// The certificate has to be for this name.
    Required(&'a ReferenceName),
    /// It may be for another one. A system still decides by this name what it trusts.
    Exempt(&'a ReferenceName),
}
impl<'a> ExpectedName<'a> {
    /// The server that was asked for.
    pub fn name(self) -> &'a ReferenceName {
        match self {
            Self::Required(name) | Self::Exempt(name) => name,
        }
    }
    /// Whether a certificate for another name will do.
    pub fn exempt(self) -> bool {
        matches!(self, Self::Exempt(_))
    }
    /// The name to compare, if any.
    pub(crate) fn compared(self) -> Option<&'a ReferenceName> {
        match self {
            Self::Required(name) => Some(name),
            Self::Exempt(_) => None,
        }
    }
}

/// The issuer policy accepts P-256 issuers but the signature policy
/// permits no signature by such a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuerConflict;

impl core::fmt::Display for IssuerConflict {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("issuer policy conflicts with signature policy")
    }
}

impl core::error::Error for IssuerConflict
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for IssuerConflict {}

/// Why a server cannot staple this CRL.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StapledCrlError {
    /// The CRL could not be admitted.
    Invalid(x509::CrlError),
    /// It has no `nextUpdate`, so it vouches for no certificate.
    Undated,
}
impl core::fmt::Display for StapledCrlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Invalid(e) => e.fmt(f),
            Self::Undated => f.write_str("stapled CRL has no nextUpdate"),
        }
    }
}
impl core::error::Error for StapledCrlError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for StapledCrlError {}

#[cfg(test)]
mod test_dates;

/// Compiles the examples of the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
