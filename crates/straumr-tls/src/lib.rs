//! Pure-Rust TLS 1.2 and 1.3 with X.509 path validation and a sans-IO core.
//!
//! The keys and the DER that signatures here name are those of [`straumr_crypto`], and the
//! sources of randomness are those of [`entropy`].
// `no_std` with an explicit `extern crate std`: the crate needs std (files,
// threads, sockets) and does not build without it, but every std path is
// spelled out rather than taken from the prelude.
#![no_std]
#![deny(unsafe_code)]
extern crate alloc;
// Keep the built-in test attribute unambiguous for source scanners.
#[cfg_attr(test, macro_use(vec, format))]
extern crate std;
mod described;
mod ident;
mod known;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod locks;
#[doc(hidden)]
pub use known::known;
pub mod signature_registry;
pub use straumr_base::WithCauses;
/// The sources of randomness, for those that a configuration takes and a signer is given.
pub use straumr_base::entropy;
/// The cryptography, for the keys and digests that this crate takes
/// and returns.
pub use straumr_crypto;
// The two roles share the connection state machine.
//
// What a peer sends and the order in which calls come must not end in a panic. A state that
// has to be there is part of a type, or its absence is an `Error`: docs/lints.md. Tests are
// left out, and so is the library as they are built with it.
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
pub mod tls;

/// Compiles the examples of the README.
#[cfg(all(
    doctest,
    feature = "ureq",
    feature = "webpki-roots",
    feature = "system-trust"
))]
#[doc = include_str!("../README.md")]
struct Readme;

/// ALPN protocol identifier for HTTP/1.1.
pub const ALPN_HTTP_11: &[u8] = b"http/1.1";
/// HTTP/2 over TLS. Clients may negotiate it in TLS 1.3 and in TLS 1.2
/// when they offer TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 and P-256 or P-384.
/// RFC 9113 §9.2.2 has P-256 alone. Servers select it only in TLS 1.3 because their
/// configured identity and suites need not support that TLS 1.2 baseline.
pub const ALPN_H2: &[u8] = b"h2";
pub mod x509;

// As `tls`.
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
mod stream;
#[doc(hidden)]
pub use stream::failure_cause;
pub use stream::{
    Attempt, Awaited, Needs, Received, SignerInput, SignerPause, SignerWait, StreamDirection,
    StreamError, StreamFailure, TlsStream, transport_error,
};
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub use stream::{VerifierLimit, VerifierStats};
#[cfg(feature = "ureq")]
mod connector;
mod roots;
#[cfg(feature = "ureq")]
pub use connector::{
    Secured, TlsConnector, UreqBuffer, UreqFailure, UreqReport, UreqRole, UreqRouting, UreqStage,
};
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
mod system;
#[cfg(feature = "system-trust")]
pub use system::{
    ExtraRootError, ExtraRootFault, PlatformAnswer, PlatformCall, PlatformError, PlatformInput,
    SystemTrust, SystemTrustError,
};

#[cfg(test)]
mod test_dates;
// The same file as in straumr-crypto, over the public API alone.
#[cfg(test)]
#[path = "../../straumr-crypto/src/test_util.rs"]
mod test_util;

pub use crate::model::ExtraRootIndex;
pub use crate::model::PlatformCode;

pub mod telemetry;

pub mod model;
