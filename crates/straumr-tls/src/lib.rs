//! Pure-Rust TLS 1.2 and 1.3 with X.509 path validation and a sans-IO core.
// `no_std` with an explicit `extern crate std`: the crate needs std (OS
// entropy, CPU-feature probes, files, threads) and does not build without
// it, but every std path is spelled out rather than taken from the prelude.
#![no_std]
#![deny(unsafe_code)]
extern crate alloc;
// Keep the built-in test attribute unambiguous for source scanners.
#[cfg_attr(test, macro_use(vec, format, println))]
extern crate std;
pub mod algorithm_oid;
// The benchmark instruments' way in (devtools/bench), compiled only when a
// bench's rustflags pass the cfg: the CPU mask outside tests and the
// selected-kernel report. No other build has this module.
#[cfg(straumr_bench)]
pub mod bench;
pub mod bignum;
mod cipher;
mod cpu;
pub mod ct;
pub use ct::Choice;
pub mod der;
pub mod ec;
pub mod hash;
mod ident;
pub mod jose;
pub mod kdf;
pub mod keys;
pub mod mldsa;
pub mod mlkem;
// The way in for tests outside the crate (tests/probe.rs), compiled only when
// their rustflags pass the cfg.
#[cfg(straumr_probe)]
pub mod probe;
#[cfg(all(straumr_bench, straumr_probe))]
compile_error!("the probe counts inside the kernels that a benchmark measures");
pub mod rng;
pub mod rsa;
pub mod signature_registry;
// The two roles share the connection state machine.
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
/// HTTP/2 over TLS. This stack negotiates it only with TLS 1.3.
pub const ALPN_H2: &[u8] = b"h2";
pub mod x509;
mod zeroize;
pub use zeroize::{SharedSecret, Zeroize, ZeroizeOnDrop, Zeroizing};

mod stream;
pub use stream::{Awaited, SignerPause, SignerWait, TlsStream, transport_error};
#[cfg(feature = "ureq")]
mod connector;
mod roots;
#[cfg(feature = "ureq")]
pub use connector::{Secured, TlsConnector, UreqFailure};
pub use roots::{CertSha256, InvalidFingerprint, SpkiSha256};
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub use roots::{NativeRoots, RootSetting, RootsError, SkipReason, Skipped};
#[cfg(feature = "webpki-roots")]
pub use roots::{SkippedRoot, WebpkiRoots};
#[cfg(feature = "system-trust")]
mod system;
#[cfg(feature = "system-trust")]
pub use system::{ExtraRootError, ExtraRootFault, PlatformError, PlatformOperation, SystemTrust};

#[cfg(test)]
mod test_util;
#[cfg(test)]
mod wycheproof;
