//! Pure-Rust cryptography of the straumr family: AEADs, digests, key exchange, signatures,
//! randomness, and the encodings of keys.
//!
//! [`keys`] reads and writes public and private keys of every kind here, and the modules of
//! the algorithms have the keys of one kind. What is allowed, and whom to trust, is for the
//! caller to decide. For TLS and certificates `straumr-tls` does.
//!
//! Each kind of key has an error type of its own, since what can go wrong differs: only an RSA
//! modulus can have the wrong size, and only X25519 has peers of a small order. Each
//! operation says which of its errors it can give, and one that fails for want of randomness
//! alone gives an [`RngError`](rng::RngError). Whoever takes keys of several kinds, as
//! [`keys`] does, has a type of its own around them.
// `no_std` with an explicit `extern crate std`: the crate needs std (OS
// entropy, CPU-feature probes) and does not build without it, but every std
// path is spelled out rather than taken from the prelude.
#![no_std]
#![deny(unsafe_code)]
extern crate alloc;
// Keep the built-in test attribute unambiguous for source scanners.
#[cfg_attr(test, macro_use(vec, println))]
extern crate std;
// `test_util` names the crate as straumr-tls does, which compiles it too.
#[cfg(test)]
extern crate self as straumr_crypto;
pub mod algorithm_oid;
// The benchmark instruments' way in (devtools/bench), compiled only when a
// bench's rustflags pass the cfg: the CPU mask outside tests and the
// selected-kernel report. No other build has this module.
#[cfg(straumr_bench)]
pub mod bench;
pub mod bignum;
pub mod cipher;
mod cpu;
pub mod ct;
pub use ct::Choice;
pub use straumr_base::WithCauses;
pub mod der;
pub mod ec;
pub mod hash;
pub mod jose;
pub mod kdf;
pub mod keys;
mod known;
mod locks;
#[doc(hidden)]
pub use known::known;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
pub mod mldsa;
pub mod mlkem;
// The way in for the tests of straumr-tls (its tests/probe.rs), compiled only when
// their rustflags pass the cfg.
#[cfg(straumr_probe)]
pub mod probe;
#[cfg(all(straumr_bench, straumr_probe))]
compile_error!("the probe counts inside the kernels that a benchmark measures");
pub mod rng;
pub mod rsa;
mod zeroize;
pub use zeroize::{SecretBytes, SecretPem, SharedSecret, Zeroize, ZeroizeOnDrop, Zeroizing};

/// Compiles the examples of the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(test)]
mod secret_debug {
    // A Debug implementation would give the compiler two possible markers.
    pub(crate) trait Check<Marker> {
        const OK: ();
    }
    impl<T> Check<()> for T {
        const OK: () = ();
    }
    impl<T: core::fmt::Debug> Check<u8> for T {
        const OK: () = ();
    }
}

#[cfg(test)]
mod test_util;
#[cfg(test)]
mod wycheproof;
