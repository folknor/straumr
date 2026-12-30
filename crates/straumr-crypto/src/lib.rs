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
#![cfg_attr(test, deny(clippy::print_stdout))]
extern crate alloc;
// Keep the built-in test attribute unambiguous for source scanners.
#[cfg_attr(test, macro_use(vec, println))]
extern crate std;
// `test_util` names the crate as straumr-tls does, which compiles it too.
#[cfg(test)]
extern crate self as straumr_crypto;
pub mod algorithm_oid;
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
mod tuning;
mod zeroize;
pub use zeroize::{SecretBytes, SecretPem, SharedSecret, Zeroize, ZeroizeOnDrop, Zeroizing};

/// Compiles the examples of the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

// Every marked aggregate checks the actual fields it delegates wiping to.
// The checks are type-checked but never executed. A manual destructor can
// instead be declared together with the marker.
macro_rules! secret_type {
    ($ty:ident, $($field:tt),+ $(,)?) => {
        $crate::secret_type!($ty => |value, wipes| {$(wipes(&value.$field);)+});
    };
    ($ty:ident => |$value:ident, $wipes:ident| $check:block) => {
        $crate::secret_type!(redacted $ty => |$value, $wipes| $check);
        const _: () = <$ty as $crate::secret_debug::Check<_>>::OK;
    };
    (redacted $ty:ident => |$value:ident, $wipes:ident| $check:block) => {
        impl $crate::ZeroizeOnDrop for $ty {}
        const _: fn(&$ty) = |$value| {
            fn $wipes<T: $crate::ZeroizeOnDrop>(_: &T) {}
            $check
        };
    };
    ($ty:ident<$d:ident>, $($field:tt),+ $(,)?) => {
        impl<$d: $crate::hash::Digest> $crate::ZeroizeOnDrop for $ty<$d> {}
        const _: () = {
            fn check<$d: $crate::hash::Digest>(value: &$ty<$d>) {
                fn wipes<T: $crate::ZeroizeOnDrop>(_: &T) {}
                $(wipes(&value.$field);)+
            }
            let _ = check::<$crate::hash::Sha256>;
        };
        const _: () = <$ty<$crate::hash::Sha256> as $crate::secret_debug::Check<_>>::OK;
    };
    (drop $ty:ident, |$this:ident| $body:block) => {
        impl Drop for $ty { fn drop(&mut $this) $body }
        impl $crate::ZeroizeOnDrop for $ty {}
        const _: () = <$ty as $crate::secret_debug::Check<_>>::OK;
    };
}
pub(crate) use secret_type;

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

/// The kernels selected in this process, as (primitive, kernel) pairs, under the active
/// CPU profile. Names describe long inputs except for the explicit
/// one-block probe. Short inputs may take a scalar tail.
///
/// Primitives: `aes`, `ghash`, `gcm`, `chacha20`, `poly1305`,
/// `chacha20poly1305`, `sha1`, `sha256`, `sha512` (also SHA-384),
/// `sha512_one_block`, `keccak_widest` (the widest available ML-KEM SHAKE
/// kernel, which needs a full batch of independent inputs), `montgomery`
/// (exponentiation modulo an RSA-2048 prime) and `x25519`. Each label comes
/// from the decision that its dispatch makes.
#[must_use]
pub fn kernels() -> alloc::vec::Vec<(&'static str, &'static str)> {
    let mut all = alloc::vec::Vec::new();
    all.extend(crate::cipher::selected_kernels());
    all.extend(crate::hash::selected_kernels());
    all.push(("montgomery", crate::bignum::montgomery_selected_kernel()));
    all.push(("x25519", crate::ec::x25519_selected_kernel()));
    all
}

#[cfg(test)]
#[test]
fn kernel_report_has_unique_names() {
    let report = kernels();
    assert_eq!(report.len(), 13);
    assert!(report.iter().any(|&(name, _)| name == "keccak_widest"));
    for (i, &(name, kernel)) in report.iter().enumerate() {
        assert!(!name.is_empty() && !kernel.is_empty());
        assert!(report[..i].iter().all(|&(other, _)| other != name));
    }
}
