//! Shared curve25519 backend: GF(2²⁵⁵−19) field, edwards25519 points, and
//! order-`L` scalar arithmetic.
//!
//! This `pub(crate)` backend is the arithmetic behind [`crate::ec::ed25519`]
//! (RFC 8032 signing and verification) and [`crate::ec::x25519`].

pub(crate) mod base_table;
pub(crate) mod field;
// The X25519 ladder's AVX-512 IFMA backend (runtime-dispatched).
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
pub(crate) mod ifma;
pub(crate) mod point;
pub(crate) mod scalar;
