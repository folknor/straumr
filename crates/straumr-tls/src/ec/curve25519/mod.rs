//! The arithmetic behind [`crate::ec::x25519`]: the GF(2²⁵⁵−19) field, and the
//! edwards25519 fixed-base comb that computes its public keys.

pub(crate) mod base_table;
pub(crate) mod field;
// The X25519 ladder's AVX-512 IFMA backend (runtime-dispatched).
#[cfg(target_arch = "x86_64")]
pub(crate) mod ifma;
pub(crate) mod point;
