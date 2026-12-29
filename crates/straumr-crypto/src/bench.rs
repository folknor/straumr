//! What the benchmark instruments need and nobody else may have: the kernels that this
//! process dispatches to, read once outside the measured window, and the two halves of
//! ChaCha20-Poly1305 by themselves. Compiled only under
//! `straumr_bench`, which also lets the `STRAUMR_TEST_CPU` mask apply outside
//! tests (`cpu.rs`).

use alloc::vec::Vec;

pub use crate::cipher::ChaChaPoly1305Parts;

/// Whether the `STRAUMR_TEST_CPU` of this process can be used. An instrument asks before it
/// measures: one that never needs to know the CPU would otherwise not notice a wrong mask.
///
/// # Errors
/// What is wrong with it.
pub fn check_environment() -> Result<(), &'static str> {
    crate::cpu::process::resolved().map(drop)
}

/// The kernels selected in this process, as (primitive, kernel) pairs, under the active CPU profile and any
/// `STRAUMR_TEST_CPU` mask. Names describe long inputs except for the explicit
/// one-block probe. Short inputs may take a scalar tail.
///
/// Primitives: `aes`, `ghash`, `gcm`, `chacha20`, `poly1305`,
/// `chacha20poly1305`, `sha1`, `sha256`, `sha512` (also SHA-384),
/// `sha512_one_block`, `keccak_x4` (the widest available ML-KEM SHAKE
/// kernel, which needs a full batch of independent inputs), `montgomery`
/// (exponentiation modulo an RSA-2048 prime) and `x25519`. Each label comes
/// from the decision that its dispatch makes.
#[must_use]
pub fn kernels() -> Vec<(&'static str, &'static str)> {
    let mut all = Vec::new();
    all.extend(crate::cipher::bench_kernels());
    all.extend(crate::hash::bench_kernels());
    all.push(("montgomery", crate::bignum::montgomery_bench_kernel()));
    all.push(("x25519", crate::ec::x25519_bench_kernel()));
    all
}
