//! The benchmark instruments' report of which kernels this process
//! dispatches to, read once outside the measured window. Compiled only under
//! `straumr_bench`, which also lets the `STRAUMR_TEST_CPU` mask apply outside
//! tests (`cpu.rs`).

use alloc::vec::Vec;

/// The kernel each accelerated primitive dispatches to in this process, as
/// (primitive, kernel) pairs, under the active CPU profile and any
/// `STRAUMR_TEST_CPU` mask. Each pair comes from the dispatcher's own probe,
/// so it names what a call would run, not what the CPU advertises. Kernels
/// are for long inputs; short ones may still take a scalar tail.
///
/// Primitives: `aes`, `ghash`, `gcm`, `chacha20`, `poly1305`,
/// `chacha20poly1305`, `sha1`, `sha256`, `sha512` (also SHA-384) and
/// `keccak_x4` (ML-KEM's multi-lane SHAKE).
#[must_use]
pub fn kernels() -> Vec<(&'static str, &'static str)> {
    let mut all = Vec::new();
    all.extend(crate::cipher::bench_kernels());
    all.extend(crate::hash::bench_kernels());
    all
}
