//! What the tests of straumr-tls cannot see through the public interface: which
//! AES-GCM kernel ran, how the crate behaves on a lesser CPU, whether a
//! signature used blinding of its own, and a private key that is wrong. Compiled
//! only under `straumr_probe`, which also lets the `STRAUMR_TEST_CPU` mask apply
//! outside unit tests (`cpu.rs`).
//!
//! Each function looks into one place and stands beside it. Nothing here
//! changes what the crate computes, except on the CPU it is told to stand for.

#[cfg(target_arch = "x86_64")]
pub use crate::cipher::{GcmBlocks, gcm_at_every_level};
pub use crate::cpu::levels::at_level;
pub use crate::rsa::{assert_fresh_blinding, rsa_key_without_primes};
