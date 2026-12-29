//! Benchmark environment checks and arithmetic instruments.
//! Only benchmark builds and tests apply the `STRAUMR_TEST_CPU` mask.

pub use crate::cipher::ChaChaPoly1305Parts;
pub use crate::ec::P256Work;

/// Whether the `STRAUMR_TEST_CPU` of this process can be used. An instrument asks before it
/// measures: one that never needs to know the CPU would otherwise not notice a wrong mask.
///
/// # Errors
/// What is wrong with it.
pub fn check_environment() -> Result<(), &'static str> {
    crate::cpu::process::resolved().map(drop)
}
