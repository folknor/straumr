//! AES-CTR and GHASH in one pass, one kernel for each architecture that has the
//! instructions for both.
#[cfg(target_arch = "aarch64")]
pub(super) mod arm;
#[cfg(target_arch = "x86_64")]
pub(super) mod x86;
