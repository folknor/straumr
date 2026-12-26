//! The arithmetic behind [`crate::ec::x25519`]: the GF(2²⁵⁵−19) field, and the
//! edwards25519 fixed-base comb that computes its public keys.

pub(crate) mod base_table;
pub(crate) mod field;
// The X25519 ladder's AVX-512 IFMA backend (runtime-dispatched).
#[cfg(target_arch = "x86_64")]
pub(crate) mod ifma;
pub(crate) mod point;

/// The kernels of the ladder and the comb, which are dispatched alike.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn backend() -> Option<crate::cpu::Avx512IfmaVl> {
    crate::cpu::Avx512IfmaVl::get()
}

/// The kernel both take in this process, for the bench instruments.
#[cfg(straumr_bench)]
pub(crate) fn bench_kernel() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    if backend().is_some() {
        return "avx512ifma";
    }
    "scalar"
}
