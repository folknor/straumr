//! The arithmetic behind [`crate::ec::x25519`]: the GF(2²⁵⁵−19) field, and the
//! edwards25519 fixed-base comb that computes its public keys.

use crate::kernels::Selection;

/// Montgomery ladder coefficient (A - 2) / 4.
pub(super) const A24: u64 = 121665;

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

/// What both run on.
pub(crate) fn selected() -> Selection {
    #[cfg(target_arch = "x86_64")]
    {
        Selection::of(backend())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Selection::Portable
    }
}
