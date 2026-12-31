//! Forward AES rounds on the vectors of any tier, for kernels that interleave
//! them with other work.

use super::Schedule;
use crate::cipher::wide_x86::{G, Lanes};
use crate::cpu;

/// Loads the forward schedule (`NR + 1` round keys at `rk`), broadcast.
#[inline(always)]
pub(in crate::cipher) fn enc_keys<V: Lanes, S: Schedule>(isa: V::Cpu, rk: &S) -> [V; 15] {
    {
        let mut k = [V::zero(isa); 15];
        for (i, ki) in k.iter_mut().enumerate().take(S::NR + 1) {
            *ki = V::splat(isa, cpu::from_array(&rk.keys()[i]));
        }
        k
    }
}

/// Keeps the instruction schedule round-major. Under register pressure
/// (eight state vectors, the round keys, counter constants, GHASH operands)
/// LLVM's machine scheduler otherwise reorders the independent AES chains
/// vector by vector, leaving only two or so in flight, and hoists the
/// stitched GHASH work out of the rounds; measured on Zen 5 that costs
/// 10-25% in CTR and GCM. A compiler fence emits no instruction but splits
/// the scheduling region, so each round's AES instructions (and the GHASH
/// step placed with it) stay together.
#[inline(always)]
pub(in crate::cipher) fn round_fence() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// The full forward cipher on `N` vectors.
#[inline(always)]
pub(in crate::cipher) fn encrypt_n<V: Lanes, S: Schedule, const N: usize>(
    isa: V::Cpu,
    b: &mut [V; G],
    k: &[V; 15],
) {
    for x in &mut b[..N] {
        *x = x.xor(isa, k[0]);
    }
    for kr in &k[1..S::NR] {
        for x in &mut b[..N] {
            *x = x.enc(isa, *kr);
        }
        round_fence();
    }
    for x in &mut b[..N] {
        *x = x.enc_last(isa, k[S::NR]);
    }
}
