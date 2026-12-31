//! ML-KEM matrix and noise streams. The indices are bounded by the rank (at most four).
#![allow(
    clippy::cast_possible_truncation,
    reason = "at most 16 matrix entries and nine noise streams"
)]
use super::poly::{self, N, Ntt, Poly};
use crate::hash::batches::{fill_each, squeeze_each};
use crate::hash::{ExtendableOutput, Shake128, Shake256};
use core::ops::ControlFlow;
use straumr_base::wipe::Zeroizing;

/// SHAKE128 rate, the matrix-XOF squeeze block (divisible by 3).
const XOF_BLOCK: usize = Shake128::BLOCK_LEN;

/// What encryption takes at rank four: two vectors and one polynomial.
const NOISE_STREAMS: usize = 9;

#[derive(Clone, Copy)]
pub(super) enum Orientation {
    Normal,
    Transposed,
}

impl Orientation {
    fn suffix<const K: usize>(self, at: usize) -> [u8; 2] {
        let (i, j) = ((at / K) as u8, (at % K) as u8);
        match self {
            Self::Normal => [j, i],
            Self::Transposed => [i, j],
        }
    }
}

/// Generates the public matrix `Â` (or its transpose) by rejection sampling a
/// SHAKE128 stream per entry. `Â[i][j]` absorbs `ρ ‖ j ‖ i` (or `ρ ‖ i ‖ j`
/// when transposed), matching the FIPS 203 / pq-crystals ordering. The seed and the
/// rejection-sampling control flow are public (`ρ` is serialized into `ek`).
pub(super) fn gen_matrix<const K: usize>(
    seed: &[u8; 32],
    orientation: Orientation,
) -> [[Ntt; K]; K] {
    let mut a = [[Ntt::zero(); K]; K];
    squeeze_each::<Shake128, 34, XOF_BLOCK, _>(
        |at, message| {
            message[..32].copy_from_slice(seed);
            message[32..].copy_from_slice(&orientation.suffix::<K>(at));
        },
        a.as_flattened_mut().iter_mut().map(|entry| {
            let mut filled = 0;
            move |block: &[u8; XOF_BLOCK]| {
                filled += poly::rej_uniform(&mut entry.c[filled..], block);
                if filled < N {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            }
        }),
    );
    a
}

/// The noise polynomials with the nonces from zero on. Encryption has a `last` one beside
/// its two vectors. Both parameter sets use η₁ = η₂ = 2, which takes 128 bytes.
pub(super) fn fill_noise(seed: &[u8; 32], vectors: &mut [Poly], last: Option<&mut Poly>) {
    let mut bytes = Zeroizing::new([[0; 128]; NOISE_STREAMS]);
    let bytes = &mut bytes[..vectors.len() + usize::from(last.is_some())];
    fill_each::<Shake256, 33, { Shake256::BLOCK_LEN }>(
        |nonce, message| {
            message[..32].copy_from_slice(seed);
            message[32] = nonce as u8;
        },
        bytes.iter_mut().map(|bytes| &mut bytes[..]),
    );
    for (poly, bytes) in vectors.iter_mut().chain(last).zip(bytes) {
        *poly = poly::cbd2(bytes);
    }
}
