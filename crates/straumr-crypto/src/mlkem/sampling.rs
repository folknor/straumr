//! ML-KEM matrix and noise streams. The indices are bounded by the rank (at most four).
#![allow(
    clippy::cast_possible_truncation,
    reason = "at most 16 matrix entries and nine noise streams"
)]
use super::poly::{self, N, Ntt, Poly};
use crate::Zeroizing;
use crate::hash::batches::{Batch, plan};
#[cfg(target_arch = "x86_64")]
use crate::hash::keccak_batch::{KeccakXn, LANES, LANES8, Permute};
use crate::hash::{ExtendableOutput, Shake128, XofReader, shake256};

/// SHAKE128 rate, the matrix-XOF squeeze block (divisible by 3).
const XOF_BLOCK: usize = Shake128::BLOCK_LEN;

#[derive(Clone, Copy)]
pub(super) enum Orientation {
    Normal,
    Transposed,
}

impl Orientation {
    fn suffix<const K: usize>(self, at: usize) -> (u8, u8) {
        let (i, j) = ((at / K) as u8, (at % K) as u8);
        match self {
            Self::Normal => (j, i),
            Self::Transposed => (i, j),
        }
    }
}

fn matrix_input(seed: &[u8; 32], x: u8, y: u8) -> [u8; 34] {
    let mut msg = [0; 34];
    msg[..32].copy_from_slice(seed);
    msg[32..].copy_from_slice(&[x, y]);
    msg
}

/// Rejection-samples one matrix entry from `SHAKE128(seed ‖ x ‖ y)`.
pub(super) fn gen_matrix_entry(seed: &[u8; 32], x: u8, y: u8, out: &mut Ntt) {
    let mut xof = Shake128::new();
    xof.update(&matrix_input(seed, x, y));
    let mut reader = xof.finalize_xof();
    let mut ctr = 0;
    let mut block = [0u8; XOF_BLOCK];
    while ctr < N {
        reader.read(&mut block);
        ctr += poly::rej_uniform(&mut out.c[ctr..], &block);
    }
}

#[cfg(target_arch = "x86_64")]
fn gen_matrix_batched<P: Permute<L>, const K: usize, const L: usize>(
    kernel: P,
    seed: &[u8; 32],
    orientation: Orientation,
    a: &mut [[Ntt; K]; K],
    done: usize,
) {
    let msgs: [[u8; 34]; L] = core::array::from_fn(|l| {
        let (x, y) = orientation.suffix::<K>(done + l);
        matrix_input(seed, x, y)
    });
    let msgs_ref: [&[u8]; L] = core::array::from_fn(|l| &msgs[l][..]);
    let mut xof = KeccakXn::shake128(kernel, msgs_ref);
    let mut blocks = [[0u8; XOF_BLOCK]; L];
    let mut ctrs = [0usize; L];
    while ctrs.iter().any(|&c| c < N) {
        xof.squeeze_blocks(&mut blocks);
        for (l, ctr) in ctrs.iter_mut().enumerate() {
            if *ctr < N {
                let (i, j) = ((done + l) / K, (done + l) % K);
                *ctr += poly::rej_uniform(&mut a[i][j].c[*ctr..], &blocks[l]);
            }
        }
    }
}

/// Generates the public matrix `Â` (or its transpose) by rejection sampling a
/// SHAKE128 stream per entry. `Â[i][j]` absorbs `ρ ‖ j ‖ i` (or `ρ ‖ i ‖ j`
/// when transposed), matching the FIPS 203 / pq-crystals ordering.
///
/// On x86_64 the K² independent streams are squeezed through the widest
/// available Keccak kernel - eight at a time on AVX-512, then four on AVX2,
/// then a scalar remainder (byte-identical output). The seed and the
/// rejection-sampling control flow are public (`ρ` is serialized into `ek`).
pub(super) fn gen_matrix<const K: usize>(
    seed: &[u8; 32],
    orientation: Orientation,
) -> [[Ntt; K]; K] {
    let mut a = [[Ntt::zero(); K]; K];
    for (at, batch) in plan(K * K) {
        match batch {
            #[cfg(target_arch = "x86_64")]
            Batch::Eight(kernel) => {
                gen_matrix_batched::<_, K, LANES8>(kernel, seed, orientation, &mut a, at);
            }
            #[cfg(target_arch = "x86_64")]
            Batch::Four(kernel) => {
                gen_matrix_batched::<_, K, LANES>(kernel, seed, orientation, &mut a, at);
            }
            Batch::One => {
                let (x, y) = orientation.suffix::<K>(at);
                gen_matrix_entry(seed, x, y, &mut a[at / K][at % K]);
            }
        }
    }
    a
}

fn noise_input(seed: &[u8; 32], nonce: u8, input: &mut [u8; 33]) {
    input[..32].copy_from_slice(seed);
    input[32] = nonce;
}

// Both parameter sets use η₁ = η₂ = 2. The required 128 bytes fit in
// one SHAKE256 rate block (136 bytes).
pub(super) fn getnoise(seed: &[u8; 32], nonce: u8) -> Poly {
    let mut input = Zeroizing::new([0; 33]);
    noise_input(seed, nonce, &mut input);
    let mut buf = Zeroizing::new([0; 128]);
    shake256(&input[..], &mut buf[..]);
    poly::cbd2(&buf)
}

#[cfg(target_arch = "x86_64")]
fn getnoise_xn<P: Permute<L>, const L: usize>(
    kernel: P,
    seed: &[u8; 32],
    base: u8,
    out: &mut [Poly; L],
) {
    let mut msgs = Zeroizing::new([[0; 33]; L]);
    for (l, msg) in msgs.iter_mut().enumerate() {
        noise_input(seed, base + l as u8, msg);
    }
    let refs: [&[u8]; L] = core::array::from_fn(|l| &msgs[l][..]);
    let mut xof = KeccakXn::shake256(kernel, refs);
    let mut blocks = Zeroizing::new([[0; crate::hash::Shake256::BLOCK_LEN]; L]);
    xof.squeeze_blocks(&mut blocks);
    for (p, block) in out.iter_mut().zip(blocks.iter()) {
        *p = poly::cbd2(block.first_chunk().unwrap());
    }
}

/// Both key generation and encryption start with 2K consecutive PRF streams.
/// Encryption also needs one final scalar stream, with nonce 2K.
pub(super) fn fill_noise(seed: &[u8; 32], out: &mut [Poly]) {
    for (at, batch) in plan(out.len()) {
        match batch {
            #[cfg(target_arch = "x86_64")]
            Batch::Eight(kernel) => getnoise_xn(
                kernel,
                seed,
                at as u8,
                out[at..].first_chunk_mut::<LANES8>().unwrap(),
            ),
            #[cfg(target_arch = "x86_64")]
            Batch::Four(kernel) => getnoise_xn(
                kernel,
                seed,
                at as u8,
                out[at..].first_chunk_mut::<LANES>().unwrap(),
            ),
            Batch::One => out[at] = getnoise(seed, at as u8),
        }
    }
}
