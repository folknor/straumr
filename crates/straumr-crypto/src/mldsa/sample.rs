//! FIPS 204 Algorithms 29 to 34, adapted from purecrypto.
use super::*;
use crate::hash::Shake128;
use crate::hash::batches::{fill_each, squeeze_each};
use core::ops::ControlFlow;
use poly::mask;

const CHALLENGE_BYTES: usize = 2 * Shake256::BLOCK_LEN;

/// The whole matrix, row by row.
pub(super) fn matrix(rho: &[u8], p: Params) -> Vec<Ntt> {
    let mut entries = Vec::with_capacity(p.k * p.l);
    entries.resize_with(p.k * p.l, Ntt::zero);
    matrix_entries(rho, p, 0, &mut entries);
    entries
}

/// Consecutive entries of the matrix, row by row, from the one at `first` on.
pub(super) fn matrix_entries(rho: &[u8], p: Params, first: usize, out: &mut [Ntt]) {
    squeeze_each::<Shake128, 34, { Shake128::BLOCK_LEN }, _>(
        |at, message| {
            let at = first + at;
            message[..32].copy_from_slice(rho);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the matrix has at most seven columns and eight rows"
            )]
            message[32..].copy_from_slice(&[(at % p.l) as u8, (at / p.l) as u8]);
        },
        out.iter_mut().map(|entry| {
            let mut i = 0;
            move |block: &[u8; Shake128::BLOCK_LEN]| {
                for &[a, b, c] in block.as_chunks::<3>().0 {
                    let v = i32::from_le_bytes([a, b, c & 127, 0]);
                    if v < Q {
                        entry.0[i] = v;
                        i += 1;
                        if i == N {
                            return ControlFlow::Break(());
                        }
                    }
                }
                ControlFlow::Continue(())
            }
        }),
    );
}

// v % 5 for a secret v below 15. The operator can become a division, whose
// time depends on its operands on some CPUs, when the compiler optimizes for
// size or not at all.
const fn mod5(v: i32) -> i32 {
    v - 5 * ((205 * v) >> 10)
}

fn seeded(seed: &[u8; 64], nonce: u16, message: &mut [u8; 66]) {
    message[..64].copy_from_slice(seed);
    message[64..].copy_from_slice(&nonce.to_le_bytes());
}

// Key generation only. The acceptance pattern is independent of the
// retained coefficients for uniform nibbles. Timing exposes that pattern,
// or what is left of it where several polynomials are sampled at once.
pub(super) fn noise(seed: &[u8; 64], eta: Eta, out: &mut [Poly]) {
    squeeze_each::<Shake256, 66, { Shake256::BLOCK_LEN }, _>(
        |at, message| {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the noise vector has k + l entries, at most 15"
            )]
            seeded(seed, at as u16, message);
        },
        out.iter_mut().map(|poly| {
            let mut i = 0;
            move |block: &[u8; Shake256::BLOCK_LEN]| {
                for &byte in block {
                    for v in [byte & 15, byte >> 4] {
                        let sample = match eta {
                            Eta::Two if v < 15 => Some(mod5(i32::from(v))),
                            Eta::Four if v < 9 => Some(i32::from(v)),
                            Eta::Two | Eta::Four => None,
                        };
                        if let Some(value) = sample {
                            poly.0[i] = eta.value() - value;
                            i += 1;
                            if i == N {
                                return ControlFlow::Break(());
                            }
                        }
                    }
                }
                ControlFlow::Continue(())
            }
        }),
    );
}

pub(super) fn masks(p: Params, seed: &super::MaskSeed, nonce: u16, out: &mut [Poly]) {
    let mut buf = Zeroizing::new([[0; Z_MAX_BYTES]; L_MAX]);
    let packed = &mut buf[..out.len()];
    fill_each::<Shake256, 66, { Shake256::BLOCK_LEN }>(
        |at, message| {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the mask vector has l entries, at most seven"
            )]
            seeded(&seed.0, nonce + at as u16, message);
        },
        packed.iter_mut().map(|bytes| &mut bytes[..p.z_bytes()]),
    );
    for (v, bytes) in out.iter_mut().zip(packed) {
        v.unpack_z(&bytes[..p.z_bytes()], p);
    }
}

#[derive(Debug)]
pub(super) struct Exhausted;

pub(super) fn challenge(seed: &[u8], tau: u8, c: &mut Poly) -> Result<(), Exhausted> {
    let mut bytes = Zeroizing::new([0; CHALLENGE_BYTES]);
    shake(&[seed], &mut bytes[..]);
    from_bytes(&bytes, tau, c)
}

// A rejected candidate's commitment stays secret. Scan two full SHAKE
// blocks (including eight sign bytes) and touch every possible destination
// in public order. A missing selection sticks even if a later round finds
// a usable byte. Only exhaustion may be released before the norm checks.
fn from_bytes(bytes: &[u8; CHALLENGE_BYTES], tau: u8, c: &mut Poly) -> Result<(), Exhausted> {
    c.0.fill(0);
    let mut cursor = 8u32;
    let mut failed = 0;
    for (round, i) in (N - usize::from(tau)..N).enumerate() {
        let mut found = 0;
        let mut j = 0;
        for (pos, &byte) in (8u32..).zip(&bytes[8..]) {
            let keep = mask((pos >= cursor) & (usize::from(byte) <= i))
                .signed()
                .cast_unsigned()
                & !found;
            found |= keep;
            j |= keep & u32::from(byte);
            cursor ^= keep & (cursor ^ (pos + 1));
        }
        failed |= !found;
        let sign = 1 - 2 * i32::from((bytes[round / 8] >> (round % 8)) & 1);
        let mut old = 0;
        // The destination i is still empty. When j == i it receives
        // the sign directly. Otherwise it receives the old value at j.
        for (pos, slot) in c.0[..i].iter_mut().enumerate() {
            let take = mask(pos == j as usize).signed();
            old |= take & *slot;
            *slot ^= take & (*slot ^ sign);
        }
        c.0[i] = old | (mask(i == j as usize).signed() & sign);
    }
    if crate::ct::declassify(failed != 0) {
        Err(Exhausted)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::observed::at_every_level;
    use crate::hash::XofReader;
    use crate::hash::batches::tests::expect_both_widths;

    /// Reads a stream of its own, three bytes at a time.
    fn entry(rho: &[u8; 32], row: u8, column: u8) -> Vec<i32> {
        let mut xof = Shake128::new();
        xof.update(rho);
        xof.update(&[column, row]);
        let mut reader = xof.finalize_xof();
        let mut out = Vec::new();
        while out.len() < N {
            let mut bytes = [0; 4];
            reader.read(&mut bytes[..3]);
            let value = i32::from_le_bytes(bytes) & 0x7f_ffff;
            if value < Q {
                out.push(value);
            }
        }
        out
    }

    #[test]
    fn matrix_entries_match_separate_streams() {
        let rho = [0x5c; 32];
        let ran = at_every_level("ML-DSA matrix", || {
            for &set in ParameterSet::ALL {
                let p = set.params();
                let whole = matrix(&rho, p);
                assert_eq!(whole.len(), p.k * p.l);
                for (at, got) in whole.iter().enumerate() {
                    let [row, column] = [at / p.l, at % p.l].map(|x| u8::try_from(x).unwrap());
                    assert!(got.0[..] == entry(&rho, row, column), "{set:?} {at}");
                }
                // Not at the start of a row, and up to the end.
                let first = whole.len() - 5;
                let mut tail: [Ntt; 5] = core::array::from_fn(|_| Ntt::zero());
                matrix_entries(&rho, p, first, &mut tail);
                for (got, expected) in tail.iter().zip(&whole[first..]) {
                    assert!(got.0 == expected.0, "{set:?}");
                }
            }
        });
        expect_both_widths(&ran);
    }

    #[test]
    fn noise_matches_separate_streams() {
        let seed = [0x39; 64];
        let ran = at_every_level("ML-DSA noise", || {
            for &set in ParameterSet::ALL {
                let p = set.params();
                let mut out = vector(p.k + p.l, Poly::zero);
                noise(&seed, p.eta, &mut out);
                for (nonce, got) in (0u16..).zip(out.iter()) {
                    let mut bytes = [0; 5 * Shake256::BLOCK_LEN];
                    shake(&[&seed, &nonce.to_le_bytes()], &mut bytes);
                    let expected: Vec<i32> = bytes
                        .iter()
                        .flat_map(|byte| [byte % 16, byte / 16])
                        .map(i32::from)
                        .filter_map(|v| match p.eta {
                            Eta::Two => (v < 15).then_some(2 - v % 5),
                            Eta::Four => (v < 9).then_some(4 - v),
                        })
                        .take(N)
                        .collect();
                    assert!(got.0[..] == expected, "{set:?} {nonce}");
                }
            }
        });
        expect_both_widths(&ran);
    }

    #[test]
    fn masks_match_separate_streams() {
        let seed = MaskSeed(Zeroizing::new([0x71; 64]));
        // At l = 4 no batch needs eight lanes.
        for set in [ParameterSet::MlDsa65, ParameterSet::MlDsa87] {
            let ran = at_every_level("ML-DSA masks", || {
                let p = set.params();
                let mut out = vector(p.l, Poly::zero);
                for start in [0, 5746 - 6] {
                    masks(p, &seed, start, &mut out);
                    for (nonce, got) in (start..).zip(out.iter()) {
                        let mut bytes = alloc::vec![0; p.z_bytes()];
                        shake(&[&seed.0[..], &nonce.to_le_bytes()], &mut bytes);
                        let mut expected = Poly::zero();
                        expected.unpack_z(&bytes, p);
                        assert!(got.0 == expected.0, "{set:?} {nonce}");
                    }
                }
            });
            expect_both_widths(&ran);
        }
    }

    fn literal(bytes: &[u8; CHALLENGE_BYTES], tau: u8) -> Option<[i32; N]> {
        let mut out = [0; N];
        let mut values = bytes[8..].iter().copied().map(usize::from);
        let mut signs = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        for i in N - usize::from(tau)..N {
            let j = values.find(|&x| x <= i)?;
            out[i] = out[j];
            out[j] = if signs & 1 == 0 { 1 } else { -1 };
            signs >>= 1;
        }
        Some(out)
    }
    #[test]
    fn mod5_is_the_remainder_of_every_accepted_nibble() {
        for v in 0..15 {
            assert_eq!(mod5(v), v % 5, "{v}");
        }
    }
    #[test]
    fn sampler() {
        for tau in [39, 49, 60] {
            let mut last = [255; CHALLENGE_BYTES];
            let start = CHALLENGE_BYTES - usize::from(tau);
            last[start..].fill(0);
            let mut late = last;
            late[start] = 255;
            let mut same = last;
            for (i, x) in same[start..].iter_mut().enumerate() {
                *x = u8::try_from(N - usize::from(tau) + i).unwrap();
            }
            for bytes in [
                [0; CHALLENGE_BYTES],
                [255; CHALLENGE_BYTES],
                last,
                late,
                same,
            ]
            .into_iter()
            .chain((0..32).map(|n| {
                let mut bytes = [0; CHALLENGE_BYTES];
                shake(&[&[n]], &mut bytes);
                bytes
            })) {
                let mut c = Poly::zero();
                let result = from_bytes(&bytes, tau, &mut c);
                assert_eq!(result.ok().map(|()| c.0), literal(&bytes, tau));
            }
        }
    }
}
