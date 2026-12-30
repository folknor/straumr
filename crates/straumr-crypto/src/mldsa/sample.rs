//! FIPS 204 Algorithms 29 to 34, adapted from purecrypto.
use super::*;
use crate::hash::{Shake128, XofReader};
use poly::mask;

const CHALLENGE_BYTES: usize = 2 * Shake256::BLOCK_LEN;

pub(super) fn matrix(rho: &[u8], row: usize, column: usize, out: &mut Ntt) {
    let mut h = Shake128::new();
    h.update(rho);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the matrix has at most seven columns and eight rows"
    )]
    h.update(&[column as u8, row as u8]);
    let mut xof = h.finalize_xof();
    let mut block = [0; Shake128::BLOCK_LEN];
    let mut i = 0;
    loop {
        xof.read(&mut block);
        for &[a, b, c] in block.as_chunks::<3>().0 {
            let v = i32::from_le_bytes([a, b, c & 127, 0]);
            if v < Q {
                out.0[i] = v;
                i += 1;
                if i == N {
                    return;
                }
            }
        }
    }
}

// v % 5 for a secret v below 15. The operator can become a division, whose
// time depends on its operands on some CPUs, when the compiler optimizes for
// size or not at all.
const fn mod5(v: i32) -> i32 {
    v - 5 * ((205 * v) >> 10)
}

// Key generation only. The acceptance pattern is independent of the
// retained coefficients for uniform nibbles. Timing exposes that pattern.
pub(super) fn noise(seed: &[u8], eta: Eta, nonce: u16, out: &mut Poly) {
    let mut h = Shake256::new();
    h.update(seed);
    h.update(&nonce.to_le_bytes());
    let mut xof = h.finalize_xof();
    let mut block = Zeroizing::new([0; Shake256::BLOCK_LEN]);
    let mut i = 0;
    loop {
        xof.read(&mut block[..]);
        for &byte in &block[..] {
            for v in [byte & 15, byte >> 4] {
                let sample = match eta {
                    Eta::Two if v < 15 => Some(mod5(i32::from(v))),
                    Eta::Four if v < 9 => Some(i32::from(v)),
                    Eta::Two | Eta::Four => None,
                };
                if let Some(value) = sample {
                    out.0[i] = eta.value() - value;
                    i += 1;
                    if i == N {
                        return;
                    }
                }
            }
        }
    }
}

pub(super) fn masks(p: Params, seed: &super::MaskSeed, nonce: u16, out: &mut [Poly]) {
    let mut buf = Zeroizing::new([0; Z_MAX_BYTES]);
    let bytes = &mut buf[..p.z_bytes()];
    for (j, v) in out.iter_mut().enumerate() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the mask vector has l entries, at most seven"
        )]
        shake(&[&seed.0[..], &(nonce + j as u16).to_le_bytes()], bytes);
        v.unpack_z(bytes, p);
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
