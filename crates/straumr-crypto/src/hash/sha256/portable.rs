use super::*;
use straumr_base::wipe::Zeroize;
/// Portable software SHA-256 compression of whole 64-byte blocks (the
/// constant-time fallback): fully unrolled rounds on rotating variable names,
/// with the message schedule kept in a 16-word ring computed just ahead of its
/// use. The ring holds message words (key material under HMAC) and is wiped
/// once per call; register copies and compiler spills are not covered.
pub(super) fn compress256_soft_blocks(state: &mut [u32; 8], data: &[[u8; 64]]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut w = [0u32; 16];
    for block in data {
        for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*chunk);
        }
        let (a0, b0, c0, d0, e0, f0, g0, h0) = (a, b, c, d, e, f, g, h);

        let kw = |t: usize| K256[t].wrapping_add(w[t]);
        rounds8!(round, [a, b, c, d, e, f, g, h], kw, 0);
        rounds8!(round, [a, b, c, d, e, f, g, h], kw, 8);
        for t in (16..64).step_by(16) {
            // Replaces `w[j]` (= W[t + j - 16]) with W[t + j] and returns
            // K[t + j] + W[t + j].
            let mut next = |j: usize| {
                let w15 = w[(j + 1) % 16];
                let w2 = w[(j + 14) % 16];
                let s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3);
                let s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10);
                w[j] = w[j]
                    .wrapping_add(s0)
                    .wrapping_add(w[(j + 9) % 16])
                    .wrapping_add(s1);
                K256[t + j].wrapping_add(w[j])
            };
            rounds8!(round, [a, b, c, d, e, f, g, h], next, 0);
            rounds8!(round, [a, b, c, d, e, f, g, h], next, 8);
        }

        a = a.wrapping_add(a0);
        b = b.wrapping_add(b0);
        c = c.wrapping_add(c0);
        d = d.wrapping_add(d0);
        e = e.wrapping_add(e0);
        f = f.wrapping_add(f0);
        g = g.wrapping_add(g0);
        h = h.wrapping_add(h0);
    }
    *state = [a, b, c, d, e, f, g, h];
    w.zeroize();
}
