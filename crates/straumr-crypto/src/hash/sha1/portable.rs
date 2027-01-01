use super::*;
use straumr_base::wipe::Zeroize;
/// Portable software SHA-1 compression (the constant-time fallback). The
/// schedule holds message words (key material under HMAC) and is wiped;
/// register copies and compiler spills are not covered.
pub(super) fn compress_soft(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (word, chunk) in w.iter_mut().take(16).zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;

    // Round `i`: `t = rotl(a, 5) + f(b, c, d) + e + k + w[i]`, then
    // `(a, b, c, d, e) = (t, a, rotl(b, 30), c, d)`. The new `a` is written
    // over the old `e`, `b` is rotated in place, and the next round is called
    // with the names rotated `(a, b, c, d, e) -> (e, a, b, c, d)`; five rounds
    // bring them back round, and each 20-round stage is four such groups, so
    // the stage function and constant are fixed per macro call rather than
    // selected by a per-round `match`.
    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $k:expr, $i:expr) => {
            $e = $a
                .rotate_left(5)
                .wrapping_add($f!($b, $c, $d))
                .wrapping_add($e)
                .wrapping_add($k)
                .wrapping_add(w[$i]);
            $b = $b.rotate_left(30);
        };
    }
    macro_rules! round5 {
        ($f:ident, $k:expr, $i:expr) => {
            round!(a, b, c, d, e, $f, $k, $i);
            round!(e, a, b, c, d, $f, $k, $i + 1);
            round!(d, e, a, b, c, $f, $k, $i + 2);
            round!(c, d, e, a, b, $f, $k, $i + 3);
            round!(b, c, d, e, a, $f, $k, $i + 4);
        };
    }
    macro_rules! stage {
        ($f:ident, $k:expr, $i:expr) => {
            round5!($f, $k, $i);
            round5!($f, $k, $i + 5);
            round5!($f, $k, $i + 10);
            round5!($f, $k, $i + 15);
        };
    }
    // `Ch`, `Parity`, `Maj`, `Parity`.
    macro_rules! ch {
        ($b:ident, $c:ident, $d:ident) => {
            $d ^ ($b & ($c ^ $d))
        };
    }
    macro_rules! parity {
        ($b:ident, $c:ident, $d:ident) => {
            $b ^ $c ^ $d
        };
    }
    macro_rules! maj {
        ($b:ident, $c:ident, $d:ident) => {
            ($b & $c) | ($d & ($b | $c))
        };
    }
    stage!(ch, K1[0], 0);
    stage!(parity, K1[1], 20);
    stage!(maj, K1[2], 40);
    stage!(parity, K1[3], 60);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    w.zeroize();
}
