//! SHA-512 compression with the Arm instructions of FEAT_SHA512, after Simon
//! Tatham's `crypto/sha512-neon.c` in PuTTY (MIT, see NOTICE).
//!
//! Each instruction does half of the work of two rounds or of two words of the
//! message schedule. Lane 0 is written first below, so a vector named `ab` is
//! `[a, b]`.
//!
//! No CPU we develop on has the instructions. In tests on another architecture
//! this file is compiled over `model`, which has them in plain Rust under the
//! names of the intrinsics, so the same source is compared with FIPS 180-4
//! there. On AArch64 the tests compare the intrinsics with the model.
use super::K512;
use crate::cpu;

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::{
    uint64x2_t, vaddq_u64, vextq_u64, vreinterpretq_u64_u8, vrev64q_u8, vsha512h2q_u64,
    vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64,
};
#[cfg(not(target_arch = "aarch64"))]
use model::{
    uint64x2_t, vaddq_u64, vextq_u64, vreinterpretq_u64_u8, vrev64q_u8, vsha512h2q_u64,
    vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64,
};

#[cfg(test)]
mod model;

#[cfg(target_arch = "aarch64")]
cpu::entry! { ArmSha512 => @SHA512_ARM_COMPRESS512_BLOCKS
    /// SHA-512 compression of the whole 128-byte blocks of `data`. The state
    /// is loaded and stored once, however many there are.
    pub(super) fn compress512_blocks(state: &mut [u64; 8], data: &[[u8; 128]]) = compress512;
}

/// The round constants: two for each step, eight steps for each time round the
/// message window.
const K: &[[[u64; 2]; 8]; 5] = K512
    .as_chunks::<2>()
    .0
    .as_chunks::<8>()
    .0
    .first_chunk()
    .unwrap();

/// The working variables, `[ab, cd, ef, gh]`.
type State = [uint64x2_t; 4];

/// Two big-endian message words.
#[inline]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha3"))]
fn load(bytes: &[u8; 16]) -> uint64x2_t {
    vreinterpretq_u64_u8(vrev64q_u8(cpu::from_array(bytes)))
}

/// `[W[t], W[t + 1]]`, from the pairs of words that start 16, 14, 8, 6 and 2
/// words before `W[t]`:
/// `W[t] = σ1(W[t - 2]) + W[t - 7] + σ0(W[t - 15]) + W[t - 16]`.
#[inline]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha3"))]
fn schedule(
    w16: uint64x2_t,
    w14: uint64x2_t,
    w8: uint64x2_t,
    w6: uint64x2_t,
    w2: uint64x2_t,
) -> uint64x2_t {
    // [W[t - 7], W[t - 6]] straddles two pairs.
    let w7 = vextq_u64::<1>(w8, w6);
    // `su0` adds σ0 of the word behind each word of `w16`, `su1` the rest.
    vsha512su1q_u64(vsha512su0q_u64(w16, w14), w2, w7)
}

/// Rounds `t` and `t + 1`, with `kw = [K[t] + W[t], K[t + 1] + W[t + 1]]`.
///
/// Two rounds move `ab` to `cd` and `ef` to `gh`, so the new state is
/// `[new ab, ab, new ef, ef]`. After four calls each value is back in its
/// place, so in unrolled code the moves can be mere renaming.
#[inline]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha3"))]
fn two_rounds([ab, cd, ef, gh]: State, kw: uint64x2_t) -> State {
    // The first round is in lane 1, where `h` is: [g + kw[1], h + kw[0]].
    let sum = vaddq_u64(vextq_u64::<1>(kw, kw), gh);
    let de = vextq_u64::<1>(cd, ef);
    let fg = vextq_u64::<1>(ef, gh);
    // `h` adds Σ1 and Ch, which gives T1 of the second and the first round. It
    // works out the first round's new `e` for the second from the `d` in `de`.
    let t1 = vsha512hq_u64(sum, fg, de);
    // `h2` adds Σ0 and Maj: the second and the first round's new `a`.
    let new_ab = vsha512h2q_u64(t1, cd, ab);
    // [c, d] + T1: the second and the first round's new `e`.
    [new_ab, ab, vaddq_u64(cd, t1), ef]
}

/// The kernel, over whole 128-byte blocks.
///
/// The message window is eight named registers and every step is written out,
/// so nothing is indexed by the round.
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha3"))]
pub(super) fn compress512(state: &mut [u64; 8], data: &[[u8; 128]]) {
    let [first, later @ ..] = K;
    let pairs = state.as_chunks_mut::<2>().0;
    let mut s: State = [
        cpu::from_array(&pairs[0]),
        cpu::from_array(&pairs[1]),
        cpu::from_array(&pairs[2]),
        cpu::from_array(&pairs[3]),
    ];
    for block in data {
        let before = s;
        let bytes = block.as_chunks::<16>().0;

        // Two rounds on the words in `$w`.
        macro_rules! rounds {
            ($w:ident, $k:expr) => {
                s = two_rounds(s, vaddq_u64($w, cpu::from_array(&$k)));
            };
        }
        let mut w0 = load(&bytes[0]);
        rounds!(w0, first[0]);
        let mut w1 = load(&bytes[1]);
        rounds!(w1, first[1]);
        let mut w2 = load(&bytes[2]);
        rounds!(w2, first[2]);
        let mut w3 = load(&bytes[3]);
        rounds!(w3, first[3]);
        let mut w4 = load(&bytes[4]);
        rounds!(w4, first[4]);
        let mut w5 = load(&bytes[5]);
        rounds!(w5, first[5]);
        let mut w6 = load(&bytes[6]);
        rounds!(w6, first[6]);
        let mut w7 = load(&bytes[7]);
        rounds!(w7, first[7]);

        for k in later {
            // `$w` holds the oldest words and gets the next ones.
            macro_rules! next {
                ($w:ident, $w14:ident, $w8:ident, $w6:ident, $w2:ident, $k:expr) => {
                    $w = schedule($w, $w14, $w8, $w6, $w2);
                    rounds!($w, $k);
                };
            }
            next!(w0, w1, w4, w5, w7, k[0]);
            next!(w1, w2, w5, w6, w0, k[1]);
            next!(w2, w3, w6, w7, w1, k[2]);
            next!(w3, w4, w7, w0, w2, k[3]);
            next!(w4, w5, w0, w1, w3, k[4]);
            next!(w5, w6, w1, w2, w4, k[5]);
            next!(w6, w7, w2, w3, w5, k[6]);
            next!(w7, w0, w3, w4, w6, k[7]);
        }

        s = [
            vaddq_u64(s[0], before[0]),
            vaddq_u64(s[1], before[1]),
            vaddq_u64(s[2], before[2]),
            vaddq_u64(s[3], before[3]),
        ];
    }
    cpu::to_array(&mut pairs[0], s[0]);
    cpu::to_array(&mut pairs[1], s[1]);
    cpu::to_array(&mut pairs[2], s[2]);
    cpu::to_array(&mut pairs[3], s[3]);
}

// These compare the individual instructions directly with the model.
#[cfg(all(test, target_arch = "aarch64"))]
impl crate::cpu::observed::Expected {
    pub(crate) const SHA512_ARM_CHECK_PARTS: () = ();
    pub(crate) const SHA512_ARM_CHECK_INSTRUCTIONS: () = ();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Calls `check` with words that carry, words that do not, single bits and
    /// pseudorandom ones.
    fn with_words<const N: usize>(mut check: impl FnMut([u64; N])) {
        for word in [0, u64::MAX, 0xaaaa_aaaa_aaaa_aaaa, 0x5555_5555_5555_5555] {
            check([word; N]);
        }
        for bit in 0..64 * N {
            let mut words = [0; N];
            words[bit / 64] = 1 << (bit % 64);
            check(words);
            check(words.map(|w: u64| !w));
        }
        let mut s = straumr_test_support::random::Stream::seeded(0x0123_4567_89ab_cdef);
        for _ in 0..1000 {
            check(core::array::from_fn(|_| s.word()));
        }
    }

    fn words(v: uint64x2_t) -> [u64; 2] {
        let mut out = [0; 2];
        cpu::to_array(&mut out, v);
        out
    }

    /// The three parts of the kernel against FIPS 180-4, one round and one
    /// word at a time.
    #[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha3"))]
    fn check_parts() {
        let bytes: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(
            words(load(&bytes)),
            [0x0001_0203_0405_0607, 0x0809_0a0b_0c0d_0e0f]
        );

        with_words(|w: [u64; 16]| {
            let next = |t: usize, w2: u64| {
                let (x, y) = (w[t + 1], w2);
                (y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6))
                    .wrapping_add(w[t + 9])
                    .wrapping_add(x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7))
                    .wrapping_add(w[t])
            };
            let want = [next(0, w[14]), next(1, w[15])];
            let pair = |i: usize| cpu::from_array(&[w[i], w[i + 1]]);
            let got = schedule(pair(0), pair(2), pair(8), pair(10), pair(14));
            assert_eq!(words(got), want, "schedule of {w:x?}");
        });

        with_words(|input: [u64; 10]| {
            let [
                mut a,
                mut b,
                mut c,
                mut d,
                mut e,
                mut f,
                mut g,
                mut h,
                kw @ ..,
            ] = input;
            for kw in kw {
                let t1 = h
                    .wrapping_add(e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41))
                    .wrapping_add((e & f) ^ (!e & g))
                    .wrapping_add(kw);
                let t2 = (a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39))
                    .wrapping_add((a & b) ^ (a & c) ^ (b & c));
                (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
                (d, c, b, a) = (c, b, a, t1.wrapping_add(t2));
            }
            let pair = |i: usize| cpu::from_array(&[input[i], input[i + 1]]);
            let got = two_rounds([pair(0), pair(2), pair(4), pair(6)], pair(8));
            assert_eq!(
                got.map(words),
                [[a, b], [c, d], [e, f], [g, h]],
                "two rounds on {input:x?}"
            );
        });
    }

    /// Every operation the kernel uses against the model of it. What passes
    /// over the model on another architecture is the kernel that runs here
    /// only if the two agree.
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "sha3")]
    fn check_instructions() {
        with_words(|[a, b, c, d, e, f]: [u64; 6]| {
            let (x, y, z) = ([a, b], [c, d], [e, f]);
            let (vx, vy, vz): (uint64x2_t, uint64x2_t, uint64x2_t) = (
                cpu::from_array(&x),
                cpu::from_array(&y),
                cpu::from_array(&z),
            );
            assert_eq!(words(vaddq_u64(vx, vy)), model::vaddq_u64(x, y), "add");
            assert_eq!(
                words(vextq_u64::<1>(vx, vy)),
                model::vextq_u64::<1>(x, y),
                "ext"
            );
            let mut bytes = [0; 16];
            cpu::to_array(&mut bytes, vx);
            assert_eq!(
                words(load(&bytes)),
                model::vreinterpretq_u64_u8(model::vrev64q_u8(bytes)),
                "rev64"
            );
            assert_eq!(
                words(vsha512hq_u64(vx, vy, vz)),
                model::vsha512hq_u64(x, y, z),
                "sha512h"
            );
            assert_eq!(
                words(vsha512h2q_u64(vx, vy, vz)),
                model::vsha512h2q_u64(x, y, z),
                "sha512h2"
            );
            assert_eq!(
                words(vsha512su0q_u64(vx, vy)),
                model::vsha512su0q_u64(x, y),
                "sha512su0"
            );
            assert_eq!(
                words(vsha512su1q_u64(vx, vy, vz)),
                model::vsha512su1q_u64(x, y, z),
                "sha512su1"
            );
        });
    }

    #[cfg(target_arch = "aarch64")]
    cpu::entry! { ArmSha512 => @SHA512_ARM_CHECK_PARTS fn check_parts_here() = check_parts; }
    #[cfg(target_arch = "aarch64")]
    cpu::entry! { ArmSha512 => @SHA512_ARM_CHECK_INSTRUCTIONS fn check_instructions_here() = check_instructions; }

    #[cfg(not(target_arch = "aarch64"))]
    #[test]
    fn parts_match_the_standard_over_the_model() {
        check_parts();
    }

    /// `scripts/ci_required_tests.py` requires this one on macOS.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn instructions_match_the_model_and_the_standard() {
        let isa = cpu::granted("sha512 instructions vs model", cpu::ArmSha512::get());
        if isa.is_none() {
            return;
        }
        check_instructions_here(isa.unwrap());
        check_parts_here(isa.unwrap());
    }
}
