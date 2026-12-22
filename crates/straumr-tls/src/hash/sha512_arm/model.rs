//! The vector operations of the SHA-512 kernel in plain Rust, under the names
//! and with the operand order of the intrinsics.
//!
//! The four SHA-512 instructions are written in the terms of FIPS 180-4, from
//! what each lane has to hold. Their equations were checked by reading against
//! the definitions in Arm's published architecture specification, and the
//! tests of an AArch64 build check them against the CPU.
#![allow(
    non_camel_case_types,
    reason = "the names of the intrinsics' own types"
)]

/// Lane 0 first.
pub(super) type uint64x2_t = [u64; 2];
pub(super) type uint8x16_t = [u8; 16];

fn ch(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (!x & z)
}

fn maj(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (x & z) ^ (y & z)
}

fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

fn sum(terms: &[u64]) -> u64 {
    terms.iter().fold(0, |sum, term| sum.wrapping_add(*term))
}

pub(super) fn vaddq_u64(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
    [sum(&[a[0], b[0]]), sum(&[a[1], b[1]])]
}

/// Two lanes of `[a0, a1, b0, b1]` from lane `N`.
pub(super) fn vextq_u64<const N: i32>(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t {
    const { assert!(N == 1, "the only offset the kernel uses") };
    [a[1], b[0]]
}

/// Reverses the bytes of each half.
pub(super) fn vrev64q_u8(a: uint8x16_t) -> uint8x16_t {
    core::array::from_fn(|i| a[i ^ 7])
}

/// The register read as two words, byte 0 the lowest of lane 0. That is little
/// endian on any host: `cpu.rs` grants no kernel on big-endian AArch64.
pub(super) fn vreinterpretq_u64_u8(a: uint8x16_t) -> uint64x2_t {
    let (words, _) = a.as_chunks::<8>();
    [u64::from_le_bytes(words[0]), u64::from_le_bytes(words[1])]
}

/// `SHA512H`: T1 of two rounds, the first in lane 1. `sum` is `h + K + W` of
/// each round, where the second round's `h` is the first's `g`.
pub(super) fn vsha512hq_u64(
    [sum1, sum0]: uint64x2_t,
    [f, g]: uint64x2_t,
    [d, e]: uint64x2_t,
) -> uint64x2_t {
    let first = sum(&[sum0, big_sigma1(e), ch(e, f, g)]);
    let new_e = sum(&[d, first]);
    [sum(&[sum1, big_sigma1(new_e), ch(new_e, e, f)]), first]
}

/// `SHA512H2`: the new `a` of two rounds, the first in lane 1, from their T1.
/// The upper lane of the second operand is not used.
pub(super) fn vsha512h2q_u64(
    [t1_second, t1_first]: uint64x2_t,
    [c, _]: uint64x2_t,
    [a, b]: uint64x2_t,
) -> uint64x2_t {
    let first = sum(&[t1_first, big_sigma0(a), maj(a, b, c)]);
    [
        sum(&[t1_second, big_sigma0(first), maj(first, a, b)]),
        first,
    ]
}

/// `SHA512SU0`: adds σ0 of the word that follows to each of two words. The
/// upper lane of the second operand is not used.
pub(super) fn vsha512su0q_u64([w0, w1]: uint64x2_t, [w2, _]: uint64x2_t) -> uint64x2_t {
    [sum(&[w0, small_sigma0(w1)]), sum(&[w1, small_sigma0(w2)])]
}

/// `SHA512SU1`: adds the words seven back, and σ1 of those two back.
pub(super) fn vsha512su1q_u64(
    partial: uint64x2_t,
    two_back: uint64x2_t,
    seven_back: uint64x2_t,
) -> uint64x2_t {
    core::array::from_fn(|i| sum(&[partial[i], small_sigma1(two_back[i]), seven_back[i]]))
}
