//! Degree-255 polynomials over Z_q (q = 3329) - the arithmetic core of ML-KEM.
//!
//! Coefficients are held as signed `i16` (the pq-crystals layout): reductions
//! produce centered representatives and only the (de)serialization routines
//! force the canonical `[0, q)` range. Multiplication uses the Montgomery and
//! Barrett reductions and the length-256 negacyclic NTT. Secret coefficients
//! do not control branches or memory addresses. The canonical encoding check
//! and rejection sampling operate on public values.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use crate::ct::barrier::mask_from_bit;

/// The polynomial degree (number of coefficients).
pub(super) const N: usize = 256;
/// Bytes per `ByteEncode₁₂` polynomial.
pub(super) const POLYBYTES: usize = N * 12 / 8;
/// The modulus `q`.
pub(super) const Q: i16 = 3329;
const Q32: i32 = Q as i32;
/// `q⁻¹ mod 2¹⁶`.
const QINV: i32 = 62209;

/// Montgomery NTT twiddle factors (`ζ^brv(i)·2¹⁶ mod q`, centered).
const ZETAS: [i16; 128] = {
    // FIPS 203, Algorithm 9. Store successive powers of 17 at their
    // seven-bit reversed indices (bit reversal is its own inverse).
    let mut table = [0; 128];
    let mut power = (1 << 16) % Q32;
    let mut i = 0_usize;
    while i < 128 {
        let index = i.reverse_bits() >> (usize::BITS - 7);
        table[index] = if power > Q32 / 2 { power - Q32 } else { power } as i16;
        power = power * 17 % Q32;
        i += 1;
    }
    table
};

/// Montgomery reduction: returns `a·2⁻¹⁶ mod q` in `(-q, q)`.
#[inline]
fn montgomery_reduce(a: i32) -> i16 {
    let t = a.wrapping_mul(QINV) as i16 as i32;
    ((a - t * Q32) >> 16) as i16
}

/// Barrett reduction: returns a representative of `a mod q` in `(-q/2, q/2]`.
#[inline]
fn barrett_reduce(a: i16) -> i16 {
    const V: i32 = 20159; // ((1<<26) + q/2) / q
    let t = ((V * a as i32 + (1 << 25)) >> 26) * Q32;
    (a as i32 - t) as i16
}

/// Montgomery multiplication of two field elements.
#[inline]
fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce(a as i32 * b as i32)
}

/// A polynomial: 256 coefficients in Z_q.
#[derive(Clone, Copy)]
pub(super) struct Polynomial<Form> {
    form: core::marker::PhantomData<Form>,
    pub(super) c: [i16; N],
}

#[derive(Clone, Copy)]
pub(super) enum Coefficients {}
#[derive(Clone, Copy)]
pub(super) enum Transform {}
#[derive(Clone, Copy)]
pub(super) enum ScaledProduct {}
pub(super) type Poly = Polynomial<Coefficients>;
pub(super) type Ntt = Polynomial<Transform>;
/// Pointwise multiplication introduces one factor of R⁻¹.
pub(super) type Product = Polynomial<ScaledProduct>;

impl<Form> Polynomial<Form> {
    /// The zero polynomial.
    pub(super) fn zero() -> Self {
        Self {
            c: [0; N],
            form: core::marker::PhantomData,
        }
    }

    /// `self += other`.
    pub(super) fn add(&mut self, other: &Self) {
        for i in 0..N {
            self.c[i] += other.c[i];
        }
    }

    /// `self = a - b`.
    pub(super) fn sub(&mut self, a: &Self, b: &Self) {
        for i in 0..N {
            self.c[i] = a.c[i] - b.c[i];
        }
    }

    /// Barrett-reduces every coefficient toward the centered range.
    pub(super) fn reduce(&mut self) {
        for c in &mut self.c {
            *c = barrett_reduce(*c);
        }
    }
}

impl Product {
    /// Converts each coefficient into the Montgomery domain (`·2¹⁶ mod q`),
    /// in place (mirrors pq-crystals' `poly_tomont`).
    pub(super) fn into_ntt(mut self) -> Ntt {
        const F: i16 = 1353; // 2³² mod q
        for c in &mut self.c {
            *c = montgomery_reduce(*c as i32 * F as i32);
        }
        Ntt {
            c: self.c,
            form: core::marker::PhantomData,
        }
    }
}

impl Poly {
    /// In-place forward NTT, leaving coefficients Barrett-reduced (matching
    /// pq-crystals' `poly_ntt`, so the result is safe to serialize).
    pub(super) fn ntt(mut self) -> Ntt {
        let r = &mut self.c;
        let mut k = 1;
        let mut len = 128;
        while len >= 2 {
            let mut start = 0;
            while start < 256 {
                let zeta = ZETAS[k];
                k += 1;
                let mut j = start;
                while j < start + len {
                    let t = fqmul(zeta, r[j + len]);
                    r[j + len] = r[j] - t;
                    r[j] += t;
                    j += 1;
                }
                start = j + len;
            }
            len >>= 1;
        }
        self.reduce();
        Ntt {
            c: self.c,
            form: core::marker::PhantomData,
        }
    }
}

impl Product {
    /// The inverse transform cancels the pointwise product's R⁻¹.
    pub(super) fn inv_ntt(mut self) -> Poly {
        // Fixed distances let the compiler vectorize each stage. There is
        // one twiddle per group, in reverse order from ZETAS[127] to [1].
        fn stage<const HALF: usize>(r: &mut [i16; N]) {
            let groups = N / (2 * HALF);
            let twiddles = ZETAS[groups..2 * groups].iter().rev();
            for (group, &zeta) in r.chunks_exact_mut(2 * HALF).zip(twiddles) {
                let (left, right) = group.split_at_mut(HALF);
                for (a, b) in left.iter_mut().zip(right) {
                    let t = *a;
                    *a = barrett_reduce(t + *b);
                    *b = fqmul(zeta, *b - t);
                }
            }
        }
        let r = &mut self.c;
        stage::<2>(r);
        stage::<4>(r);
        stage::<8>(r);
        stage::<16>(r);
        stage::<32>(r);
        stage::<64>(r);
        stage::<128>(r);
        const F: i16 = 1441; // mont² / 128
        for x in r {
            *x = fqmul(*x, F);
        }
        Poly {
            c: self.c,
            form: core::marker::PhantomData,
        }
    }
}

/// The NTT base-case multiply on a degree-1 polynomial pair modulo `X²−ζ`.
#[inline]
fn basemul(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    r[0] = fqmul(fqmul(a[1], b[1]), zeta) + fqmul(a[0], b[0]);
    r[1] = fqmul(a[0], b[1]) + fqmul(a[1], b[0]);
}

/// Pointwise product in the NTT domain: `r = a ∘ b`.
pub(super) fn poly_basemul(a: &Ntt, b: &Ntt) -> Product {
    let mut r = Product::zero();
    for i in 0..N / 4 {
        let z = ZETAS[64 + i];
        basemul(&mut r.c[4 * i..], &a.c[4 * i..], &b.c[4 * i..], z);
        basemul(
            &mut r.c[4 * i + 2..],
            &a.c[4 * i + 2..],
            &b.c[4 * i + 2..],
            -z,
        );
    }
    r
}

impl<Form> straumr_base::wipe::Zeroize for Polynomial<Form> {
    fn zeroize(&mut self) {
        self.c.zeroize();
    }
}

/// Centered binomial sampling with η = 2 for both parameter sets.
pub(super) fn cbd2(buf: &[u8; 128]) -> Poly {
    let mut p = Poly::zero();
    // Eight coefficients per 32-bit word: a bit-sliced popcount of each
    // 2-bit group (`d` holds the eight (a, b) counts in 4-bit lanes).
    for (word, out) in buf
        .as_chunks::<4>()
        .0
        .iter()
        .zip(p.c.as_chunks_mut::<8>().0)
    {
        let t = u32::from_le_bytes(*word);
        let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);
        for (j, c) in out.iter_mut().enumerate() {
            let a = ((d >> (4 * j)) & 3) as i16;
            let b = ((d >> (4 * j + 2)) & 3) as i16;
            *c = a - b;
        }
    }
    p
}

/// Maps `[-q, q)` to `[0, q)`. The sign can come from a secret coefficient,
/// so hide the mask before LLVM can turn the add-back into a select.
#[inline]
fn freeze(x: i16) -> i16 {
    let mask = mask_from_bit(u64::from((x as u16) >> 15)).word() as i16;
    x + (mask & Q)
}

/// `ByteEncode₁₂`: serializes a polynomial to 384 bytes (12 bits/coefficient).
pub(super) fn encode(p: &Ntt, r: &mut [u8; POLYBYTES]) {
    for i in 0..N / 2 {
        let t0 = freeze(p.c[2 * i]) as u16;
        let t1 = freeze(p.c[2 * i + 1]) as u16;
        r[3 * i] = t0 as u8;
        r[3 * i + 1] = ((t0 >> 8) | (t1 << 4)) as u8;
        r[3 * i + 2] = (t1 >> 4) as u8;
    }
}

/// Two raw 12-bit fields, before reduction.
#[inline]
fn unpack_pair(&[a, b, c]: &[u8; 3]) -> [i16; 2] {
    [
        i16::from(a) | (i16::from(b & 15) << 8),
        i16::from(b >> 4) | (i16::from(c) << 4),
    ]
}

/// FIPS 203 §7.2 checks the original encoding of the public key.
/// Checking after reduction would lose the distinction between 0 and q.
pub(super) fn is_canonical(a: &[u8; POLYBYTES]) -> bool {
    a.as_chunks::<3>().0.iter().all(|pair| {
        let [x, y] = unpack_pair(pair);
        x < Q && y < Q
    })
}

/// FIPS 203 Algorithm 6, `ByteDecode₁₂`. A 12-bit field is below 2q,
/// so one subtraction and a masked add-back suffice even for imported keys.
pub(super) fn from_bytes(a: &[u8; POLYBYTES]) -> Ntt {
    let mut p = Ntt::zero();
    for (bytes, out) in a.as_chunks::<3>().0.iter().zip(p.c.as_chunks_mut::<2>().0) {
        *out = unpack_pair(bytes).map(|x| freeze(x - Q));
    }
    p
}

/// `Decompress₁`: expands a 32-byte message to a polynomial (0 or ⌈q/2⌋).
///
/// The message is secret, also when decapsulation encrypts it again. Without
/// the barrier LLVM can see that each coefficient is one of two constants and
/// branch on the message bit, as it does with the C reference code at some
/// optimization levels.
pub(super) fn from_msg(msg: &[u8; 32]) -> Poly {
    let mut p = Poly::zero();
    for (i, &byte) in msg.iter().enumerate() {
        for j in 0..8 {
            let mask = mask_from_bit(u64::from(byte >> j)).word() as i16;
            p.c[8 * i + j] = mask & ((Q + 1) / 2);
        }
    }
    p
}

/// Strength-reduction constants for division by `Q = 3329`.
///
/// `floor(n / Q) == (n * Q_BARRETT_MUL) >> Q_BARRETT_SHIFT` for every
/// `n` in the range used by [`to_msg`] (`n < 2*Q + Q/2`) and [`compress`]
/// (`n ≤ (Q-1) * 2^D + Q/2` for any `D ≤ 11`, which covers all FIPS 203
/// `du`/`dv` values). Replacing the `/ Q` operator removes the only
/// data-dependent integer division on a secret-derived value - on some
/// ARM cores integer divide is variable-time, while a multiply + shift is
/// not. Verified exhaustively against the divide path (see the
/// `barrett_div_matches_division` test) and indirectly by the ML-KEM KAT
/// suite, which round-trips through both helpers.
const Q_BARRETT_MUL: u64 = 2_580_335; // ceil(2^33 / 3329)
const Q_BARRETT_SHIFT: u32 = 33;

/// `Compress₁`: extracts the 32-byte message from a polynomial.
pub(super) fn to_msg(p: &Poly) -> [u8; 32] {
    let mut msg = [0u8; 32];
    for (i, byte) in msg.iter_mut().enumerate() {
        for j in 0..8 {
            let t = freeze(p.c[8 * i + j]) as u64;
            // Barrett-style division by Q (see Q_BARRETT_* above).
            let n = (t << 1) + (Q as u64 / 2);
            let bit = ((n * Q_BARRETT_MUL) >> Q_BARRETT_SHIFT) & 1;
            *byte |= (bit as u8) << j;
        }
    }
    msg
}

/// `ByteEncode_D(Compress_D(p))`: packs N coefficients into `N·D/8` bytes,
/// little-endian within the bitstream. Constant time over `p`'s coefficients.
/// Supported D: 4, 5, 10, 11 (all FIPS 203 values for `du` / `dv`).
pub(super) fn compress<const D: usize>(p: &Poly, out: &mut [u8]) {
    assert_eq!(out.len(), N * D / 8);
    const { assert!(matches!(D, 4 | 5 | 10 | 11)) };
    let mask: u64 = (1u64 << D) - 1;
    // Eight coefficients pack into exactly `D` bytes: accumulate their
    // `D`-bit fields little-endian in a u128 and write the low `D` bytes.
    for (coeffs, bytes) in
        p.c.as_chunks::<8>()
            .0
            .iter()
            .zip(out.as_chunks_mut::<D>().0)
    {
        let mut acc: u128 = 0;
        for (j, &c) in coeffs.iter().enumerate() {
            let x = freeze(c) as u64;
            // Barrett-style division by Q (see Q_BARRETT_* above).
            let n = (x << D) + (Q as u64 / 2);
            let v = ((n * Q_BARRETT_MUL) >> Q_BARRETT_SHIFT) & mask;
            acc |= (v as u128) << (D * j);
        }
        bytes.copy_from_slice(&acc.to_le_bytes()[..D]);
    }
}

/// `Decompress_D(ByteDecode_D(c))`: inverse of [`compress`].
pub(super) fn decompress<const D: usize>(input: &[u8], p: &mut Poly) {
    assert_eq!(input.len(), N * D / 8);
    const { assert!(matches!(D, 4 | 5 | 10 | 11)) };
    let mask: u128 = (1u128 << D) - 1;
    for (bytes, coeffs) in input
        .as_chunks::<D>()
        .0
        .iter()
        .zip(p.c.as_chunks_mut::<8>().0)
    {
        let mut le = [0u8; 16];
        le[..D].copy_from_slice(bytes);
        let acc = u128::from_le_bytes(le);
        for (j, c) in coeffs.iter_mut().enumerate() {
            let value = ((acc >> (D * j)) & mask) as u64;
            *c = ((value * Q as u64 + (1u64 << (D - 1))) >> D) as i16;
        }
    }
}

/// Rejection sampling of a polynomial in the NTT domain from XOF output
/// (`SampleNTT`). Returns the number of coefficients filled (≤ remaining).
/// Only the returned prefix is initialized with accepted values. A rejected
/// public candidate leaves the cursor in place for the next store.
pub(super) fn rej_uniform(coeffs: &mut [i16], buf: &[u8]) -> usize {
    let mut ctr = 0;
    for &[a, b, c] in buf.as_chunks::<3>().0 {
        let lo = u16::from(a) | (u16::from(b & 15) << 8);
        let hi = u16::from(b >> 4) | (u16::from(c) << 4);
        for x in [lo, hi] {
            if ctr == coeffs.len() {
                return ctr;
            }
            coeffs[ctr] = x as i16;
            ctr += usize::from(x < Q as u16);
        }
    }
    ctr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_protects_every_sign() {
        // Include -Q, reached when decoding a zero field. Congruence
        // alone cannot distinguish a protected mask from a plain shift.
        for x in -Q..Q {
            let masks = crate::ct::barrier::count_masks(|| {
                assert_eq!(freeze(x), x.rem_euclid(Q));
            });
            assert_eq!(masks, 1, "coefficient {x}");
        }
    }

    /// Schoolbook multiply in Z_q[X]/(X²⁵⁶+1), result in [0, q).
    fn schoolbook(a: &Poly, b: &Poly) -> [i16; N] {
        let mut acc = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let prod = a.c[i] as i64 * b.c[j] as i64;
                if i + j < N {
                    acc[i + j] += prod;
                } else {
                    acc[i + j - N] -= prod; // X²⁵⁶ = −1
                }
            }
        }
        let mut r = [0i16; N];
        for k in 0..N {
            r[k] = acc[k].rem_euclid(Q as i64) as i16;
        }
        r
    }

    #[test]
    fn byte_decode_12_reduces_both_fields_but_validation_checks_raw_values() {
        for low in 0..4096i16 {
            let high = 4095 - low;
            let mut bytes = [0; POLYBYTES];
            let packed = i32::from(low) | (i32::from(high) << 12);
            bytes[..3].copy_from_slice(&packed.to_le_bytes()[..3]);
            let p = from_bytes(&bytes);
            assert_eq!(p.c[..2], [low % Q, high % Q]);
            assert_eq!(is_canonical(&bytes), low < Q && high < Q);
            let mut canonical = [0; POLYBYTES];
            encode(&p, &mut canonical);
            assert!(is_canonical(&canonical));
            assert_eq!(canonical == bytes, is_canonical(&bytes));
        }
    }

    #[test]
    fn bytes_roundtrip() {
        let mut p = Ntt::zero();
        for (i, c) in p.c.iter_mut().enumerate() {
            *c = (i % Q as usize) as i16;
        }
        let mut bytes = [0; POLYBYTES];
        encode(&p, &mut bytes);
        let q = from_bytes(&bytes);
        for i in 0..N {
            assert_eq!(freeze(p.c[i]), q.c[i], "coeff {i}");
        }
    }

    /// The Barrett-style strength-reduction for division by `Q` must
    /// produce the same result as the literal `/ Q` for every `n` in the
    /// range used by `to_msg` (D = 1) and `compress` (D = 4, 5, 10, 11 are
    /// the FIPS 203 values for `du` and `dv`). One bad row would silently
    /// flip a message bit or a ciphertext bit.
    #[test]
    fn barrett_div_matches_division() {
        // D = 11 bounds the numerators for all smaller widths as well.
        for n in 0..=(((Q as u64 - 1) << 11) + Q as u64 / 2) {
            assert_eq!(
                (n * Q_BARRETT_MUL) >> Q_BARRETT_SHIFT,
                n / Q as u64,
                "n={n}"
            );
        }
    }

    #[test]
    fn msg_roundtrip() {
        let mut msg = [0u8; 32];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = (i * 9 + 1) as u8;
        }
        assert_eq!(to_msg(&from_msg(&msg)), msg);
    }

    /// Every message bit takes its mask from the shared barrier, and gives
    /// 0 or (q + 1) / 2 = 1665. The values alone cannot show the barrier.
    #[test]
    fn message_bits_go_through_the_barrier() {
        let msg: [u8; 32] = core::array::from_fn(|i| (i * 37 + 11) as u8);
        let mut p = Poly::zero();
        let masks = crate::ct::barrier::count_masks(|| p = from_msg(&msg));
        assert_eq!(masks, N);
        for (i, &c) in p.c.iter().enumerate() {
            let bit = i16::from((msg[i / 8] >> (i % 8)) & 1);
            assert_eq!(c, 1665 * bit, "coefficient {i}");
        }
    }

    #[test]
    fn cbd2_in_range() {
        let buf = [0xa5u8; 128];
        let p = cbd2(&buf);
        for &c in &p.c {
            assert!((-2..=2).contains(&c), "cbd coeff {c} out of range");
        }
    }

    #[test]
    fn compress_roundtrip_is_close() {
        let mut p = Poly::zero();
        for (i, c) in p.c.iter_mut().enumerate() {
            *c = (i % Q as usize) as i16;
        }
        // Validate each FIPS 203-used D against its expected error bound.
        let cases: &[(usize, i16)] = &[(4, 120), (5, 60), (10, 2), (11, 1)];
        // One fixed scratch buffer sized for the widest D, sliced per case, so
        // the test needs no allocator either.
        let mut scratch = [0u8; N * 11 / 8];
        for &(d, max_err) in cases {
            let buf = &mut scratch[..N * d / 8];
            let mut r = Poly::zero();
            match d {
                4 => {
                    compress::<4>(&p, buf);
                    decompress::<4>(buf, &mut r);
                }
                5 => {
                    compress::<5>(&p, buf);
                    decompress::<5>(buf, &mut r);
                }
                10 => {
                    compress::<10>(&p, buf);
                    decompress::<10>(buf, &mut r);
                }
                11 => {
                    compress::<11>(&p, buf);
                    decompress::<11>(buf, &mut r);
                }
                _ => unreachable!(),
            }
            for i in 0..N {
                let diff = (r.c[i] - p.c[i]).rem_euclid(Q);
                let dist = diff.min(Q - diff);
                assert!(dist <= max_err, "D={d} coeff {i} err {dist}");
            }
        }
    }

    #[test]
    fn ntt_multiply_matches_schoolbook() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        for i in 0..N {
            a.c[i] = ((i * 7 + 3) % Q as usize) as i16;
            b.c[i] = ((i * 5 + 1) % Q as usize) as i16;
        }
        let expected = schoolbook(&a, &b);

        let prod = poly_basemul(&a.ntt(), &b.ntt()).inv_ntt();
        for (k, &e) in expected.iter().enumerate() {
            assert_eq!(freeze(prod.c[k]), e, "coeff {k}");
        }
    }

    #[test]
    fn inverse_matches_sequential_twiddles() {
        fn reference(poly: &mut Product) {
            const F: i16 = 1441; // mont² / 128
            let r = &mut poly.c;
            let mut k = 127;
            let mut len = 2;
            while len <= 128 {
                let mut start = 0;
                while start < 256 {
                    let zeta = ZETAS[k];
                    k -= 1;
                    let mut j = start;
                    while j < start + len {
                        let t = r[j];
                        r[j] = barrett_reduce(t + r[j + len]);
                        r[j + len] -= t;
                        r[j + len] = fqmul(zeta, r[j + len]);
                        j += 1;
                    }
                    start = j + len;
                }
                len <<= 1;
            }
            for x in r.iter_mut() {
                *x = fqmul(*x, F);
            }
        }
        let mut state = 0x486ea123u32;
        for _ in 0..64 {
            let mut p = Product::zero();
            for c in &mut p.c {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                *c = barrett_reduce((state >> 16) as i16);
            }
            let mut expected = p;
            reference(&mut expected);
            let p = p.inv_ntt();
            assert_eq!(p.c, expected.c);
        }
    }

    #[test]
    fn public_sampling_keeps_the_ordered_prefix() {
        let mut block = [0u8; 168];
        for (i, b) in block.iter_mut().enumerate() {
            *b = (i * 79 + 137) as u8;
        }
        // Decode as a stream of bits independently of the pair decoder.
        let expected: alloc::vec::Vec<_> = (0..112)
            .map(|i| {
                let mut x = 0i16;
                for j in 0..12 {
                    let bit = i * 12 + j;
                    x |= i16::from((block[bit / 8] >> (bit % 8)) & 1) << j;
                }
                x
            })
            .filter(|&x| x < Q)
            .collect();
        for capacity in 0..=N {
            let mut coeffs = [0; N];
            let count = rej_uniform(&mut coeffs[..capacity], &block);
            assert_eq!(count, capacity.min(expected.len()));
            assert_eq!(coeffs[..count], expected[..count]);
        }
    }
}
