//! Radix-2⁴⁴ polynomial state: `r` and `h` in three
//! limbs of 44, 44 and 42 bits, partial products as `u128`. Limbs are kept
//! lazily reduced - a multiplication leaves `h0 < 2⁴⁴`, `h1 < 2⁴⁴ + 2⁹`,
//! `h2 < 2⁴²`, and the sum of four stripes and a message block stays under
//! 2⁴⁷ - which every product sum (`< 3 · 2⁴⁷ · 2⁴⁹`) fits comfortably.
//! Both x86-64 vector kernels use this state's conversion methods, even
//! on the x32 ABI where pointers are only 32 bits wide.
// The limb layout and carry chain follow poly1305-donna via purecrypto (see NOTICE).
use straumr_base::wipe::Zeroize;

const M44: u64 = 0x0fff_ffff_ffff;
const M42: u64 = 0x03ff_ffff_ffff;

#[derive(Clone)]
pub(super) struct State {
    /// Clamped evaluation point `r`.
    r: [u64; 3],
    /// `20·r[1]`, `20·r[2]`: the wrap-around multiples (`5 · 4`, since
    /// limb 2 is only 42 bits wide).
    s: [u64; 2],
    /// `r² mod p` and its multiples, for the two-stripe loop.
    r2: [u64; 3],
    s2: [u64; 2],
    /// Accumulator `h`.
    h: [u64; 3],
}

/// `h · r mod 2¹³⁰−5` with the lazy carry chain.
#[inline(always)]
fn mul(h: [u64; 3], r: [u64; 3], s: [u64; 2]) -> [u64; 3] {
    let [h0, h1, h2] = h.map(u128::from);
    let [r0, r1, r2] = r.map(u128::from);
    let [s1, s2] = s.map(u128::from);
    let d0 = h0 * r0 + h1 * s2 + h2 * s1;
    let mut d1 = h0 * r1 + h1 * r0 + h2 * s2;
    let mut d2 = h0 * r2 + h1 * r1 + h2 * r0;
    let c = (d0 >> 44) as u64;
    let mut h0 = (d0 as u64) & M44;
    d1 += u128::from(c);
    let c = (d1 >> 44) as u64;
    let mut h1 = (d1 as u64) & M44;
    d2 += u128::from(c);
    let c = (d2 >> 42) as u64;
    let h2 = (d2 as u64) & M42;
    h0 += c * 5;
    let c = h0 >> 44;
    h0 &= M44;
    h1 += c;
    [h0, h1, h2]
}

/// Splits a 16-byte block into limbs, with the implicit 2¹²⁸ bit when
/// `full`, and adds it into `h`. `full` is derived from the public
/// message length, so the branch-free form is for uniformity only.
#[inline(always)]
fn add_block(h: &mut [u64; 3], super::Block { bytes: m, full }: super::Block<'_>) {
    let t0 = u64::from_le_bytes(m.as_chunks::<8>().0[0]);
    let t1 = u64::from_le_bytes(m.as_chunks::<8>().0[1]);
    h[0] += t0 & M44;
    h[1] += ((t0 >> 44) | (t1 << 20)) & M44;
    h[2] += ((t1 >> 24) & M42) | (u64::from(full) << 40);
}

impl State {
    pub(super) fn new(key: &[u8; 16]) -> Self {
        // Clamp r (RFC 8439 §2.5): clear the high 4 bits of each r byte
        // group and the low 2 bits of the upper three words.
        let t0 = u64::from_le_bytes(key.as_chunks::<8>().0[0]) & 0x0fff_fffc_0fff_ffff;
        let t1 = u64::from_le_bytes(key.as_chunks::<8>().0[1]) & 0x0fff_fffc_0fff_fffc;
        let r = [t0 & M44, ((t0 >> 44) | (t1 << 20)) & M44, (t1 >> 24) & M42];
        let s = [r[1] * 20, r[2] * 20];
        let r2 = mul(r, r, s);
        let s2 = [r2[1] * 20, r2[2] * 20];
        State {
            r,
            s,
            r2,
            s2,
            h: [0; 3],
        }
    }

    /// Absorbs one block: `h = (h + m) · r`.
    #[inline]
    pub(super) fn block(&mut self, block: super::Block<'_>) {
        add_block(&mut self.h, block);
        self.h = mul(self.h, self.r, self.s);
    }

    /// Absorbs groups of four blocks with four
    /// interleaved Horner stripes, each advancing by `r⁴` per 64-byte
    /// group with no data dependency between them. After the last group
    /// the stripes are folded as `ha·r⁴ + hb·r³ + hc·r² + hd·r` (four
    /// independent multiplications), which is exactly the serial Horner
    /// value. `r³` and `r⁴` are derived here (two multiplications per
    /// call) rather than in `new`, so short messages do not pay for
    /// them.
    #[inline]
    pub(super) fn blocks4(&mut self, quads: &[[[u8; 16]; 4]]) {
        let Some((last, quads)) = quads.split_last() else {
            return;
        };
        let mut r3 = mul(self.r2, self.r, self.s);
        let mut s3 = [r3[1] * 20, r3[2] * 20];
        let mut r4 = mul(self.r2, self.r2, self.s2);
        let mut s4 = [r4[1] * 20, r4[2] * 20];
        let mut ha = self.h;
        let mut hb = [0u64; 3];
        let mut hc = [0u64; 3];
        let mut hd = [0u64; 3];
        for q in quads {
            add_block(&mut ha, super::Block::complete(&q[0]));
            add_block(&mut hb, super::Block::complete(&q[1]));
            add_block(&mut hc, super::Block::complete(&q[2]));
            add_block(&mut hd, super::Block::complete(&q[3]));
            ha = mul(ha, r4, s4);
            hb = mul(hb, r4, s4);
            hc = mul(hc, r4, s4);
            hd = mul(hd, r4, s4);
        }
        add_block(&mut ha, super::Block::complete(&last[0]));
        add_block(&mut hb, super::Block::complete(&last[1]));
        add_block(&mut hc, super::Block::complete(&last[2]));
        add_block(&mut hd, super::Block::complete(&last[3]));
        ha = mul(ha, r4, s4);
        hb = mul(hb, r3, s3);
        hc = mul(hc, self.r2, self.s2);
        hd = mul(hd, self.r, self.s);
        self.h = [
            ha[0] + hb[0] + hc[0] + hd[0],
            ha[1] + hb[1] + hc[1] + hd[1],
            ha[2] + hb[2] + hc[2] + hd[2],
        ];
        r3.zeroize();
        s3.zeroize();
        r4.zeroize();
        s4.zeroize();
        ha.zeroize();
        hb.zeroize();
        hc.zeroize();
        hd.zeroize();
    }

    /// Absorbs pairs of blocks with two
    /// interleaved Horner stripes: the odd blocks advance one
    /// accumulator by `r²` per pair, the even blocks the other, and the
    /// two chains have no data dependency until the final fold. The last
    /// pair multiplies the even stripe by `r` instead, so that
    /// `ha + hb` is exactly the serial Horner value.
    #[inline]
    pub(super) fn blocks2(&mut self, pairs: &[[[u8; 16]; 2]]) {
        let Some((last, pairs)) = pairs.split_last() else {
            return;
        };
        let mut ha = self.h;
        let mut hb = [0u64; 3];
        for pair in pairs {
            add_block(&mut ha, super::Block::complete(&pair[0]));
            add_block(&mut hb, super::Block::complete(&pair[1]));
            ha = mul(ha, self.r2, self.s2);
            hb = mul(hb, self.r2, self.s2);
        }
        add_block(&mut ha, super::Block::complete(&last[0]));
        add_block(&mut hb, super::Block::complete(&last[1]));
        ha = mul(ha, self.r2, self.s2);
        hb = mul(hb, self.r, self.s);
        self.h = [ha[0] + hb[0], ha[1] + hb[1], ha[2] + hb[2]];
        ha.zeroize();
        hb.zeroize();
    }

    /// Fully carries the lazy limbs (input limbs up to 2⁴⁷) so that
    /// `h0, h1 < 2⁴⁴`, `h2 < 2⁴²`, i.e. `h < 2¹³⁰`.
    #[inline(always)]
    fn carry(&self) -> [u64; 3] {
        let [mut h0, mut h1, mut h2] = self.h;
        for _ in 0..2 {
            let c = h1 >> 44;
            h1 &= M44;
            h2 += c;
            let c = h2 >> 42;
            h2 &= M42;
            h0 += c * 5;
            let c = h0 >> 44;
            h0 &= M44;
            h1 += c;
        }
        [h0, h1, h2]
    }

    /// `h mod p`, fully reduced, as a 128-bit value (mod 2¹²⁸).
    pub(super) fn reduce(&self) -> u128 {
        let [mut h0, mut h1, mut h2] = self.carry();

        // Compute g = h + 5 − 2¹³⁰; if it does not borrow, h ≥ p and g is
        // the reduced value.
        let mut g0 = h0 + 5;
        let c = g0 >> 44;
        g0 &= M44;
        let mut g1 = h1 + c;
        let c = g1 >> 44;
        g1 &= M44;
        let g2 = (h2 + c).wrapping_sub(1 << 42);

        // mask = 0 when h < p (g2 borrowed, high bit set), else all-ones.
        let mask = !crate::ct::barrier::mask_from_bit(g2 >> 63).word();
        let nmask = !mask;
        h0 = (h0 & nmask) | (g0 & mask);
        h1 = (h1 & nmask) | (g1 & mask);
        h2 = (h2 & nmask) | (g2 & mask);

        // Repack the limbs into 128 bits.
        let lo = h0 | (h1 << 44);
        let hi = (h1 >> 20) | (h2 << 24);
        u128::from(lo) | (u128::from(hi) << 64)
    }

    pub(super) fn wipe(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
        self.r2.zeroize();
        self.s2.zeroize();
        self.h.zeroize();
    }

    /// `[r, r², r⁴, r⁸, r¹⁶, r³²]` (lazily reduced limbs), the IFMA
    /// kernel's seeds for its lane power vectors. The caller wipes the
    /// result.
    #[cfg(target_arch = "x86_64")]
    pub(super) fn r_pows(&self) -> [[u64; 3]; 6] {
        let mut p = [self.r, self.r2, [0; 3], [0; 3], [0; 3], [0; 3]];
        for k in 2..6 {
            let sq = p[k - 1];
            p[k] = mul(sq, sq, [sq[1] * 20, sq[2] * 20]);
        }
        p
    }

    /// The raw (lazily reduced) radix-2⁴⁴ accumulator.
    #[cfg(target_arch = "x86_64")]
    pub(super) fn h44(&self) -> [u64; 3] {
        self.h
    }

    /// Loads `h` from radix-2⁴⁴ limbs of up to 2⁶⁰ each, carrying them
    /// back under the lazy bounds the scalar steps assume.
    #[cfg(target_arch = "x86_64")]
    pub(super) fn set_h44(&mut self, l: [u64; 3]) {
        let [mut h0, mut h1, mut h2] = l;
        let c = h0 >> 44;
        h0 &= M44;
        h1 += c;
        let c = h1 >> 44;
        h1 &= M44;
        h2 += c;
        let c = h2 >> 42;
        h2 &= M42;
        h0 += c * 5;
        let c = h0 >> 44;
        h0 &= M44;
        h1 += c;
        self.h = [h0, h1, h2];
    }

    /// `r` as five 26-bit limbs, for the AVX2 kernel's power table.
    #[cfg(target_arch = "x86_64")]
    pub(super) fn r26(&self) -> [u32; 5] {
        let r =
            u128::from(self.r[0]) | (u128::from(self.r[1]) << 44) | (u128::from(self.r[2]) << 88);
        core::array::from_fn(|i| ((r >> (26 * i)) as u32) & 0x03ff_ffff)
    }

    /// `h` as five lazily reduced 26-bit limbs (each below 2²⁷).
    #[cfg(target_arch = "x86_64")]
    pub(super) fn h26(&self) -> [u32; 5] {
        let [h0, h1, h2] = self.carry();
        [
            (h0 & 0x03ff_ffff) as u32,
            ((h0 >> 26) + ((h1 & 0xff) << 18)) as u32,
            ((h1 >> 8) & 0x03ff_ffff) as u32,
            ((h1 >> 34) + ((h2 & 0xffff) << 10)) as u32,
            (h2 >> 16) as u32,
        ]
    }

    /// Loads `h` from five lazily reduced 26-bit limbs (each below 2²⁸).
    #[cfg(target_arch = "x86_64")]
    pub(super) fn set_h26(&mut self, l: [u32; 5]) {
        let l = l.map(u64::from);
        // Sum (not OR) the correctly weighted pieces, so lazily reduced
        // input limbs carry naturally.
        self.h = [
            l[0] + ((l[1] & 0x3ffff) << 26),
            (l[1] >> 18) + (l[2] << 8) + ((l[3] & 0x3ff) << 34),
            (l[3] >> 10) + (l[4] << 16),
        ];
    }
}
