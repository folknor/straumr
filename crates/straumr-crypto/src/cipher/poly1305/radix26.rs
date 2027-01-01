//! Radix-2²⁶ polynomial state: `r` and `h` in five
//! 26-bit limbs, partial products as `u64`, for targets without a fast
//! 64×64→128 multiply.
// The limb layout and carry chain follow poly1305-donna via purecrypto (see NOTICE).
use straumr_base::wipe::Zeroize;

/// Reads four bytes as a little-endian `u32`.
#[inline]
fn le32<const I: usize>(b: &[u8; 16]) -> u32 {
    const { assert!(I <= 12) };
    u32::from_le_bytes([b[I], b[I + 1], b[I + 2], b[I + 3]])
}

#[derive(Clone)]
pub(super) struct State {
    /// Clamped evaluation point `r`, in five 26-bit limbs.
    r: [u32; 5],
    /// Precomputed `5·r[1..=4]` for the modular reduction.
    s: [u32; 4],
    /// Accumulator `h`, in five 26-bit limbs.
    h: [u32; 5],
}

impl State {
    pub(super) fn new(key: &[u8; 16]) -> Self {
        // Clamp r (RFC 8439 §2.5): clear the high 4 bits of each r byte
        // group and the low 2 bits of the upper three words.
        let r0 = le32::<0>(key) & 0x03ff_ffff;
        let r1 = (le32::<3>(key) >> 2) & 0x03ff_ff03;
        let r2 = (le32::<6>(key) >> 4) & 0x03ff_c0ff;
        let r3 = (le32::<9>(key) >> 6) & 0x03f0_3fff;
        let r4 = (le32::<12>(key) >> 8) & 0x000f_ffff;
        State {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
        }
    }

    /// Absorbs one block: `h = (h + m) · r`. `full` sets the implicit
    /// 2¹²⁸ bit (it is derived from the public message length).
    pub(super) fn block(&mut self, super::Block { bytes: m, full }: super::Block<'_>) {
        let hibit = u32::from(full) << 24;
        let t0 = le32::<0>(m);
        let t1 = le32::<4>(m);
        let t2 = le32::<8>(m);
        let t3 = le32::<12>(m);

        // h += m
        let h0 = (self.h[0] + (t0 & 0x03ff_ffff)) as u64;
        let h1 = (self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff)) as u64;
        let h2 = (self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff)) as u64;
        let h3 = (self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff)) as u64;
        let h4 = (self.h[4] + ((t3 >> 8) | hibit)) as u64;

        self.h = super::limbs26::multiply([h0, h1, h2, h3, h4], self.r, self.s);
    }

    /// `h mod p`, fully reduced, as a 128-bit value (mod 2¹²⁸).
    pub(super) fn reduce(&self) -> u128 {
        // Fully carry h.
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute h − p; if it does not borrow, h ≥ p and we keep the
        // result.
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = (h4 + c).wrapping_sub(1 << 26);

        // mask = 0 when h < p (g4 borrowed, high bit set), else all-ones.
        let mask = !crate::ct::barrier::mask_from_bit(u64::from(g4 >> 31)).word() as u32;
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        let g4 = g4 & mask;
        let nmask = !mask;
        h0 = (h0 & nmask) | g0;
        h1 = (h1 & nmask) | g1;
        h2 = (h2 & nmask) | g2;
        h3 = (h3 & nmask) | g3;
        h4 = (h4 & nmask) | g4;

        // Repack the 26-bit limbs into four 32-bit words (mod 2¹²⁸).
        let w0 = h0 | (h1 << 26);
        let w1 = (h1 >> 6) | (h2 << 20);
        let w2 = (h2 >> 12) | (h3 << 14);
        let w3 = (h3 >> 18) | (h4 << 8);
        u128::from(w0) | (u128::from(w1) << 32) | (u128::from(w2) << 64) | (u128::from(w3) << 96)
    }

    pub(super) fn wipe(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
        self.h.zeroize();
    }
}
