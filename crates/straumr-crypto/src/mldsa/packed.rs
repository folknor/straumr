//! FIPS 204 byte layouts shared by encoding and decoding.
#![forbid(clippy::cast_possible_truncation)]

use super::*;
use core::ops::Range;

pub(super) struct Expanded {
    pub rho: Range<usize>,
    pub key: Range<usize>,
    pub tr: Range<usize>,
    pub noise: Range<usize>,
    pub low: Range<usize>,
}

pub(super) struct Public {
    pub rho: Range<usize>,
    pub t1: Range<usize>,
}

pub(super) struct Signature {
    pub commitment: Range<usize>,
    pub response: Range<usize>,
    pub positions: Range<usize>,
    pub ends: Range<usize>,
}

impl Params {
    pub(super) const fn expanded(self) -> Expanded {
        let rho = self.public().rho;
        let key = rho.end..rho.end + 32;
        let tr = key.end..key.end + 64;
        let noise = tr.end..tr.end + (self.l + self.k) * self.noise_bytes();
        let low = noise.end..noise.end + self.k * T0_BYTES;
        Expanded {
            rho,
            key,
            tr,
            noise,
            low,
        }
    }

    pub(super) const fn public(self) -> Public {
        let rho = 0..32;
        let t1 = rho.end..rho.end + self.k * T1_BYTES;
        Public { rho, t1 }
    }

    pub(super) const fn signature(self) -> Signature {
        let commitment = 0..self.commitment;
        let response = commitment.end..commitment.end + self.l * self.z_bytes();
        let positions = response.end..response.end + self.omega;
        let ends = positions.end..positions.end + self.k;
        Signature {
            commitment,
            response,
            positions,
            ends,
        }
    }
}

// Called after the combined rejection decision has released the accepted hints.
pub(super) fn pack_hints(p: Params, sig: &mut [u8], hints: &[Poly]) {
    let fields = p.signature();
    let mut count = 0;
    sig[fields.positions.clone()].fill(0);
    for (i, v) in hints.iter().enumerate() {
        for (j, &hint) in v.0.iter().enumerate() {
            if hint != 0 {
                sig[fields.positions.clone()][count] =
                    u8::try_from(j).expect("256 coefficients per polynomial");
                count += 1;
            }
        }
        sig[fields.ends.clone()][i] = u8::try_from(count).expect("at most 80 accepted hints");
    }
}

/// What FIPS 204 HintBitUnpack refuses, in a signature of the right length. Counts are
/// cumulative. Only positions within the same polynomial have to increase. Unused slots must
/// all be zero.
pub(super) fn check_hints(p: Params, sig: &[u8]) -> Result<(), MalformedSignature> {
    let fields = p.signature();
    let positions = &sig[fields.positions];
    let mut start = 0;
    for &end in &sig[fields.ends] {
        let end = usize::from(end);
        let row = positions.get(start..end).ok_or(MalformedSignature)?;
        if row.windows(2).any(|w| w[0] >= w[1]) {
            return Err(MalformedSignature);
        }
        start = end;
    }
    if positions[start..].iter().any(|&v| v != 0) {
        return Err(MalformedSignature);
    }
    Ok(())
}

/// The positions of the hints of each polynomial, in a signature that [`check_hints`] has
/// passed or that was made here.
pub(super) fn hint_rows(p: Params, sig: &[u8]) -> impl Iterator<Item = &[u8]> {
    let fields = p.signature();
    let positions = &sig[fields.positions];
    let mut start = 0;
    sig[fields.ends].iter().map(move |&end| {
        let end = usize::from(end);
        &positions[core::mem::replace(&mut start, end)..end]
    })
}

impl Poly {
    /// One at the positions of a row of hints, and zero elsewhere.
    pub(super) fn set_hints(&mut self, row: &[u8]) {
        self.0.fill(0);
        for &j in row {
            self.0[usize::from(j)] = 1;
        }
    }

    pub(super) fn pack_t1(&self, out: &mut [u8]) {
        self.pack(out, T1_BITS, None);
    }

    pub(super) fn unpack_negated_t1(&mut self, input: &[u8]) {
        self.unpack(input, T1_BITS, 0);
    }

    pub(super) fn pack_t0(&self, out: &mut [u8]) {
        self.pack(out, ROUND_BITS, Some(LOW_OFFSET));
    }

    pub(super) fn pack_noise(&self, out: &mut [u8], eta: Eta) {
        self.pack(out, eta.bits(), Some(eta.value()));
    }

    pub(super) fn unpack_noise(&mut self, input: &[u8], eta: Eta) {
        self.unpack(input, eta.bits(), eta.value());
    }

    pub(super) fn pack_z(&self, out: &mut [u8], p: Params) {
        self.pack(out, p.z_bits, Some(p.gamma1()));
    }

    pub(super) fn unpack_z(&mut self, input: &[u8], p: Params) {
        self.unpack(input, p.z_bits, p.gamma1());
    }

    pub(super) fn pack_w1(&self, out: &mut [u8], p: Params) {
        self.pack(out, p.gamma2.bits(), None);
    }

    // Every encoded polynomial has 256 fields and no partial final byte.
    // At most seven residual bits plus a 20-bit field fit in one word.
    fn pack(&self, out: &mut [u8], width: usize, offset: Option<i32>) {
        assert_eq!(out.len(), N * width / 8);
        let (mut acc, mut bits, mut index) = (0u32, 0, 0);
        for &x in &self.0 {
            let value = offset.map_or(x, |b| b - x);
            acc |= value.cast_unsigned() << bits;
            bits += width;
            while bits >= 8 {
                out[index] = acc.to_le_bytes()[0];
                index += 1;
                acc >>= 8;
                bits -= 8;
            }
        }
    }

    fn unpack(&mut self, input: &[u8], width: usize, offset: i32) {
        assert_eq!(input.len(), N * width / 8);
        let (mut acc, mut bits, mut index) = (0i32, 0, 0);
        for x in &mut self.0 {
            while bits < width {
                acc |= i32::from(input[index]) << bits;
                index += 1;
                bits += 8;
            }
            *x = offset - (acc & ((1 << width) - 1));
            acc >>= width;
            bits -= width;
        }
    }
}
