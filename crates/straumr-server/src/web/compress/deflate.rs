// The block header and its code lengths are adapted from compress-lib under
// MIT. See NOTICE.
//! A raw DEFLATE (RFC 1951) encoder with one setting, for replies made on the
//! fly: about as fast as the fastest level of the zlib family, at the size of
//! the next one.
//!
//! Input is gathered into blocks of [`BLOCK`] bytes, and each is compressed as a
//! whole once more arrives or the end is known. So the output does not depend on
//! how the input was cut up, and comes in steps of a block.
//!
//! For each position there is one look into a table for an earlier one with the
//! same five bytes. Shorter matches hardly pay in what replies are made of, digits
//! above all, and cost as much time as the others.

#![allow(
    clippy::cast_possible_truncation,
    reason = "offsets in a block and symbol widths are bounded by the format, positions are kept modulo 2^16, and bit output takes the low bits"
)]

use super::huffman;

/// As far back as a match may reach.
const HISTORY: usize = 32 * 1024;
/// The most that one stored block can hold.
const BLOCK: usize = 65_535;
const MIN_MATCH: usize = 5;
const MAX_MATCH: usize = 258;
const HASH_BITS: u32 = 13;
/// The format allows 15. Four codes of this length fit into the bit buffer
/// beside the seven bits that a flush may leave.
const LIT_LIMIT: u32 = 14;
/// Literals are copied and coded in groups, which may reach past the last one.
const SLACK: usize = 16;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const PRECODE_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

static LENGTH_CODE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut code = 0;
    while code < 28 {
        let mut i = 0;
        while i < (1 << LENGTH_EXTRA[code]) {
            t[LENGTH_BASE[code] as usize - 3 + i] = code as u8;
            i += 1;
        }
        code += 1;
    }
    // 258 has its own symbol; 257 - 3 = 254 stays in code 27.
    t[255] = 28;
    t
};

static DIST_CODE: [u8; 512] = {
    let mut t = [0u8; 512];
    let mut code = 0;
    while code < 30 {
        let base = DIST_BASE[code] as usize - 1;
        let count = 1usize << DIST_EXTRA[code];
        let mut i = 0;
        while i < count {
            let d = base + i;
            if d < 256 {
                t[d] = code as u8;
            } else {
                t[256 + (d >> 7)] = code as u8;
            }
            i += 1;
        }
        code += 1;
    }
    t
};

#[inline(always)]
fn dist_code(dist: usize) -> u8 {
    let d = dist - 1;
    DIST_CODE[(if d < 256 { d } else { 256 + (d >> 7) }) & 511]
}

const fn fixed_lit_lens() -> [u8; 288] {
    let mut l = [8u8; 288];
    let mut i = 144;
    while i < 280 {
        l[i] = if i < 256 { 9 } else { 7 };
        i += 1;
    }
    l
}
static FIXED_LIT_LENS: [u8; 288] = fixed_lit_lens();

/// Literals, then a match.
struct Seq {
    literals: u16,
    dist: u16,
    /// Less three.
    len: u8,
    dist_code: u8,
}

pub struct Deflater {
    /// What came before the current block, and the block.
    buf: Box<[u8; HISTORY + BLOCK]>,
    /// Bytes of the current block.
    fill: usize,
    /// Where the history starts.
    valid: usize,
    /// Low bits of the position of `buf[0]`.
    base: u16,
    /// The newest position for each hash, modulo 2^16. An entry may be stale or
    /// never written, so it counts only if the bytes there are the same.
    head: Box<[u16; 1 << HASH_BITS]>,
    seqs: Vec<Seq>,
    /// The literals of the block one after the other.
    lits: Box<[u8; BLOCK + SLACK]>,
    nlits: usize,
    bits: u64,
    count: u32,
    taken: u32,
}

#[expect(clippy::unwrap_used, reason = "the slice is as long as the array")]
#[inline(always)]
fn load64(buf: &[u8], at: usize) -> u64 {
    let b: &[u8; 8] = buf[at..at + 8].try_into().unwrap();
    u64::from_le_bytes(*b)
}
/// Of the low five bytes.
#[inline(always)]
fn hash(v: u64) -> usize {
    ((v << 24).wrapping_mul(0x9E37_79B1_85EB_CA87) >> (64 - HASH_BITS)) as usize
}
/// How far two places agree, up to `max`. They do for the first sixteen bytes.
fn common(buf: &[u8], a: usize, b: usize, max: usize) -> usize {
    let mut n = 16;
    while n + 8 <= max {
        let diff = load64(buf, a + n) ^ load64(buf, b + n);
        if diff != 0 {
            return n + (diff.trailing_zeros() / 8) as usize;
        }
        n += 8;
    }
    while n < max && buf[a + n] == buf[b + n] {
        n += 1;
    }
    n
}

/// How often each symbol is used. Neighbouring literals are counted apart,
/// since equal ones would wait for each other.
struct Freq {
    lit: [[u32; 256]; 4],
    len: [u32; 32],
    dist: [u32; 32],
}

impl Deflater {
    #[expect(
        clippy::unwrap_used,
        reason = "each vector is made as long as its array"
    )]
    pub fn new() -> Self {
        Self {
            buf: vec![0; HISTORY + BLOCK].try_into().unwrap(),
            fill: 0,
            valid: HISTORY,
            base: 0,
            head: vec![0; 1 << HASH_BITS].try_into().unwrap(),
            seqs: Vec::with_capacity(BLOCK / MIN_MATCH + 1),
            lits: vec![0; BLOCK + SLACK].try_into().unwrap(),
            nlits: 0,
            bits: 0,
            count: 0,
            taken: 0,
        }
    }
    /// Bytes taken in all, modulo 2^32.
    pub fn len(&self) -> u32 {
        self.taken
    }
    /// Forget everything but the allocations. The output is then that of a new
    /// encoder, byte for byte.
    pub fn reset(&mut self) {
        self.taken = 0;
        self.fill = 0;
        self.valid = HISTORY;
        self.base = 0;
        self.head.fill(0);
        self.bits = 0;
        self.count = 0;
    }
    pub fn push(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        self.taken = self.taken.wrapping_add(data.len() as u32);
        while !data.is_empty() {
            if self.fill == BLOCK {
                self.block(false, out);
            }
            let n = data.len().min(BLOCK - self.fill);
            let at = HISTORY + self.fill;
            self.buf[at..at + n].copy_from_slice(&data[..n]);
            self.fill += n;
            data = &data[n..];
        }
    }
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.block(true, out);
        while self.count > 0 {
            out.push(self.bits as u8);
            self.bits >>= 8;
            self.count = self.count.saturating_sub(8);
        }
    }

    fn block(&mut self, last: bool, out: &mut Vec<u8>) {
        let freq = self.parse();
        self.write(&freq, last, out);
        if !last {
            self.buf.copy_within(self.fill..self.fill + HISTORY, 0);
            self.base = self.base.wrapping_add(self.fill as u16);
            self.valid = 0;
            self.fill = 0;
        }
    }

    /// Split the block into literals and matches.
    fn parse(&mut self) -> Freq {
        let mut freq = Freq {
            lit: [[0; 256]; 4],
            len: [0; 32],
            dist: [0; 32],
        };
        let buf = &self.buf[..];
        let head = &mut self.head;
        let end = HISTORY + self.fill;
        let (base, valid) = (self.base, self.valid);
        self.seqs.clear();
        let mut s = HISTORY;
        let mut from = s;
        let lits = &mut self.lits[..];
        let mut nlits = 0;
        'block: while s + 16 < end {
            // The longer nothing is found, the fewer places are tried, down to
            // one in eight to fifteen. That is another one each time, or repetition
            // at some distances would be passed by for good.
            let mut step = 32;
            let (dist, x) = loop {
                let v = load64(buf, s);
                let slot = &mut head[hash(v)];
                let here = base.wrapping_add(s as u16);
                let dist = usize::from(here.wrapping_sub(*slot));
                *slot = here;
                let x = v ^ load64(buf, s - dist.min(HISTORY));
                let farthest = (s - valid).min(HISTORY);
                // One branch for both, as either alone is hard to predict.
                if (x << 24 == 0) & (dist.wrapping_sub(1) < farthest) {
                    break (dist, x);
                }
                s += step >> 5;
                step = if step < 256 {
                    step + 1
                } else {
                    256 + (step + 35) % 256
                };
                if s + 16 >= end {
                    break 'block;
                }
            };
            // Most matches end within sixteen bytes, and how many is hard to
            // predict, so there is no branch on it up to there.
            let y = load64(buf, s + 8) ^ load64(buf, s + 8 - dist);
            let mut len = ((u128::from(y) << 64 | u128::from(x)).trailing_zeros() / 8) as usize;
            if len == 16 {
                len = common(buf, s - dist, s, MAX_MATCH.min(end - s));
            }
            let code = dist_code(dist);
            freq.len[usize::from(LENGTH_CODE[len - 3]) & 31] += 1;
            freq.dist[usize::from(code) & 31] += 1;
            let run = s - from;
            // Sixteen at once, as few runs are longer.
            lits[nlits..nlits + 16].copy_from_slice(&buf[from..from + 16]);
            if run > 16 {
                lits[nlits + 16..nlits + run].copy_from_slice(&buf[from + 16..s]);
            }
            nlits += run;
            self.seqs.push(Seq {
                literals: run as u16,
                dist: dist as u16,
                len: (len - 3) as u8,
                dist_code: code,
            });
            let next = s + len;
            if next + 8 < end {
                for at in [s + 1, s + 3, next - 2] {
                    head[hash(load64(buf, at))] = base.wrapping_add(at as u16);
                }
            }
            s = next;
            from = s;
        }
        lits[nlits..nlits + end - from].copy_from_slice(&buf[from..end]);
        nlits += end - from;
        self.nlits = nlits;
        literals(&mut freq.lit, &lits[..nlits]);
        freq
    }

    /// Write the block in whichever form is the smallest.
    fn write(&mut self, freq: &Freq, last: bool, out: &mut Vec<u8>) {
        let mut lit_freq = [0u32; 286];
        let [a, b, c, d] = &freq.lit;
        for (i, f) in lit_freq[..256].iter_mut().enumerate() {
            *f = a[i] + b[i] + c[i] + d[i];
        }
        lit_freq[256] = 1;
        lit_freq[257..].copy_from_slice(&freq.len[..29]);
        let mut dist_freq = [0u32; 30];
        dist_freq.copy_from_slice(&freq.dist[..30]);
        // Every block gets at least two literal/length codes and two
        // distance codes, as zlib does, so no decoder meets the one-code
        // special case. Those made up for that are never written.
        let used = (lit_freq, dist_freq);
        if lit_freq.iter().filter(|&&f| f != 0).count() < 2 {
            lit_freq[0] += 1;
        }
        for i in 0..2 {
            if dist_freq.iter().filter(|&&f| f != 0).count() < 2 && dist_freq[i] == 0 {
                dist_freq[i] = 1;
            }
        }
        let mut lit_lens = [0u8; 286];
        let mut dist_lens = [0u8; 30];
        huffman::lengths(&lit_freq, LIT_LIMIT, &mut lit_lens);
        huffman::lengths(&dist_freq, 15, &mut dist_lens);

        let mut extra = 0u64;
        let mut dyn_bits = 0u64;
        let mut fix_bits = 0u64;
        for (sym, &f) in used.0.iter().enumerate() {
            let f = u64::from(f);
            dyn_bits += f * u64::from(lit_lens[sym]);
            fix_bits += f * u64::from(FIXED_LIT_LENS[sym]);
            if sym >= 257 {
                extra += f * u64::from(LENGTH_EXTRA[sym - 257]);
            }
        }
        for ((&f, &len), &x) in used.1.iter().zip(&dist_lens).zip(&DIST_EXTRA) {
            let f = u64::from(f);
            dyn_bits += f * u64::from(len);
            fix_bits += f * 5;
            extra += f * u64::from(x);
        }
        let hlit = 1 + lit_lens.iter().rposition(|&l| l != 0).unwrap_or(256);
        let hdist = 1 + dist_lens.iter().rposition(|&l| l != 0).unwrap_or(0);
        let mut rle = Rle::new();
        let mut all = [0u8; 316];
        all[..hlit].copy_from_slice(&lit_lens[..hlit]);
        all[hlit..hlit + hdist].copy_from_slice(&dist_lens[..hdist]);
        rle.lengths(&all[..hlit + hdist]);
        let mut pre_lens = [0u8; 19];
        huffman::lengths(&rle.freq, 7, &mut pre_lens);
        let hclen = PRECODE_ORDER
            .iter()
            .rposition(|&i| pre_lens[i] != 0)
            .map_or(4, |i| (i + 1).max(4));
        let mut header_bits = 14 + 3 * hclen as u64;
        for &(sym, _) in rle.syms() {
            header_bits += u64::from(pre_lens[sym as usize]) + u64::from(Rle::extra(sym));
        }
        let dynamic = 3 + header_bits + dyn_bits + extra;
        let fixed = 3 + fix_bits + extra;
        let pad = u64::from((8 - (self.count + 3) % 8) % 8);
        let stored = 3 + pad + 32 + 8 * self.fill as u64;

        let best = stored.min(fixed).min(dynamic);
        let at = out.len();
        // A flush writes eight bytes, whatever it has.
        out.resize(at + (best / 8) as usize + 32, 0);
        let mut w = Bits {
            bits: self.bits,
            count: self.count,
            at,
            out,
        };
        w.put(u64::from(last), 1);
        if stored == best {
            w.put(0, 2);
            w.count = w.count.next_multiple_of(8);
            w.flush();
            let n = self.fill as u16;
            w.put(u64::from(n) | u64::from(!n) << 16, 32);
            w.flush();
            let end = w.at + self.fill;
            w.out[w.at..end].copy_from_slice(&self.buf[HISTORY..HISTORY + self.fill]);
            w.at = end;
        } else if fixed == best {
            w.put(1, 2);
            self.symbols(&mut w, &FIXED_LIT_LENS, &[5; 30]);
        } else {
            w.put(2, 2);
            w.put(hlit as u64 - 257, 5);
            w.put(hdist as u64 - 1, 5);
            w.put(hclen as u64 - 4, 4);
            w.flush();
            for &i in &PRECODE_ORDER[..hclen] {
                w.put(u64::from(pre_lens[i]), 3);
                w.flush();
            }
            let mut pre_codes = [0; 19];
            huffman::codes(&pre_lens, &mut pre_codes);
            for &(sym, value) in rle.syms() {
                w.put(
                    u64::from(pre_codes[sym as usize]),
                    u32::from(pre_lens[sym as usize]),
                );
                w.put(u64::from(value), Rle::extra(sym));
                w.flush();
            }
            self.symbols(&mut w, &lit_lens, &dist_lens);
        }
        (self.bits, self.count) = (w.bits, w.count);
        let at = w.at;
        out.truncate(at);
    }

    /// The symbols of the block, and the one for its end.
    fn symbols(&self, w: &mut Bits<'_>, lit_lens: &[u8], dist_lens: &[u8; 30]) {
        let mut lit_codes = [0u16; 288];
        huffman::codes(lit_lens, &mut lit_codes[..lit_lens.len()]);
        let mut dist_codes = [0u16; 30];
        huffman::codes(dist_lens, &mut dist_codes);
        // A code or a value to write, above its width in the low eight bits.
        let mut lit = [0u32; 256];
        for (t, (&c, &l)) in lit.iter_mut().zip(lit_codes.iter().zip(lit_lens)) {
            *t = u32::from(c) << 8 | u32::from(l);
        }
        let mut len = [0u32; 256];
        for (v, t) in len.iter_mut().enumerate() {
            let code = LENGTH_CODE[v] as usize;
            let bits = u32::from(lit_lens[257 + code]);
            let extra = (v + 3 - LENGTH_BASE[code] as usize) as u32;
            let value = u32::from(lit_codes[257 + code]) | (extra << bits);
            *t = (value << 8) | (bits + u32::from(LENGTH_EXTRA[code]));
        }
        let mut dist = [(0u32, 0u32); 32];
        for (i, t) in dist[..30].iter_mut().enumerate() {
            *t = (
                u32::from(dist_codes[i]) << 8 | u32::from(dist_lens[i]),
                u32::from(DIST_BASE[i]) << 8 | u32::from(DIST_EXTRA[i]),
            );
        }
        let lits = &self.lits[..];
        let mut at = 0;
        w.flush();
        for seq in &self.seqs {
            let end = at + usize::from(seq.literals);
            w.literals(lits, at, end, &lit);
            at = end;
            let e = len[usize::from(seq.len)];
            w.put(u64::from(e >> 8), e & 0xFF);
            let (code, extra) = dist[usize::from(seq.dist_code) & 31];
            w.put(u64::from(code >> 8), code & 0xFF);
            w.put(u64::from(u32::from(seq.dist) - (extra >> 8)), extra & 0xFF);
            w.flush();
        }
        w.literals(lits, at, self.nlits, &lit);
        w.put(u64::from(lit_codes[256]), u32::from(lit_lens[256]));
        w.flush();
    }
}

#[inline(always)]
fn literals(freq: &mut [[u32; 256]; 4], run: &[u8]) {
    let (four, rest) = run.as_chunks::<4>();
    for b in four {
        freq[0][usize::from(b[0])] += 1;
        freq[1][usize::from(b[1])] += 1;
        freq[2][usize::from(b[2])] += 1;
        freq[3][usize::from(b[3])] += 1;
    }
    for (f, b) in freq.iter_mut().zip(rest) {
        f[usize::from(*b)] += 1;
    }
}

/// Writes bits from the lowest up.
struct Bits<'a> {
    bits: u64,
    count: u32,
    at: usize,
    out: &'a mut Vec<u8>,
}
impl Bits<'_> {
    #[inline(always)]
    fn put(&mut self, value: u64, count: u32) {
        self.bits |= value << self.count;
        self.count += count;
    }
    /// Leaves at most seven bits.
    #[inline(always)]
    fn flush(&mut self) {
        self.out[self.at..self.at + 8].copy_from_slice(&self.bits.to_le_bytes());
        self.at += (self.count >> 3) as usize;
        self.bits >>= self.count & 56;
        self.count &= 7;
    }
    /// Code `lits[at..end]`. Every group is coded whole, and what is past the end
    /// taken off again, rather than guessing how many the last one has.
    #[inline(always)]
    fn literals(&mut self, lits: &[u8], mut at: usize, end: usize, table: &[u32; 256]) {
        loop {
            #[expect(clippy::unwrap_used, reason = "the slice is as long as the array")]
            let four: [u8; 4] = lits[at..at + 4].try_into().unwrap();
            let [a, b, c, d] = four.map(|b| table[usize::from(b)]);
            let ab = a & 0xFF;
            let abc = ab + (b & 0xFF);
            let abcd = abc + (c & 0xFF);
            let all = u64::from(a >> 8)
                | u64::from(b >> 8) << ab
                | u64::from(c >> 8) << abc
                | u64::from(d >> 8) << abcd;
            if at + 4 <= end {
                self.put(all, abcd + (d & 0xFF));
                self.flush();
                at += 4;
            } else {
                let used = [0, ab, abc, abcd][(end - at) & 3];
                self.put(all & ((1 << used) - 1), used);
                self.flush();
                return;
            }
        }
    }
}

/// The run-length coded code lengths of a dynamic block.
struct Rle {
    syms: [(u8, u8); 316],
    used: usize,
    freq: [u32; 19],
}
impl Rle {
    fn new() -> Self {
        Self {
            syms: [(0, 0); 316],
            used: 0,
            freq: [0; 19],
        }
    }
    fn syms(&self) -> &[(u8, u8)] {
        &self.syms[..self.used]
    }
    fn extra(sym: u8) -> u32 {
        match sym {
            16 => 2,
            17 => 3,
            18 => 7,
            _ => 0,
        }
    }
    fn put(&mut self, sym: u8, value: usize) {
        self.syms[self.used] = (sym, value as u8);
        self.used += 1;
        self.freq[usize::from(sym)] += 1;
    }
    fn lengths(&mut self, all: &[u8]) {
        for run in all.chunk_by(|a, b| a == b) {
            let v = run[0];
            let mut left = run.len();
            if v == 0 {
                while left >= 11 {
                    let n = left.min(138);
                    self.put(18, n - 11);
                    left -= n;
                }
                if left >= 3 {
                    self.put(17, left - 3);
                    left = 0;
                }
            } else {
                self.put(v, 0);
                left -= 1;
                while left >= 3 {
                    let n = left.min(6);
                    self.put(16, n - 3);
                    left -= n;
                }
            }
            for _ in 0..left {
                self.put(v, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use zlib_rs::{Inflate, InflateFlush, Status};

    fn deflate(enc: &mut Deflater, pieces: impl Iterator<Item = impl AsRef<[u8]>>) -> Vec<u8> {
        enc.reset();
        let mut out = Vec::new();
        for piece in pieces {
            enc.push(piece.as_ref(), &mut out);
        }
        enc.finish(&mut out);
        out
    }
    fn inflate(data: &[u8], len: usize) -> Vec<u8> {
        let mut dec = Inflate::new(false, 15);
        let mut out = vec![0; len + 1];
        let status = dec.decompress(data, &mut out, InflateFlush::Finish);
        assert_eq!(status, Ok(Status::StreamEnd));
        assert_eq!(dec.total_in(), data.len() as u64, "bytes after the end");
        out.truncate(usize::try_from(dec.total_out()).unwrap());
        out
    }
    /// What it gives has to come back, and no block may be longer than a stored
    /// one is.
    fn check(enc: &mut Deflater, data: &[u8]) -> Vec<u8> {
        let out = deflate(enc, std::iter::once(data));
        assert!(inflate(&out, data.len()) == data, "{} bytes", data.len());
        assert!(out.len() <= data.len() + 5 * (data.len() / BLOCK + 1));
        assert_eq!(enc.len() as usize, data.len());
        out
    }
    /// Pseudorandom bytes out of the first `symbols`.
    fn noise(len: usize, symbols: u32) -> Vec<u8> {
        let mut x = 0x2545_F491_u32;
        std::iter::repeat_with(|| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            ((x >> 8) % symbols) as u8
        })
        .take(len)
        .collect()
    }

    #[test]
    fn every_length_around_a_boundary_comes_back() {
        let mut enc = Deflater::new();
        let sources = [noise(200_000, 256), noise(200_000, 3), vec![0; 200_000]];
        let lengths = (0..600)
            .chain(BLOCK - 40..BLOCK + 40)
            .chain(2 * BLOCK - 20..2 * BLOCK + 20);
        for len in lengths {
            for source in &sources {
                check(&mut enc, &source[..len]);
            }
        }
    }

    /// Repetition at a distance, up to the farthest one and past it, for long
    /// enough that positions wrap. Few positions inside a match are kept, so some
    /// repetition is only found again after a while.
    #[test]
    fn matches_reach_as_far_as_the_format_allows() {
        let mut enc = Deflater::new();
        for period in [
            1, 2, 3, 4, 5, 7, 8, 9, 255, 256, 257, 258, 259, 32_767, 32_768,
        ] {
            let data = noise(period, 256).repeat(300_000 / period);
            let out = check(&mut enc, &data);
            assert!(
                out.len() < period + data.len() / 10,
                "{period}: {}",
                out.len()
            );
        }
        for period in [32_769, 65_535, 65_536, 65_537] {
            let data = noise(period, 256).repeat(4);
            let out = check(&mut enc, &data);
            assert!(out.len() > data.len() * 9 / 10, "{period}: {}", out.len());
        }
    }

    /// Fibonacci frequencies ask for codes longer than the limit.
    #[test]
    fn a_skewed_block_keeps_to_the_code_limit() {
        let (mut a, mut b) = (1, 1);
        let mut data = Vec::new();
        for symbol in 0..23 {
            data.resize(data.len() + a, symbol);
            (a, b) = (b, a + b);
        }
        // In an order without matches to speak of.
        let n = data.len();
        let shuffled: Vec<_> = (0..n).map(|i| data[i * 7_919 % n]).collect();
        check(&mut Deflater::new(), &shuffled);
    }

    /// Codes made up for the sake of old decoders cost nothing.
    #[test]
    fn the_smallest_form_is_chosen() {
        let data: Vec<_> = (0x90..=0xa5).collect();
        assert_eq!(check(&mut Deflater::new(), &data).len(), 26);
        assert_eq!(check(&mut Deflater::new(), b""), [3, 0]);
    }

    /// Bytes that match and bytes that do not, in runs of all lengths.
    fn body() -> impl Strategy<Value = Vec<u8>> {
        let piece = prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..300),
            (1..60_000_usize, 1..=256_u32).prop_map(|(len, symbols)| noise(len, symbols)),
            (any::<u8>(), 0..3000_usize).prop_map(|(byte, len)| vec![byte; len]),
            Just(b"{\"lat\":55.1234567,\"lon\":12.7654321},".to_vec()),
        ];
        // Each is there again for as often as it is picked.
        (
            proptest::collection::vec(piece, 1..6),
            proptest::collection::vec(any::<proptest::sample::Index>(), 0..24),
        )
            .prop_map(|(pieces, picks)| picks.iter().flat_map(|i| i.get(&pieces).clone()).collect())
    }
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]
        #[test]
        fn cuts_and_reuse_do_not_show(
            before in body(),
            data in body(),
            cuts in proptest::collection::vec(any::<proptest::sample::Index>(), 0..12),
        ) {
            let mut used = Deflater::new();
            check(&mut used, &before);
            // Left half way.
            used.push(&before, &mut Vec::new());
            let whole = check(&mut used, &data);
            let mut cuts: Vec<_> = cuts.iter().map(|i| i.index(data.len() + 1)).collect();
            cuts.extend([0, data.len()]);
            cuts.sort_unstable();
            let pieces = cuts.windows(2).map(|w| &data[w[0]..w[1]]);
            prop_assert!(deflate(&mut Deflater::new(), pieces) == whole);
        }
    }
}
