// Adapted from compress-lib under MIT. See NOTICE.
//! The raw DEFLATE (RFC 1951) encoder.
//!
//! Input is copied into a sliding window; a hash of three bytes indexes
//! chains of earlier positions (level 1 keeps only the newest position per
//! hash); greedy (levels 1 to 3) or lazy (4 to 9) matching turns the window
//! into literal and match symbols; level 0 cuts stored blocks of a fixed
//! size. Every 16,384 symbols (fewer for small windows) a block is written
//! as stored, fixed, or dynamic Huffman, whichever is smallest. Output waits
//! in a pending buffer of at most one block until the caller drains it.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "DEFLATE window offsets and symbol widths are bounded by the format, and bit output takes the low bits"
)]

use alloc::{vec, vec::Vec};

use super::huffman;
use super::{Progress, Status};

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;

const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;

const TOO_FAR: usize = 4096;

const FAR3: usize = 8192;

const WIN_PAD: usize = 8;

const STORED_CHUNK: usize = 16 * 1024;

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

#[inline]
fn dist_code(dist: usize) -> usize {
    let d = dist - 1;
    if d < 256 {
        DIST_CODE[d] as usize
    } else {
        DIST_CODE[256 + (d >> 7)] as usize
    }
}

const fn fixed_lit_lens() -> [u8; 288] {
    let mut l = [0u8; 288];
    let mut i = 0;
    while i < 288 {
        l[i] = if i < 144 {
            8
        } else if i < 256 {
            9
        } else if i < 280 {
            7
        } else {
            8
        };
        i += 1;
    }
    l
}
static FIXED_LIT_LENS: [u8; 288] = fixed_lit_lens();

#[derive(Clone, Copy)]
struct Params {
    good: usize,

    lazy: usize,

    nice: usize,

    chain: usize,
    lazy_matching: bool,
}

const fn params(level: u8) -> Params {
    let (good, lazy, nice, chain, lazy_matching) = match level {
        1 => (4, 4, 8, 1, false),
        2 => (4, 5, 16, 8, false),
        3 => (4, 6, 32, 32, false),
        4 => (4, 4, 16, 16, true),
        5 => (8, 16, 32, 32, true),
        6 => (8, 16, 128, 128, true),
        7 => (8, 32, 128, 256, true),
        8 => (32, 128, 258, 1024, true),
        9 => (32, 258, 258, 4096, true),
        _ => (0, 0, 0, 0, false),
    };
    Params {
        good,
        lazy,
        nice,
        chain,
        lazy_matching,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Flush {
    None,

    Finish,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MemoryConfig {
    hash_bits: u8,

    block_symbols: usize,
}

struct BlockScratch {
    lit_freq: [u32; 286],
    dist_freq: [u32; 30],
    lit_lens: [u8; 286],
    dist_lens: [u8; 30],
    lit_codes: [u16; 288],
    dist_codes: [u16; 30],

    rle: [(u8, u8); 316],
    rle_len: usize,
    pre_freq: [u32; 19],
    pre_lens: [u8; 19],
    pre_codes: [u16; 19],
}

impl BlockScratch {
    fn new() -> Self {
        Self {
            lit_freq: [0; 286],
            dist_freq: [0; 30],
            lit_lens: [0; 286],
            dist_lens: [0; 30],
            lit_codes: [0; 288],
            dist_codes: [0; 30],
            rle: [(0, 0); 316],
            rle_len: 0,
            pre_freq: [0; 19],
            pre_lens: [0; 19],
            pre_codes: [0; 19],
        }
    }
}

pub struct Deflater {
    level: u8,
    params: Params,
    window_bits: u8,

    win: Vec<u8>,

    size: usize,
    wsize: usize,

    keep: usize,
    strstart: usize,
    lookahead: usize,

    block_start: isize,
    hash_bits: u32,

    hash_mask: u32,

    chain_budget: i64,
    budget_pos: u64,

    slid: u64,
    head: Vec<u16>,
    prev: Vec<u16>,
    match_available: bool,
    match_length: usize,
    match_start: usize,
    prev_length: usize,
    prev_match: usize,

    misses: usize,

    syms: Vec<u32>,
    nsyms: usize,
    sym_cap: usize,
    scratch: alloc::boxed::Box<BlockScratch>,
    pending: Vec<u8>,
    pending_pos: usize,
    bitbuf: u64,
    bitcnt: u32,
    total_in: u64,
    total_out: u64,

    flush_written: bool,
    finished: bool,
}

impl core::fmt::Debug for Deflater {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Deflater")
            .field("level", &self.level)
            .field("window_bits", &self.window_bits)
            .field("total_in", &self.total_in)
            .field("total_out", &self.total_out)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Deflater {
    pub fn fast() -> Self {
        Self::build(1, 15, MemoryConfig::default())
    }
    fn build(level: u8, window_bits: u8, memory: MemoryConfig) -> Self {
        let wsize = 1usize << window_bits;
        // At least 8 KiB of buffer, so small windows still read input in
        // useful pieces; always a whole number of windows (the hash chains
        // are indexed modulo the window).
        let span = (8192 / wsize).max(2);
        // Level 1 probes once, so a table that stays in the first-level cache
        // is faster and loses little (D-040).
        let max_hash = if level == 1 { 12 } else { 15 };
        let hash_bits = match memory.hash_bits {
            0 => u32::from(window_bits + 1).clamp(9, max_hash),
            bits => u32::from(bits),
        };
        let sym_cap = match memory.block_symbols {
            0 => (1usize << (window_bits + 1)).clamp(1024, 16_384),
            n => n,
        };
        Self {
            level,
            params: params(level),
            window_bits,
            win: vec![0; wsize * span + WIN_PAD],
            size: wsize * span,
            wsize,
            keep: if span >= 3 {
                wsize
            } else {
                wsize - MIN_LOOKAHEAD
            },
            // Position 0 means "none" in the hash chains, so data starts at 1.
            strstart: 1,
            lookahead: 0,
            block_start: 1,
            hash_bits,
            hash_mask: hash_mask(level),
            chain_budget: CHAIN_BANK,
            budget_pos: 0,
            slid: 0,
            head: vec![0; 1 << hash_bits],
            prev: vec![0; wsize],
            match_available: false,
            match_length: MIN_MATCH - 1,
            match_start: 0,
            prev_length: MIN_MATCH - 1,
            prev_match: 0,
            misses: 0,
            syms: vec![0; sym_cap],
            nsyms: 0,
            sym_cap,
            scratch: alloc::boxed::Box::new(BlockScratch::new()),
            // One block is at most about four bytes per symbol (fixed codes,
            // longest extra bits), or the stored form of its input.
            pending: Vec::with_capacity(sym_cap * 4 + wsize * span + 64),
            pending_pos: 0,
            bitbuf: 0,
            bitcnt: 0,
            total_in: 0,
            total_out: 0,
            flush_written: false,
            finished: false,
        }
    }
    /// Return to the state [`build`](Self::build) leaves, keeping every
    /// allocation, so one encoder serves response after response. The
    /// tables are zeroed as a fresh one has them: the output of a reset
    /// encoder is byte for byte that of a new one.
    pub fn reset(&mut self) {
        self.win.fill(0);
        self.strstart = 1;
        self.lookahead = 0;
        self.block_start = 1;
        self.chain_budget = CHAIN_BANK;
        self.budget_pos = 0;
        self.slid = 0;
        self.head.fill(0);
        self.prev.fill(0);
        self.match_available = false;
        self.match_length = MIN_MATCH - 1;
        self.match_start = 0;
        self.prev_length = MIN_MATCH - 1;
        self.prev_match = 0;
        self.misses = 0;
        self.syms.fill(0);
        self.nsyms = 0;
        *self.scratch = BlockScratch::new();
        self.pending.clear();
        self.pending_pos = 0;
        self.bitbuf = 0;
        self.bitcnt = 0;
        self.total_in = 0;
        self.total_out = 0;
        self.flush_written = false;
        self.finished = false;
    }
    pub fn compress(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        flush: Flush,
    ) -> std::io::Result<Progress> {
        let mut consumed = 0;
        let mut produced = 0;
        if self.finished {
            if !input.is_empty() {
                return Err(std::io::Error::other("invalid deflate state"));
            }
            self.drain(output, &mut produced);
            let status = if self.pending_left() == 0 {
                Status::Done
            } else {
                Status::NeedsOutput
            };
            return Ok(Progress::new(0, produced, status));
        }
        loop {
            self.drain(output, &mut produced);
            if self.pending_left() > 0 {
                return Ok(Progress::new(consumed, produced, Status::NeedsOutput));
            }
            if self.flush_written && consumed == input.len() {
                self.flush_written = false;
                if flush == Flush::Finish {
                    self.finished = true;
                }
                return Ok(Progress::new(consumed, produced, Status::Done));
            }
            self.flush_written = false;
            let before = (consumed, self.strstart, self.lookahead);
            consumed += self.fill_window(&input[consumed..]);
            let all_in = consumed == input.len();
            let flushing = flush != Flush::None && all_in;
            self.process(flushing, true);
            if self.pending_left() > 0 {
                continue;
            }
            if !all_in {
                // Every round takes input or turns lookahead into output; a
                // round that does neither would repeat forever. Fail closed.
                if before == (consumed, self.strstart, self.lookahead) {
                    return Err(std::io::Error::other("invalid deflate state"));
                }
                continue;
            }
            if flush == Flush::None {
                return Ok(Progress::new(consumed, produced, Status::NeedsInput));
            }
            self.write_flush(flush);
            self.flush_written = true;
        }
    }
    fn pending_left(&self) -> usize {
        self.pending.len() - self.pending_pos
    }

    fn drain(&mut self, output: &mut [u8], produced: &mut usize) {
        let n = self.pending_left().min(output.len() - *produced);
        output[*produced..*produced + n]
            .copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
        self.pending_pos += n;
        *produced += n;
        self.total_out += n as u64;
        if self.pending_pos == self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        }
    }

    fn fill_window(&mut self, input: &[u8]) -> usize {
        let size = self.size;
        if size - self.strstart - self.lookahead < MIN_LOOKAHEAD
            && self.strstart >= self.keep + self.wsize
        {
            self.slide();
        }
        let room = size - self.strstart - self.lookahead;
        let n = room.min(input.len());
        let at = self.strstart + self.lookahead;
        self.win[at..at + n].copy_from_slice(&input[..n]);
        self.lookahead += n;
        self.total_in += n as u64;
        n
    }

    fn slide(&mut self) {
        let shift = (self.strstart - self.keep) / self.wsize * self.wsize;
        if shift == 0 {
            return;
        }
        if self.level == 0 && self.block_start < shift as isize {
            // Stored blocks are cut from the window; level 0 writes them
            // before the data leaves.
            self.end_block(false);
        }
        let end = self.strstart + self.lookahead;
        self.win.copy_within(shift..end, 0);
        self.strstart -= shift;
        self.match_start = self.match_start.saturating_sub(shift);
        self.prev_match = self.prev_match.saturating_sub(shift);
        self.block_start -= shift as isize;
        self.slid += shift as u64;
        // Positions are below 2^16 and so is the shift; entries that slide
        // out become 0, "none".
        let s = shift as u32;
        for h in self.head.iter_mut().chain(self.prev.iter_mut()) {
            *h = u32::from(*h).saturating_sub(s) as u16;
        }
    }

    fn literal(&mut self, b: u8) {
        self.syms[self.nsyms] = u32::from(b);
        self.nsyms += 1;
        self.scratch.lit_freq[b as usize] += 1;
    }

    #[inline]
    fn block_full(&mut self) {
        if self.nsyms >= self.sym_cap {
            let held = usize::from(self.match_available);
            self.strstart -= held;
            self.end_block(false);
            self.strstart += held;
        }
    }

    fn process(&mut self, flushing: bool, one_block: bool) {
        if self.level == 0 {
            // Blocks of exactly `chunk` bytes, so the cuts do not depend on
            // how the input arrived (D-057). A shorter block is cut only at a
            // flush, or when the window is completely full and cannot slide
            // yet: the same point however the input was split.
            let chunk = STORED_CHUNK.min(self.size / 2);
            while self.lookahead >= chunk {
                self.strstart += chunk;
                self.lookahead -= chunk;
                self.end_block(false);
            }
            let full = self.strstart + self.lookahead == self.size
                && self.strstart < self.keep + self.wsize;
            if (flushing || full) && self.lookahead > 0 {
                self.strstart += self.lookahead;
                self.lookahead = 0;
                self.end_block(false);
            }
            return;
        }
        loop {
            let used_up = if self.params.lazy_matching {
                self.lazy_run(flushing)
            } else {
                self.greedy_run(flushing)
            };
            self.block_full();
            if used_up {
                break;
            }
            // When the room left in `pending` could not take another block
            // of the largest size (4 bytes per symbol, the fixed-code bound
            // every block written is at most, plus the writer's slack), let
            // the caller drain it first, so `pending` never outgrows its
            // first allocation. Where blocks end does not change.
            if one_block
                && self.pending.capacity() - self.pending.len() < self.sym_cap * 4 + BLOCK_SLACK
            {
                return;
            }
        }
        if flushing && self.match_available {
            self.literal(self.win[self.strstart - 1]);
            self.match_available = false;
            self.block_full();
        }
    }

    #[inline(never)]
    fn fast_run(&mut self) {
        let lazy = self.params.lazy;
        let keep = self.keep;
        let shift = 32 - self.hash_bits;
        let cap = self.sym_cap;
        let mut s = self.strstart;
        let mut look = self.lookahead;
        let mut n = self.nsyms;
        let mut misses = self.misses;
        let win = &self.win[..];
        let head = &mut self.head[..];
        let syms = &mut self.syms[..];
        let freq = &mut *self.scratch;
        while look >= MIN_LOOKAHEAD && n < cap {
            let s4 = load32(win, s);
            let h = hash3(s4, shift);
            let cur = usize::from(head[h]);
            head[h] = s as u16;
            let mut len = 0;
            if cur != 0 && cur < s && s - cur <= keep && (load32(win, cur) ^ s4) & 0x00FF_FFFF == 0
            {
                len = MIN_MATCH
                    + common_prefix(win, cur + MIN_MATCH, s + MIN_MATCH, MAX_MATCH - MIN_MATCH);
                if len == MIN_MATCH && s - cur > FAR3 {
                    len = 0;
                }
            }
            if len >= MIN_MATCH {
                let dist = s - cur;
                syms[n] = ((dist as u32) << 16) | (len - MIN_MATCH) as u32;
                n += 1;
                freq.lit_freq[257 + LENGTH_CODE[len - MIN_MATCH] as usize] += 1;
                freq.dist_freq[dist_code(dist)] += 1;
                // At least MIN_LOOKAHEAD - MAX_MATCH bytes are left, enough to
                // hash every position inside a short match.
                look -= len;
                misses = 0;
                if len <= lazy {
                    for _ in 1..len {
                        s += 1;
                        head[hash3(load32(win, s), shift)] = s as u16;
                    }
                    s += 1;
                } else {
                    s += len;
                }
            } else {
                let b = win[s];
                syms[n] = u32::from(b);
                n += 1;
                freq.lit_freq[b as usize] += 1;
                look -= 1;
                s += 1;
                misses += 1;
                if misses > 64 {
                    // As in greedy_run (D-040).
                    let extra = ((misses - 64) >> 4).min(15).min(look).min(cap - n);
                    for &b in &win[s..s + extra] {
                        syms[n] = u32::from(b);
                        n += 1;
                        freq.lit_freq[b as usize] += 1;
                    }
                    s += extra;
                    look -= extra;
                }
            }
        }
        self.strstart = s;
        self.lookahead = look;
        self.nsyms = n;
        self.misses = misses;
    }

    fn greedy_run(&mut self, flushing: bool) -> bool {
        if self.level == 1 {
            self.fast_run();
        }
        let p = self.params;
        let wmask = self.wsize - 1;
        let keep = self.keep;
        let shift = 32 - self.hash_bits;
        let cap = self.sym_cap;
        let mut s = self.strstart;
        let mut look = self.lookahead;
        let mut misses = self.misses;
        let skip = self.level == 1;
        // One probe per position never follows a chain, so level 1 keeps
        // only the heads (D-055).
        let chained = p.chain > 1;
        let win = &self.win[..];
        let head = &mut self.head[..];
        let prev = &mut self.prev[..];
        let syms = &mut self.syms[..];
        let mut n = self.nsyms;
        let freq = &mut *self.scratch;
        let used_up = loop {
            if look < MIN_LOOKAHEAD && (!flushing || look == 0) {
                break true;
            }
            if n >= cap {
                break false;
            }
            let mut len = 0;
            let mut start = 0;
            if look >= MIN_MATCH {
                let s4 = load32(win, s);
                let h = hash3(s4, shift);
                let mut cur = usize::from(head[h]);
                if chained {
                    prev[s & wmask] = head[h];
                }
                head[h] = s as u16;
                let max = MAX_MATCH.min(look);
                let mut chain = p.chain;
                if cur != 0 && cur < s && s - cur <= keep {
                    let low = s.saturating_sub(keep).max(1);
                    // As in lazy_run: the four bytes ending a longer match
                    // first, once there is a match to beat (D-058).
                    let mut end = 0;
                    let mut s_end = 0;
                    loop {
                        if (len < MIN_MATCH || load32(win, cur + end) == s_end)
                            && (load32(win, cur) ^ s4) & 0x00FF_FFFF == 0
                        {
                            let l = MIN_MATCH
                                + common_prefix(
                                    win,
                                    cur + MIN_MATCH,
                                    s + MIN_MATCH,
                                    max - MIN_MATCH,
                                );
                            if l > len {
                                len = l;
                                start = cur;
                                if l >= p.nice.min(max) {
                                    break;
                                }
                                end = len - MIN_MATCH;
                                s_end = load32(win, s + end);
                            }
                        }
                        chain -= 1;
                        if chain == 0 {
                            break;
                        }
                        let next = usize::from(prev[cur & wmask]);
                        if next >= cur || next < low {
                            break;
                        }
                        cur = next;
                    }
                }
            }
            if skip && len == MIN_MATCH && s - start > FAR3 {
                len = 0;
            }
            if len >= MIN_MATCH {
                let dist = s - start;
                syms[n] = ((dist as u32) << 16) | (len - MIN_MATCH) as u32;
                n += 1;
                freq.lit_freq[257 + LENGTH_CODE[len - MIN_MATCH] as usize] += 1;
                freq.dist_freq[dist_code(dist)] += 1;
                look -= len;
                misses = 0;
                if len <= p.lazy && look >= MIN_MATCH {
                    for _ in 1..len {
                        s += 1;
                        if chained {
                            insert_at(head, prev, win, s, HASH3, shift, wmask);
                        } else {
                            head[hash3(load32(win, s), shift)] = s as u16;
                        }
                    }
                    s += 1;
                } else {
                    s += len;
                }
            } else {
                let b = win[s];
                syms[n] = u32::from(b);
                n += 1;
                freq.lit_freq[b as usize] += 1;
                look -= 1;
                s += 1;
                misses += 1;
                // Level 1 on data that keeps missing (compressed or random
                // input): search only every few positions, more sparsely
                // the longer the run of misses (D-040).
                if skip && misses > 64 {
                    let extra = ((misses - 64) >> 4).min(15).min(look).min(cap - n);
                    for &b in &win[s..s + extra] {
                        syms[n] = u32::from(b);
                        n += 1;
                        freq.lit_freq[b as usize] += 1;
                    }
                    s += extra;
                    look -= extra;
                }
            }
        };
        self.strstart = s;
        self.lookahead = look;
        self.nsyms = n;
        self.misses = misses;
        self.match_length = MIN_MATCH - 1;
        used_up
    }

    fn lazy_run(&mut self, flushing: bool) -> bool {
        let p = self.params;
        let wmask = self.wsize - 1;
        let keep = self.keep;
        let shift = 32 - self.hash_bits;
        // Lazy levels always hash four bytes (`hash_mask`), as constants
        // here so the loop keeps no register for them.
        debug_assert_eq!(self.hash_mask, HASH4);
        let mask = HASH4;
        // A position is hashed only with all its hashed bytes in the
        // lookahead, so no hash reads past the input (which would make the
        // chains depend on how the input arrived).
        let hlen = hash_len(HASH4);
        // Kept in memory and touched only by searches longer than
        // `CHAIN_FREE`, so it costs the short ones nothing.
        let mut budget = Budget {
            left: self.chain_budget,
            earned_to: self.budget_pos,
            base: self.slid,
            granted: false,
        };
        let cap = self.sym_cap;
        let mut s = self.strstart;
        let mut look = self.lookahead;
        let mut available = self.match_available;
        let mut match_length = self.match_length;
        let mut match_start = self.match_start;
        let mut prev_length;
        let mut prev_match;
        let win = &self.win[..];
        let head = &mut self.head[..];
        let prev = &mut self.prev[..];
        let syms = &mut self.syms[..];
        let mut n = self.nsyms;
        let freq = &mut *self.scratch;
        let used_up = loop {
            if look < MIN_LOOKAHEAD && (!flushing || look == 0) {
                break true;
            }
            if n >= cap {
                break false;
            }
            let mut cur = 0;
            let mut s4 = 0;
            if look >= hlen {
                s4 = load32(win, s);
                let h = hash(s4, mask, shift);
                cur = usize::from(head[h]);
                prev[s & wmask] = head[h];
                head[h] = s as u16;
            }
            prev_length = match_length;
            prev_match = match_start;
            match_length = MIN_MATCH - 1;
            if cur != 0 && prev_length < p.lazy && cur < s && s - cur <= keep {
                // Search for a match longer than the one held back.
                let max = MAX_MATCH.min(look);
                let nice = p.nice.min(max);
                let full = if prev_length >= p.good {
                    p.chain >> 2
                } else {
                    p.chain
                };
                // The first `CHAIN_FREE` steps are free; more come from the
                // budget, so input that keeps every chain full of short
                // matches gets about the search ordinary data uses, not ten
                // times more. Short walks never touch the budget.
                let mut chain = full.min(CHAIN_FREE);
                let mut extra = full - chain;
                let mut best = prev_length;
                // Candidates at or above `low` are inside the window.
                let low = s.saturating_sub(keep).max(1);
                // The four bytes ending a longer match, checked first (zlib's
                // scan end, two bytes wider): a candidate that differs there
                // cannot beat `best` (D-058).
                let mut end = best.max(MIN_MATCH) - MIN_MATCH;
                let mut s_end = load32(win, s + end);
                while best < max {
                    if (best < MIN_MATCH || load32(win, cur + end) == s_end)
                        && (load32(win, cur) ^ s4) & 0x00FF_FFFF == 0
                    {
                        let l = MIN_MATCH
                            + common_prefix(win, cur + MIN_MATCH, s + MIN_MATCH, max - MIN_MATCH);
                        if l > best {
                            best = l;
                            match_start = cur;
                            if l >= nice {
                                break;
                            }
                            end = best - MIN_MATCH;
                            s_end = load32(win, s + end);
                        }
                    }
                    chain -= 1;
                    if chain == 0 {
                        if extra == 0 {
                            break;
                        }
                        chain = budget.grant(s, extra);
                        if chain == 0 {
                            break;
                        }
                        extra -= chain;
                    }
                    let next = usize::from(prev[cur & wmask]);
                    if next >= cur || next < low {
                        break;
                    }
                    cur = next;
                }
                if budget.granted {
                    budget.refund(chain);
                }
                match_length = best.min(look);
                if match_length == MIN_MATCH && s - match_start > TOO_FAR {
                    match_length = MIN_MATCH - 1;
                }
            }
            if prev_length >= MIN_MATCH && match_length <= prev_length {
                let max_insert = (s + look).saturating_sub(hlen);
                let dist = s - 1 - prev_match;
                syms[n] = ((dist as u32) << 16) | (prev_length - MIN_MATCH) as u32;
                n += 1;
                freq.lit_freq[257 + LENGTH_CODE[prev_length - MIN_MATCH] as usize] += 1;
                freq.dist_freq[dist_code(dist)] += 1;
                look -= prev_length - 1;
                for _ in 0..prev_length - 2 {
                    s += 1;
                    if s <= max_insert {
                        insert_at(head, prev, win, s, mask, shift, wmask);
                    }
                }
                available = false;
                match_length = MIN_MATCH - 1;
                s += 1;
            } else if available {
                let b = win[s - 1];
                syms[n] = u32::from(b);
                n += 1;
                freq.lit_freq[b as usize] += 1;
                s += 1;
                look -= 1;
            } else {
                available = true;
                s += 1;
                look -= 1;
            }
        };
        self.strstart = s;
        self.lookahead = look;
        self.chain_budget = budget.left;
        self.budget_pos = budget.earned_to;
        self.nsyms = n;
        self.match_available = available;
        self.match_length = match_length;
        self.match_start = match_start;
        self.prev_length = match_length;
        used_up
    }

    // ---- bit output ----------------------------------------------------

    #[inline]
    fn put(&mut self, value: u32, bits: u32) {
        self.bitbuf |= u64::from(value) << self.bitcnt;
        self.bitcnt += bits;
        if self.bitcnt >= 32 {
            self.pending
                .extend_from_slice(&(self.bitbuf as u32).to_le_bytes());
            self.bitbuf >>= 32;
            self.bitcnt -= 32;
        }
    }

    fn align(&mut self) {
        while self.bitcnt > 0 {
            self.pending.push(self.bitbuf as u8);
            self.bitbuf >>= 8;
            self.bitcnt = self.bitcnt.saturating_sub(8);
        }
        self.bitbuf = 0;
    }

    fn write_flush(&mut self, flush: Flush) {
        match flush {
            Flush::None => {}
            Flush::Finish => {
                self.end_block(true);
                self.align();
            }
        }
    }

    fn end_block(&mut self, last: bool) {
        let stored_len = (self.strstart as isize - self.block_start).max(0) as usize;
        if self.nsyms == 0 && stored_len == 0 && !last {
            return;
        }
        let stored_ok = self.block_start >= 0;
        if self.level == 0 && stored_ok {
            self.write_stored(self.block_start as usize, stored_len, last);
        } else {
            self.write_huffman_or_stored(stored_ok, stored_len, last);
        }
        self.nsyms = 0;
        self.scratch.lit_freq.fill(0);
        self.scratch.dist_freq.fill(0);
        self.block_start = self.strstart as isize;
    }

    fn write_stored(&mut self, start: usize, len: usize, last: bool) {
        let mut at = start;
        let mut left = len;
        loop {
            let n = left.min(65_535);
            let final_piece = n == left;
            self.put(u32::from(last && final_piece), 1);
            self.put(0, 2);
            self.align();
            self.pending.extend_from_slice(&(n as u16).to_le_bytes());
            self.pending.extend_from_slice(&(!(n as u16)).to_le_bytes());
            self.pending.extend_from_slice(&self.win[at..at + n]);
            at += n;
            left -= n;
            if final_piece {
                break;
            }
        }
    }

    fn write_huffman_or_stored(&mut self, stored_ok: bool, stored_len: usize, last: bool) {
        let s = &mut *self.scratch;
        s.lit_freq[256] = 1;
        // Every block gets at least two literal/length codes and two
        // distance codes, as zlib does, so no decoder meets the one-code
        // special case.
        let lit_used = s.lit_freq.iter().filter(|&&f| f != 0).count();
        if lit_used < 2 {
            s.lit_freq[if s.lit_freq[0] == 0 { 0 } else { 1 }] += 1;
        }
        let dist_used = s.dist_freq.iter().filter(|&&f| f != 0).count();
        if dist_used == 0 {
            s.dist_freq[0] = 1;
            s.dist_freq[1] = 1;
        } else if dist_used == 1 {
            let d = if s.dist_freq[0] == 0 { 0 } else { 1 };
            s.dist_freq[d] = 1;
        }
        huffman::lengths(&s.lit_freq, 15, &mut s.lit_lens);
        huffman::lengths(&s.dist_freq, 15, &mut s.dist_lens);

        // Payload bits under each code; extra bits are the same for both.
        let mut extra: u64 = 0;
        let mut dyn_bits: u64 = 0;
        let mut fix_bits: u64 = 0;
        for sym in 0..286 {
            let f = u64::from(s.lit_freq[sym]);
            if f == 0 {
                continue;
            }
            dyn_bits += f * u64::from(s.lit_lens[sym]);
            fix_bits += f * u64::from(FIXED_LIT_LENS[sym]);
            if sym >= 257 {
                extra += f * u64::from(LENGTH_EXTRA[sym - 257]);
            }
        }
        for ((&f, &len), &x) in s.dist_freq.iter().zip(&s.dist_lens).zip(&DIST_EXTRA) {
            let f = u64::from(f);
            dyn_bits += f * u64::from(len);
            fix_bits += f * 5;
            extra += f * u64::from(x);
        }
        // The forced dummy symbols are counted above but never written: the
        // estimate is a few bits high for both codes alike.
        let hlit = 257
            + s.lit_lens[257..286]
                .iter()
                .rposition(|&l| l != 0)
                .map_or(0, |i| i + 1);
        let hdist = 1 + s.dist_lens.iter().rposition(|&l| l != 0).unwrap_or(0);
        rle_lengths(s, hlit, hdist);
        huffman::lengths(&s.pre_freq, 7, &mut s.pre_lens);
        let hclen = 4 + PRECODE_ORDER
            .iter()
            .rposition(|&i| s.pre_lens[i] != 0)
            .map_or(0, |i| (i + 1).saturating_sub(4));
        let mut header_bits = 14 + 3 * hclen as u64;
        for &(sym, _) in &s.rle[..s.rle_len] {
            header_bits += u64::from(s.pre_lens[sym as usize]);
            header_bits += match sym {
                16 => 2,
                17 => 3,
                18 => 7,
                _ => 0,
            };
        }
        let dynamic = 3 + header_bits + dyn_bits + extra;
        let fixed = 3 + fix_bits + extra;
        let pad = u64::from((8 - (self.bitcnt + 3) % 8) % 8);
        let pieces = (stored_len as u64).div_ceil(65_535).max(1);
        let stored = pieces * (3 + 32) + pad + 8 * stored_len as u64 + (pieces - 1) * 5;

        if stored_ok && stored <= fixed.min(dynamic) {
            self.write_stored(self.block_start as usize, stored_len, last);
            return;
        }
        if fixed <= dynamic {
            self.put(u32::from(last), 1);
            self.put(1, 2);
            let mut lit_codes = [0u16; 288];
            huffman::codes(&FIXED_LIT_LENS, &mut lit_codes);
            let mut dist_codes = [0u16; 30];
            huffman::codes(&[5u8; 30], &mut dist_codes);
            self.write_symbols(
                &lit_codes,
                &FIXED_LIT_LENS,
                &dist_codes,
                &[5u8; 30],
                fix_bits + extra,
            );
        } else {
            self.put(u32::from(last), 1);
            self.put(2, 2);
            self.put((hlit - 257) as u32, 5);
            self.put((hdist - 1) as u32, 5);
            self.put((hclen - 4) as u32, 4);
            let s = &mut *self.scratch;
            huffman::codes(&s.pre_lens, &mut s.pre_codes);
            huffman::codes(&s.lit_lens, &mut s.lit_codes[..286]);
            huffman::codes(&s.dist_lens, &mut s.dist_codes);
            for &i in &PRECODE_ORDER[..hclen] {
                let l = self.scratch.pre_lens[i];
                self.put(u32::from(l), 3);
            }
            for k in 0..self.scratch.rle_len {
                let (sym, value) = self.scratch.rle[k];
                let code = self.scratch.pre_codes[sym as usize];
                let len = self.scratch.pre_lens[sym as usize];
                self.put(u32::from(code), u32::from(len));
                match sym {
                    16 => self.put(u32::from(value), 2),
                    17 => self.put(u32::from(value), 3),
                    18 => self.put(u32::from(value), 7),
                    _ => {}
                }
            }
            let lit_codes = self.scratch.lit_codes;
            let lit_lens = self.scratch.lit_lens;
            let dist_codes = self.scratch.dist_codes;
            let dist_lens = self.scratch.dist_lens;
            self.write_symbols(
                &lit_codes,
                &lit_lens,
                &dist_codes,
                &dist_lens,
                dyn_bits + extra,
            );
        }
    }

    fn write_symbols(
        &mut self,
        lit_codes: &[u16],
        lit_lens: &[u8],
        dist_codes: &[u16],
        dist_lens: &[u8],
        payload_bits: u64,
    ) {
        // The bit buffer lives in locals for the whole block. A symbol is at
        // most 48 bits (a 15-bit length code with 5 extra bits, a 15-bit
        // distance code with 13), so with at most 7 bits left over it always
        // fits in 64: each symbol is one eight-byte store into room sized
        // for the whole block, then the whole bytes are kept (D-056). The
        // room is the block's counted size plus the eight bytes the last
        // store may reach past it, so `pending` never grows past the
        // capacity it was built with (`process` stops for a drain before
        // the room left could not take a block of 4 bytes per symbol,
        // D-064).
        let mut bits = self.bitbuf;
        let mut count = self.bitcnt;
        let out = &mut self.pending;
        let mut at = out.len();
        let room =
            usize::try_from((u64::from(count) + payload_bits).div_ceil(8)).unwrap_or(usize::MAX);
        out.resize(at + room + 8, 0);
        let buf = &mut out[..];
        let mut flush = |bits: &mut u64, count: &mut u32, at: &mut usize| {
            buf[*at..*at + 8].copy_from_slice(&bits.to_le_bytes());
            let whole = *count & !7;
            *at += (whole >> 3) as usize;
            // `whole` can be 64 only with count 64, which a symbol never
            // reaches; checked shifts keep it defined anyway.
            *bits = bits.checked_shr(whole).unwrap_or(0);
            *count -= whole;
        };
        // Per-block tables, so a literal is one load and a match two: the
        // code and its length for each literal; for each match length the
        // length code with its extra bits and their total size; the code and
        // its length for each distance symbol.
        let mut lit_tab = [0u32; 256];
        for (t, (&c, &l)) in lit_tab.iter_mut().zip(lit_codes.iter().zip(lit_lens)) {
            *t = u32::from(c) | (u32::from(l) << 16);
        }
        let mut len_tab = [0u32; 256];
        for (v, t) in len_tab.iter_mut().enumerate() {
            let code = LENGTH_CODE[v] as usize;
            let len_bits = u32::from(lit_lens[257 + code]);
            let extra = (v + MIN_MATCH - LENGTH_BASE[code] as usize) as u32;
            let value = u32::from(lit_codes[257 + code]) | (extra << len_bits);
            *t = (value << 8) | (len_bits + u32::from(LENGTH_EXTRA[code]));
        }
        let mut dist_tab = [0u32; 30];
        for (t, (&c, &l)) in dist_tab.iter_mut().zip(dist_codes.iter().zip(dist_lens)) {
            *t = u32::from(c) | (u32::from(l) << 16);
        }
        // Down to at most 7 bits before the first symbol.
        flush(&mut bits, &mut count, &mut at);
        for &sym in &self.syms[..self.nsyms] {
            let dist = (sym >> 16) as usize;
            let litlen = (sym & 0xFFFF) as usize;
            if dist == 0 {
                let e = lit_tab[litlen & 0xFF];
                bits |= u64::from(e & 0xFFFF) << count;
                count += e >> 16;
            } else {
                let e = len_tab[litlen & 0xFF];
                bits |= u64::from(e >> 8) << count;
                count += e & 0xFF;
                let d = dist_code(dist);
                let e = dist_tab[d];
                let dist_bits = e >> 16;
                let extra = (dist - DIST_BASE[d] as usize) as u64;
                bits |= (u64::from(e & 0xFFFF) | (extra << dist_bits)) << count;
                count += dist_bits + u32::from(DIST_EXTRA[d]);
            }
            flush(&mut bits, &mut count, &mut at);
        }
        bits |= u64::from(lit_codes[256]) << count;
        count += u32::from(lit_lens[256]);
        flush(&mut bits, &mut count, &mut at);
        out.truncate(at);
        // The rest of the writer keeps fewer than 32 bits in the buffer.
        self.bitbuf = bits;
        self.bitcnt = count;
    }
}

#[inline(always)]
fn load32(win: &[u8], pos: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&win[pos..pos + 4]);
    u32::from_le_bytes(b)
}

#[inline(always)]
fn hash3(v: u32, shift: u32) -> usize {
    hash(v, HASH3, shift)
}

#[inline(always)]
fn hash(v: u32, mask: u32, shift: u32) -> usize {
    ((v & mask).wrapping_mul(0x9E37_79B1) >> shift) as usize
}

struct Budget {
    left: i64,

    earned_to: u64,

    base: u64,

    granted: bool,
}

impl Budget {
    #[cold]
    #[inline(never)]
    fn grant(&mut self, s: usize, want: usize) -> usize {
        let at = self.base + s as u64;
        let gained = at
            .saturating_sub(self.earned_to)
            .saturating_mul(CHAIN_BUDGET as u64);
        self.left = (self.left + i64::try_from(gained).unwrap_or(CHAIN_BANK)).min(CHAIN_BANK);
        self.earned_to = at;
        let grant = want.min(self.left.max(0) as usize);
        self.left -= grant as i64;
        self.granted = grant > 0;
        grant
    }

    #[cold]
    #[inline(never)]
    fn refund(&mut self, unused: usize) {
        self.left += unused as i64;
        self.granted = false;
    }
}

const CHAIN_FREE: usize = 16;

const CHAIN_BUDGET: i64 = 64;

const CHAIN_BANK: i64 = CHAIN_BUDGET * 32 * 1024;

const BLOCK_SLACK: usize = 32;

const HASH3: u32 = 0x00FF_FFFF;

const HASH4: u32 = 0xFFFF_FFFF;

const fn hash_mask(level: u8) -> u32 {
    if params(level).lazy_matching {
        HASH4
    } else {
        HASH3
    }
}

const fn hash_len(mask: u32) -> usize {
    if mask == HASH4 { 4 } else { MIN_MATCH }
}

#[inline(always)]
fn insert_at(
    head: &mut [u16],
    prev: &mut [u16],
    win: &[u8],
    pos: usize,
    mask: u32,
    shift: u32,
    wmask: usize,
) -> usize {
    let h = hash(load32(win, pos), mask, shift);
    let old = head[h];
    prev[pos & wmask] = old;
    head[h] = pos as u16;
    usize::from(old)
}

#[inline]
fn common_prefix(win: &[u8], a: usize, b: usize, max: usize) -> usize {
    let mut n = 0;
    while n + 8 <= max {
        let mut x = [0u8; 8];
        let mut y = [0u8; 8];
        x.copy_from_slice(&win[a + n..a + n + 8]);
        y.copy_from_slice(&win[b + n..b + n + 8]);
        let diff = u64::from_le_bytes(x) ^ u64::from_le_bytes(y);
        if diff != 0 {
            return n + (diff.trailing_zeros() / 8) as usize;
        }
        n += 8;
    }
    while n < max && win[a + n] == win[b + n] {
        n += 1;
    }
    n
}

fn rle_lengths(s: &mut BlockScratch, hlit: usize, hdist: usize) {
    let mut all = [0u8; 316];
    all[..hlit].copy_from_slice(&s.lit_lens[..hlit]);
    all[hlit..hlit + hdist].copy_from_slice(&s.dist_lens[..hdist]);
    let all = &all[..hlit + hdist];
    s.pre_freq = [0; 19];
    s.rle_len = 0;
    let push = |s: &mut BlockScratch, sym: u8, value: u8| {
        s.rle[s.rle_len] = (sym, value);
        s.rle_len += 1;
        s.pre_freq[sym as usize] += 1;
    };
    let mut i = 0;
    while i < all.len() {
        let v = all[i];
        let mut run = 1;
        while i + run < all.len() && all[i + run] == v {
            run += 1;
        }
        i += run;
        if v == 0 {
            while run >= 11 {
                let n = run.min(138);
                push(s, 18, (n - 11) as u8);
                run -= n;
            }
            if run >= 3 {
                push(s, 17, (run - 3) as u8);
                run = 0;
            }
            for _ in 0..run {
                push(s, 0, 0);
            }
        } else {
            push(s, v, 0);
            run -= 1;
            while run >= 3 {
                let n = run.min(6);
                push(s, 16, (n - 3) as u8);
                run -= n;
            }
            for _ in 0..run {
                push(s, v, 0);
            }
        }
    }
}
