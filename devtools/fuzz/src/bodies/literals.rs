//! Whether the coded literals of a block of zstd keep two rules of RFC 8878 (4.2): codes of at most
//! 11 bits, and streams that each end at their first bit with as many symbols as they are to have.
//! The description of the codes is read for that, and not judged in every point.
//!
//! Neither decoder says so. mzstd, that of the client, takes some that are not, on purpose, as the
//! decoder of the zstd project does. ruzstd adds up the symbols of the four streams, and goes on
//! with other ones than mzstd if one has more and the next one less.

/// Reads from the last bit to the first. What comes before the first one is zeros.
struct Backward<'a> {
    bytes: &'a [u8],
    left: isize,
}
impl<'a> Backward<'a> {
    /// The highest bit that is set says where the stream begins.
    fn new(bytes: &'a [u8]) -> Option<Self> {
        let last = bytes.last().filter(|&&byte| byte != 0)?;
        let bits = 8 * bytes.len() - 1 - usize::try_from(last.leading_zeros()).ok()?;
        let left = isize::try_from(bits).ok()?;
        Some(Self { bytes, left })
    }
    fn peek(&self, bits: u32) -> usize {
        (1..=isize::try_from(bits).expect("a few")).fold(0, |value, back| {
            let bit = usize::try_from(self.left - back)
                .ok()
                .map_or(0, |at| self.bytes[at / 8] >> (at % 8) & 1);
            value << 1 | usize::from(bit)
        })
    }
    fn skip(&mut self, bits: u32) {
        self.left -= isize::try_from(bits).expect("a few");
    }
    fn read(&mut self, bits: u32) -> usize {
        let value = self.peek(bits);
        self.skip(bits);
        value
    }
}

/// For each state of FSE its symbol, and the number of bits and the base of the next state.
struct States {
    log: u32,
    rows: Vec<(u8, u32, usize)>,
}

/// The table at the start of `bytes`, and how many it takes (4.1.1).
fn states(bytes: &[u8]) -> Option<(States, usize)> {
    let mut at = 0;
    let peek = |at: usize, bits: u32| {
        (0..bits).fold(0usize, |value, bit| {
            let place = at + bit as usize;
            let byte = bytes.get(place / 8).copied().unwrap_or(0);
            value | usize::from(byte >> (place % 8) & 1) << bit
        })
    };
    let log = u32::try_from(peek(at, 4)).ok()? + 5;
    at += 4;
    if log > 6 {
        return None;
    }
    let size = 1usize << log;
    // One more than the share of a symbol, so 0 is for less than one.
    let mut shares = Vec::new();
    let mut left = size;
    while left > 0 {
        let most = left + 1;
        let bits = usize::BITS - most.leading_zeros();
        let short = (1 << bits) - 1 - most;
        let mut share = peek(at, bits - 1);
        if share < short {
            at += bits as usize - 1;
        } else {
            share = peek(at, bits);
            at += bits as usize;
            if share >= 1 << (bits - 1) {
                share -= short;
            }
        }
        shares.push(share);
        left = left.checked_sub(if share == 0 { 1 } else { share - 1 })?;
        // Behind one that is not there come numbers of others that are not. After three comes more.
        let mut more = if share == 1 { 3 } else { 0 };
        while more == 3 {
            more = peek(at, 2);
            at += 2;
            shares.resize(shares.len() + more, 1);
        }
        if shares.len() > 256 || at > 8 * bytes.len() {
            return None;
        }
    }

    if shares.iter().filter(|&&share| share != 1).count() < 2 {
        return None;
    }
    let mut symbols = vec![0; size];
    let mut end = size;
    for (symbol, _) in shares.iter().enumerate().filter(|(_, share)| **share == 0) {
        end -= 1;
        symbols[end] = symbol;
    }
    let mut place = 0;
    for (symbol, &share) in shares.iter().enumerate() {
        for _ in 1..share {
            symbols[place] = symbol;
            loop {
                place = (place + (size >> 1) + (size >> 3) + 3) % size;
                if place < end {
                    break;
                }
            }
        }
    }
    let mut next: Vec<usize> = shares.iter().map(|&share| share.max(2) - 1).collect();
    let rows = symbols.into_iter().map(|symbol| {
        let number = next[symbol];
        next[symbol] += 1;
        let bits = log - number.ilog2();
        Some((u8::try_from(symbol).ok()?, bits, (number << bits) - size))
    });
    let rows = rows.collect::<Option<_>>()?;
    Some((States { log, rows }, at.div_ceil(8)))
}

/// The weights of all symbols but the last one, and how many bytes they take (4.2.1).
fn weights(bytes: &[u8]) -> Option<(Vec<u8>, usize)> {
    let (&head, rest) = bytes.split_first()?;
    if head >= 128 {
        let count = usize::from(head) - 127;
        let packed = rest.get(..count.div_ceil(2))?;
        let mut weights: Vec<u8> = packed
            .iter()
            .flat_map(|byte| [byte >> 4, byte & 15])
            .collect();
        weights.truncate(count);
        return Some((weights, 1 + packed.len()));
    }
    let packed = rest.get(..head.into())?;
    let (States { log, rows }, used) = states(packed)?;
    let mut bits = Backward::new(packed.get(used..)?)?;
    // Two states take turns, and the one that is not over has the last word.
    let mut turns = [bits.read(log), bits.read(log)];
    if bits.left < 0 {
        return None;
    }
    let mut weights = Vec::new();
    loop {
        let (symbol, more, base) = rows[turns[0]];
        weights.push(symbol);
        turns[0] = base + bits.read(more);
        if bits.left < 0 {
            weights.push(rows[turns[1]].0);
            break;
        }
        if weights.len() > 255 {
            return None;
        }
        turns.swap(0, 1);
    }
    (weights.len() <= 255).then_some((weights, 1 + packed.len()))
}

/// The length of the code that begins with the bits of each index.
struct Tree {
    most: u32,
    lengths: Vec<u32>,
}

fn tree(bytes: &[u8]) -> Option<(Tree, usize)> {
    let (weights, used) = weights(bytes)?;
    if weights.iter().any(|&weight| weight > 12) {
        return None;
    }
    let share = |weight: u8| {
        if weight == 0 {
            0
        } else {
            1usize << (weight - 1)
        }
    };
    let sum: usize = weights.iter().copied().map(share).sum();
    if sum == 0 {
        return None;
    }
    let most = sum.ilog2() + 1;
    let last = (1usize << most) - sum;
    if !last.is_power_of_two() {
        return None;
    }
    // The longest codes come first. A symbol has as many places as its share.
    let mut shares: Vec<usize> = weights.iter().copied().map(share).collect();
    shares.push(last);
    shares.retain(|&share| share > 0);
    shares.sort_unstable();
    let lengths = shares
        .into_iter()
        .flat_map(|share| std::iter::repeat_n(most - share.ilog2(), share))
        .collect();
    Some((Tree { most, lengths }, used))
}

/// Of the last block with one, which the next can use again.
#[derive(Default)]
pub struct Literals(Option<Tree>);

impl Literals {
    /// `None` is for a block without coded literals, and for one whose codes or streams could not
    /// be read here. Then it is for the decoders to say what is wrong.
    pub fn exact(&mut self, block: &[u8]) -> Option<bool> {
        let kind = block.first()? & 3;
        if kind < 2 {
            return None;
        }
        let (head, size_bits, four) = match block[0] >> 2 & 3 {
            0 => (3, 10, false),
            1 => (3, 10, true),
            2 => (4, 14, true),
            _ => (5, 18, true),
        };
        let digits = block.get(..head)?.iter().rev();
        let number = digits.fold(0u64, |number, &byte| number << 8 | u64::from(byte)) >> 4;
        let mask = (1u64 << size_bits) - 1;
        let part = |number: u64| usize::try_from(number & mask).ok();
        let (count, size) = (part(number)?, part(number >> size_bits)?);
        let mut coded = block.get(head..head + size)?;
        if kind == 2 {
            self.0 = None;
            let (new, used) = tree(coded)?;
            self.0 = Some(new);
            coded = &coded[used..];
        }
        let tree = self.0.as_ref()?;
        if tree.most > 11 {
            return Some(false);
        }
        if !four {
            return tree.has(coded, count);
        }
        let (jumps, mut streams) = coded.split_at_checked(6)?;
        let each = count.div_ceil(4);
        let mut exact = true;
        for jump in jumps.chunks(2) {
            let (stream, rest) =
                streams.split_at_checked(usize::from(jump[0]) | usize::from(jump[1]) << 8)?;
            exact &= tree.has(stream, each)?;
            streams = rest;
        }
        exact &= tree.has(streams, count.checked_sub(3 * each)?)?;
        Some(exact)
    }
}

impl Tree {
    /// Whether a stream has so many symbols, and nothing else.
    fn has(&self, stream: &[u8], count: usize) -> Option<bool> {
        let mut bits = Backward::new(stream)?;
        let mut found = 0;
        while bits.left > 0 {
            bits.skip(self.lengths[bits.peek(self.most)]);
            found += 1;
        }
        Some(bits.left == 0 && found == count)
    }
}
