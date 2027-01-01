//! Frames of zstd as RFC 8878 has them, to hold the client's decoder against. This was written from
//! the RFC and from the description of the format in the zstd project, which says more in some
//! points. It shares nothing with a decoder that anybody ships: those leave rules out, each its own.
//!
//! It judges as soon as the client can: a header when all of it is there, a block by its header, and
//! what is in a block when that is there to its end. A block adds to the output only as a whole.
//!
//! mzstd, the client's decoder, takes nothing that the one of the zstd project refuses. Where it
//! departs from the format, it says so below, and what this reader makes of it: it takes the same,
//! it refuses with [`Verdict::Stricter`], or it gives up with [`Verdict::Disputed`].
use super::{MAX_BYTES, MAX_WINDOW, Reading, Verdict};

/// What is wrong with the content of a block.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Stop {
    Bad(&'static str),
    Stricter(&'static str),
    Disputed,
}
use Stop::Bad;

const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// 3.1.1.2.4: no block is larger than that, or than the window.
const MAX_BLOCK: usize = 128 * 1024;

/// The lowest byte comes first.
fn number(bytes: &[u8]) -> u64 {
    let digits = bytes.iter().rev();
    digits.fold(0, |number, &byte| number << 8 | u64::from(byte))
}
fn size(bytes: &[u8]) -> usize {
    usize::try_from(number(bytes)).expect("a few bytes")
}

impl Reading<'_> {
    pub(super) fn frames(&mut self) -> Result<(), Verdict> {
        while self.at < self.content.len() {
            let magic = self.number::<4>()?;
            if magic == MAGIC {
                self.frame()?;
            } else if magic[0] & 0xf0 == 0x50 && magic[1..] == [0x2a, 0x4d, 0x18] {
                let len = u32::from_le_bytes(self.number()?);
                // 3.1.2 has all of them, and mzstd none whose size with the header needs more than 32 bits.
                if len > u32::MAX - 8 {
                    return Err(Verdict::Stricter("too much to skip"));
                }
                let _content = self.take(usize::try_from(len).map_err(|_| Verdict::Unknown)?)?;
            } else {
                return Err(self.bad("another magic number"));
            }
            self.parts += 1;
        }
        Ok(())
    }

    fn bad(&mut self, why: &'static str) -> Verdict {
        self.why = why.into();
        Verdict::Bad
    }

    /// 3.1.1, from behind the magic number.
    fn frame(&mut self) -> Result<(), Verdict> {
        let descriptor = self.take(1)?[0];
        let single = descriptor & 0x20 != 0;
        let window_bytes = usize::from(!single);
        let dictionary_bytes = [0, 1, 2, 4][usize::from(descriptor & 3)];
        let size_bytes = [usize::from(single), 2, 4, 8][usize::from(descriptor >> 6)];
        let header = self.take(window_bytes + dictionary_bytes + size_bytes)?;
        if descriptor & 8 != 0 {
            return Err(self.bad("a reserved bit in the header of the frame"));
        }
        let (window, rest) = header.split_at(window_bytes);
        let (dictionary, declared) = rest.split_at(dictionary_bytes);
        let declared = match declared.len() {
            0 => None,
            2 => Some(number(declared) + 256),
            _ => Some(number(declared)),
        };
        let window = match window {
            [byte] => {
                let base = 1u64 << (10 + (byte >> 3));
                base + base / 8 * u64::from(byte & 7)
            }
            _ => declared.ok_or(Verdict::Unknown)?,
        };
        if number(dictionary) != 0 {
            return Err(Verdict::Dictionary);
        }
        if window > MAX_WINDOW {
            return Err(Verdict::Window(window));
        }

        let mut blocks = Blocks::new(usize::try_from(window).map_err(|_| Verdict::Unknown)?);
        let start = self.bytes.len();
        loop {
            let header = size(self.take(3)?);
            let (last, kind, size) = (header & 1 == 1, header >> 1 & 3, header >> 3);
            if kind == 3 {
                return Err(self.bad("a reserved kind of block"));
            }
            if size > blocks.most {
                return Err(self.bad("a block that is too large"));
            }
            let content = self.take(if kind == 1 { 1 } else { size })?;
            let before = self.bytes.len();
            let end = match kind {
                0 => {
                    self.bytes.extend(content);
                    Ok(())
                }
                1 => {
                    self.bytes.resize(before + size, content[0]);
                    Ok(())
                }
                _ => blocks.compressed(content, &mut self.bytes, start),
            };
            let end = end.map_err(|stop| match stop {
                Bad(why) => self.bad(why),
                Stop::Stricter(what) => Verdict::Stricter(what),
                Stop::Disputed => Verdict::Disputed,
            });
            let len = (self.bytes.len() - start) as u64;
            let fits = declared.is_none_or(|all| if last { len == all } else { len <= all });
            let end = end.and_then(|()| {
                if fits {
                    Ok(())
                } else {
                    Err(self.bad("another size than the frame says"))
                }
            });
            if end.is_err() {
                self.bytes.truncate(before);
                return end;
            }
            if self.bytes.len() > MAX_BYTES {
                return Err(Verdict::Large);
            }
            if last {
                break;
            }
        }
        if descriptor & 4 != 0 {
            let sum = twox_hash::XxHash64::oneshot(0, &self.bytes[start..]);
            self.checksum(&sum.to_le_bytes()[..4])?;
        }
        Ok(())
    }
}

/// Reads from the last bit to the first. What comes before the first one is zeros.
struct Backward<'a> {
    bytes: &'a [u8],
    left: isize,
}
impl<'a> Backward<'a> {
    /// The highest bit that is set in the last byte says where the stream begins.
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

/// How often each symbol of a table of FSE comes in its states.
struct Shares {
    log: u32,
    /// One more than the share, so 0 is for less than one.
    each: Vec<usize>,
}
impl Shares {
    /// 4.1.1, and how many bytes it takes. The RFC wants two symbols at least that have a share. A
    /// table of sequences with one is taken all the same, since the decoder of the zstd project does,
    /// and there is one thing it can mean.
    fn read(bytes: &[u8], most_log: u32, symbols: usize) -> Result<(Self, usize), Stop> {
        let mut at = 0;
        let peek = |at: usize, bits: u32| {
            (0..bits).fold(0usize, |value, bit| {
                let place = at + bit as usize;
                let byte = bytes.get(place / 8).copied().unwrap_or(0);
                value | usize::from(byte >> (place % 8) & 1) << bit
            })
        };
        let log = 5
            + (0..4)
                .map(|bit| u32::from(peek(at + bit, 1) == 1) << bit)
                .sum::<u32>();
        at += 4;
        if log > most_log {
            return Err(Bad("a table of FSE that is too large"));
        }
        let mut each = Vec::new();
        let mut left = 1usize << log;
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
            each.push(share);
            let taken = if share == 0 { 1 } else { share - 1 };
            left = left
                .checked_sub(taken)
                .ok_or(Bad("a table of FSE with too many states"))?;
            // Behind a symbol that is not there comes how many others are not. After three comes more.
            let mut more = if share == 1 { 3 } else { 0 };
            while more == 3 {
                more = peek(at, 2);
                at += 2;
                each.resize(each.len() + more, 1);
            }
            if each.len() > symbols {
                return Err(Bad("a table of FSE with a symbol that there is not"));
            }
            if at > 8 * bytes.len() {
                return Err(Bad("a table of FSE that does not end"));
            }
        }
        Ok((Self { log, each }, at.div_ceil(8)))
    }

    fn of(log: u32, shares: &[isize]) -> Self {
        let each = shares.iter().map(|share| share + 1);
        let each = each.map(|share| usize::try_from(share).expect("-1 or more"));
        Self {
            log,
            each: each.collect(),
        }
    }
}

/// For each state of FSE its symbol, and the number of bits and the base of the next state.
struct States {
    log: u32,
    rows: Vec<(u8, u32, usize)>,
}
impl States {
    /// 4.1.1.1.
    fn new(Shares { log, each }: &Shares) -> Self {
        let size = 1usize << log;
        let mut symbols = vec![0; size];
        let mut end = size;
        for (symbol, _) in each.iter().enumerate().filter(|(_, share)| **share == 0) {
            end -= 1;
            symbols[end] = symbol;
        }
        let mut place = 0;
        for (symbol, &share) in each.iter().enumerate() {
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
        let mut next: Vec<usize> = each.iter().map(|&share| share.max(2) - 1).collect();
        let rows = symbols.into_iter().map(|symbol| {
            let number = next[symbol];
            next[symbol] += 1;
            let bits = log - number.ilog2();
            (symbol.to_le_bytes()[0], bits, (number << bits) - size)
        });
        Self {
            log: *log,
            rows: rows.collect(),
        }
    }
    /// One symbol for all, which takes no bits.
    fn lone(symbol: u8) -> Self {
        Self {
            log: 0,
            rows: vec![(symbol, 0, 0)],
        }
    }
}

/// The weights of all symbols but the last one, and how many bytes they take (4.2.1).
fn weights(bytes: &[u8]) -> Result<(Vec<u8>, usize), Stop> {
    const SHORT: Stop = Bad("weights that do not end");
    let (&head, rest) = bytes.split_first().ok_or(SHORT)?;
    if head >= 128 {
        let count = usize::from(head) - 127;
        let packed = rest.get(..count.div_ceil(2)).ok_or(SHORT)?;
        let pairs = packed.iter().flat_map(|byte| [byte >> 4, byte & 15]);
        return Ok((pairs.take(count).collect(), 1 + packed.len()));
    }
    let packed = rest.get(..head.into()).ok_or(SHORT)?;
    let (shares, used) = Shares::read(packed, 6, 256)?;
    // The decoder of the zstd project has no room for more, and mzstd refuses them as it does. RFC
    // 8878 allows a table to have such symbols, whether or not a weight comes of them.
    if shares.each.len() > if shares.log == 6 { 12 } else { 92 } {
        return Err(Stop::Stricter("too many weights"));
    }
    let States { log, rows } = States::new(&shares);
    let mut bits = Backward::new(&packed[used..]).ok_or(SHORT)?;
    // Two states take turns, and the one that is not over has the last word.
    let mut turns = [bits.read(log), bits.read(log)];
    if bits.left < 0 {
        return Err(Bad("weights without their first states"));
    }
    let mut weights = Vec::new();
    while bits.left >= 0 {
        let (symbol, more, base) = rows[turns[0]];
        weights.push(symbol);
        turns[0] = base + bits.read(more);
        turns.swap(0, 1);
        if weights.len() > 254 {
            return Err(Bad("more weights than symbols"));
        }
    }
    weights.push(rows[turns[0]].0);
    Ok((weights, 1 + packed.len()))
}

/// The symbol, and the length of its code, for each value of as many bits as the longest code has.
struct Tree {
    depth: u32,
    codes: Vec<(u8, u32)>,
}
impl Tree {
    /// 4.2.1.3.
    fn read(bytes: &[u8]) -> Result<(Self, usize), Stop> {
        let (mut weights, used) = weights(bytes)?;
        if weights.iter().any(|&weight| weight > 12) {
            return Err(Bad("a weight that is too high"));
        }
        // How many values begin with the code of a symbol.
        let share = |weight: u8| {
            if weight == 0 {
                0
            } else {
                1usize << (weight - 1)
            }
        };
        let sum: usize = weights.iter().copied().map(share).sum();
        if sum == 0 {
            return Err(Bad("a tree without symbols"));
        }
        let depth = sum.ilog2() + 1;
        let last = (1usize << depth) - sum;
        if depth > 12 || !last.is_power_of_two() {
            return Err(Bad("weights that no tree has"));
        }
        weights.push(last.ilog2().to_le_bytes()[0] + 1);
        if !weights.contains(&1) {
            return Err(Bad("a tree without a weight of one"));
        }
        // The longest codes come first, and the symbols of one length in their order.
        let mut symbols: Vec<_> = weights.into_iter().zip(0..=255u8).collect();
        symbols.sort_unstable();
        let codes = symbols.into_iter().flat_map(|(weight, symbol)| {
            let length = depth + 1 - u32::from(weight);
            std::iter::repeat_n((symbol, length), share(weight))
        });
        let codes = codes.collect();
        Ok((Self { depth, codes }, used))
    }

    /// The symbols of a stream that has so many of them, and nothing else.
    fn exact(&self, mut bits: Backward<'_>, count: usize) -> Option<Vec<u8>> {
        let mut symbols = Vec::new();
        while bits.left > 0 && symbols.len() < count {
            let (symbol, length) = self.codes[bits.peek(self.depth)];
            bits.skip(length);
            symbols.push(symbol);
        }
        (bits.left == 0 && symbols.len() == count).then_some(symbols)
    }
}

/// One of the three things that a sequence has.
struct Kind {
    /// The bits behind each symbol. The values of a symbol go on from those of the one before it.
    extra: &'static [u32],
    first: usize,
    most_log: u32,
    default: (u32, &'static [isize]),
}
impl Kind {
    fn value(&self, symbol: u8, bits: &mut Backward<'_>) -> usize {
        let symbol = usize::from(symbol);
        let base: usize = self.extra[..symbol].iter().map(|extra| 1 << extra).sum();
        self.first + base + bits.read(self.extra[symbol])
    }
}
/// 3.1.1.3.2.1.1 for these, and 3.1.1.3.2.2 for what is used if a block has no table.
const LITERALS: Kind = Kind {
    extra: &[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16,
    ],
    first: 0,
    most_log: 9,
    default: (
        6,
        &[
            4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1,
            1, 1, 1, -1, -1, -1, -1,
        ],
    ),
};
/// The first three values are for the last offsets.
const OFFSETS: Kind = Kind {
    extra: &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ],
    first: 1,
    most_log: 8,
    default: (
        5,
        &[
            1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1,
            -1,
        ],
    ),
};
const MATCHES: Kind = Kind {
    extra: &[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ],
    first: 3,
    most_log: 9,
    default: (
        6,
        &[
            1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
        ],
    ),
};

/// What one block of a frame leaves to the next.
struct Blocks {
    window: usize,
    /// For the content of a block, and for what comes of it.
    most: usize,
    tree: Option<Tree>,
    /// Of literals, offsets and matches.
    tables: [Option<States>; 3],
    offsets: [usize; 3],
}
impl Blocks {
    fn new(window: usize) -> Self {
        Self {
            window,
            most: window.min(MAX_BLOCK),
            tree: None,
            tables: [None, None, None],
            offsets: [1, 4, 8],
        }
    }

    /// 3.1.1.3. The frame begins at `start` of `out`. What a block adds before it is found to be
    /// wrong is for the caller to take away.
    fn compressed(&mut self, block: &[u8], out: &mut Vec<u8>, start: usize) -> Result<(), Stop> {
        let (literals, used) = self.literals(block)?;
        self.sequences(&literals, &block[used..], out, start)
    }

    /// 3.1.1.3.1, and how many bytes it takes.
    fn literals(&mut self, block: &[u8]) -> Result<(Vec<u8>, usize), Stop> {
        const SHORT: Stop = Bad("literals that do not end");
        const LARGE: Stop = Bad("more literals than a block can have");
        let &first = block.first().ok_or(SHORT)?;
        let (kind, format) = (first & 3, first >> 2 & 3);
        if kind < 2 {
            let (head, shift) = [(1, 3), (2, 4), (1, 3), (3, 4)][usize::from(format)];
            let count = size(block.get(..head).ok_or(SHORT)?) >> shift;
            if count > self.most {
                return Err(LARGE);
            }
            let rest = &block[head..];
            if kind == 1 {
                let &byte = rest.first().ok_or(SHORT)?;
                return Ok((vec![byte; count], head + 1));
            }
            let literals = rest.get(..count).ok_or(SHORT)?;
            return Ok((literals.to_vec(), head + count));
        }

        let (head, bits) = [(3, 10), (3, 10), (4, 14), (5, 18)][usize::from(format)];
        let four = format != 0;
        let sizes = number(block.get(..head).ok_or(SHORT)?) >> 4;
        let part = |sizes: u64| {
            let part = usize::try_from(sizes & ((1 << bits) - 1));
            part.map_err(|_| LARGE)
        };
        let (count, len) = (part(sizes)?, part(sizes >> bits)?);
        if count > self.most {
            return Err(LARGE);
        }
        // RFC 8878 does not have that yet, and the description of the zstd project does.
        if four && count < 6 {
            return Err(Bad("four streams for fewer than six literals"));
        }
        let mut coded = block.get(head..head + len).ok_or(SHORT)?;
        // Whatever the literals are, a number of sequences has to follow.
        if block.len() == head + len {
            return Err(Bad("literals and no sequences"));
        }
        if kind == 2 {
            let (tree, used) = Tree::read(coded)?;
            self.tree = Some(tree);
            coded = &coded[used..];
        }
        let tree = self.tree.as_ref().ok_or(Bad("literals without a tree"))?;

        let mut streams = Vec::new();
        let mut each = count;
        if four {
            let (jumps, mut rest) = coded.split_at_checked(6).ok_or(SHORT)?;
            each = count.div_ceil(4);
            for jump in jumps.chunks(2) {
                let (stream, behind) = rest.split_at_checked(size(jump)).ok_or(SHORT)?;
                streams.push((stream, each));
                rest = behind;
            }
            streams.push((rest, count - 3 * each));
        } else {
            streams.push((coded, count));
        }
        if streams.iter().any(|(stream, _)| stream.is_empty()) {
            return Err(Bad("a stream of literals that is not there"));
        }
        // From here on mzstd, like the decoder of the zstd project, can take what is wrong. It does
        // not look for the end mark in four streams that it reads in one go, eight bytes at a time.
        let marked: Option<Vec<_>> = streams
            .iter()
            .map(|&(stream, count)| Some((Backward::new(stream)?, count)))
            .collect();
        let Some(marked) = marked else {
            let at_once = four
                && tree.depth <= 11
                && 3 * each < count
                && streams.iter().all(|(stream, _)| stream.len() >= 8);
            return Err(if at_once {
                Stop::Disputed
            } else {
                Bad("a stream of literals without its end mark")
            });
        };
        // Nor does it hold every stream to its first bit, or a code to 11 bits.
        if tree.depth > 11 {
            return Err(Stop::Disputed);
        }
        let mut literals = Vec::new();
        for (stream, count) in marked {
            literals.extend(tree.exact(stream, count).ok_or(Stop::Disputed)?);
        }
        Ok((literals, head + len))
    }

    /// 3.1.1.3.2 and 3.1.1.4.
    fn sequences(
        &mut self,
        mut literals: &[u8],
        section: &[u8],
        out: &mut Vec<u8>,
        start: usize,
    ) -> Result<(), Stop> {
        const SHORT: Stop = Bad("sequences that do not end");
        const LARGE: Stop = Bad("more than a block can give");
        let begin = out.len();
        let &first = section.first().ok_or(SHORT)?;
        let head = [1, 2, 3][usize::from(first >= 128) + usize::from(first == 255)];
        let (head, rest) = section.split_at_checked(head).ok_or(SHORT)?;
        let count = match *head {
            [low, high] => usize::from(low - 128) << 8 | usize::from(high),
            [_, low, high] => 0x7f00 + (usize::from(low) | usize::from(high) << 8),
            _ => first.into(),
        };
        if count == 0 {
            if !rest.is_empty() {
                return Err(Bad("something behind no sequences"));
            }
            out.extend(literals);
            return Ok(());
        }

        let (&modes, mut rest) = rest.split_first().ok_or(SHORT)?;
        if modes & 3 != 0 {
            return Err(Bad("reserved bits in the modes of the sequences"));
        }
        let kinds = [(&LITERALS, 6), (&OFFSETS, 4), (&MATCHES, 2)];
        for (table, (kind, shift)) in self.tables.iter_mut().zip(kinds) {
            let new = match modes >> shift & 3 {
                0 => {
                    let (log, shares) = kind.default;
                    States::new(&Shares::of(log, shares))
                }
                1 => {
                    let (&symbol, behind) = rest.split_first().ok_or(SHORT)?;
                    if usize::from(symbol) >= kind.extra.len() {
                        return Err(Bad("a symbol of a sequence that there is not"));
                    }
                    rest = behind;
                    States::lone(symbol)
                }
                2 => {
                    let (shares, used) = Shares::read(rest, kind.most_log, kind.extra.len())?;
                    rest = &rest[used..];
                    States::new(&shares)
                }
                _ => continue,
            };
            *table = Some(new);
        }
        let [Some(lengths), Some(offsets), Some(matches)] = &self.tables else {
            return Err(Bad(
                "a table of sequences that is to come again and never came",
            ));
        };

        let mut bits = Backward::new(rest).ok_or(Bad("sequences without their end mark"))?;
        let mut states = [lengths, offsets, matches].map(|table| (table, bits.read(table.log)));
        for left in (0..count).rev() {
            let symbols = states.map(|(table, state)| table.rows[state].0);
            let offset = OFFSETS.value(symbols[1], &mut bits);
            let length = MATCHES.value(symbols[2], &mut bits);
            let before = LITERALS.value(symbols[0], &mut bits);
            if left > 0 {
                for at in [0, 2, 1] {
                    let (table, state) = &mut states[at];
                    let (_, more, base) = table.rows[*state];
                    *state = base + bits.read(more);
                }
            }
            if bits.left < 0 {
                return Err(Bad("fewer bits than the sequences need"));
            }

            let (copied, behind) = literals
                .split_at_checked(before)
                .ok_or(Bad("a sequence with more literals than there are"))?;
            literals = behind;
            let [one, two, three] = self.offsets;
            self.offsets = if offset > 3 {
                [offset - 3, one, two]
            } else {
                // Without literals each means the next one, and the last is one less than the first.
                match offset + usize::from(before == 0) {
                    1 => [one, two, three],
                    2 => [two, one, three],
                    3 => [three, one, two],
                    _ => [one - 1, one, two],
                }
            };
            let offset = self.offsets[0];
            if out.len() + before + length - begin > self.most {
                return Err(LARGE);
            }
            out.extend(copied);
            // The RFC has it smaller than the window. As large as that is meant too, says the zstd
            // project now. What its decoder makes of more depends on what it still has.
            if offset == 0 || offset > self.window.min(out.len() - start) {
                return Err(Bad("a match that reaches back too far"));
            }
            for _ in 0..length {
                out.push(out[out.len() - offset]);
            }
        }
        if bits.left > 0 {
            return Err(Bad("more bits than the sequences need"));
        }
        if out.len() + literals.len() - begin > self.most {
            return Err(LARGE);
        }
        out.extend(literals);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
pub mod vectors;
