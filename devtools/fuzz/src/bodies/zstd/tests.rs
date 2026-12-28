//! Frames made by hand, at the rules that decoders differ in. What the `zstd` of the zstd project
//! (1.6.0) makes of them was looked up once, and [`Case::reference`] has it.
use super::super::{Coding, HEAD, bodies};
use super::*;
use straumr_fuzz_engine::Marks;

type Bits = (usize, u32);

/// A stream that is read from its end, with what is read first in front.
fn backward(fields: &[Bits]) -> Vec<u8> {
    let mut bits = vec![1];
    for &(value, len) in fields {
        bits.extend((0..len).rev().map(|at| value >> at & 1));
    }
    bits.reverse();
    bytes(&bits)
}
fn bytes(bits: &[usize]) -> Vec<u8> {
    let bytes = bits.chunks(8).map(|byte| {
        let byte = byte.iter().rev().fold(0, |all, bit| all << 1 | bit);
        byte.to_le_bytes()[0]
    });
    bytes.collect()
}
/// A table of FSE. None of the shares is less than one.
fn shares(log: u32, shares: &[usize]) -> Vec<u8> {
    let mut bits = Vec::new();
    let mut put = |value: usize, len: u32| bits.extend((0..len).map(|at| value >> at & 1));
    put(log as usize - 5, 4);
    let (mut left, mut at) = (1usize << log, 0);
    while left > 0 {
        let most = left + 1;
        let len = usize::BITS - most.leading_zeros();
        let short = (1 << len) - 1 - most;
        let value = shares[at] + 1;
        if value < short {
            put(value, len - 1);
        } else if value < 1 << (len - 1) {
            put(value, len);
        } else {
            put(value + short, len);
        }
        left -= shares[at];
        at += 1;
        if value == 1 {
            let more = shares[at..].iter().take_while(|&&share| share == 0).count();
            at += more;
            for _ in 0..more / 3 {
                put(3, 2);
            }
            put(more % 3, 2);
        }
    }
    assert_eq!(at, shares.len());
    bytes(&bits)
}

fn block(kind: usize, last: bool, size: usize, content: &[u8]) -> Vec<u8> {
    let head = usize::from(last) | kind << 1 | size << 3;
    [&head.to_le_bytes()[..3], content].concat()
}
fn compressed(literals: &[u8], sequences: &[u8]) -> Vec<u8> {
    let content = [literals, sequences].concat();
    block(2, true, content.len(), &content)
}
fn raw(literals: &[u8]) -> Vec<u8> {
    [&[u8::try_from(literals.len() << 3).unwrap()], literals].concat()
}
fn repeated(byte: u8, count: usize) -> Vec<u8> {
    [&(1 | 3 << 2 | count << 4).to_le_bytes()[..3], &[byte]].concat()
}
fn coded(count: usize, tree: &[u8], streams: &[&[u8]]) -> Vec<u8> {
    let mut content = tree.to_vec();
    if let [first @ .., _] = streams {
        for stream in first {
            content.extend(&stream.len().to_le_bytes()[..2]);
        }
    }
    content.extend(streams.concat());
    let four = usize::from(streams.len() > 1);
    let head = 2 | four << 2 | count << 4 | content.len() << 14;
    [&head.to_le_bytes()[..3], &content].concat()
}
/// One sequence whose symbols each stand alone, with the bits behind that of the offset.
fn one([literals, offset, length]: [u8; 3], extra: usize) -> Vec<u8> {
    let stream = backward(&[(extra, offset.into())]);
    [&[1, 0x54, literals, offset, length][..], &stream].concat()
}

/// A window of 1 KiB.
const WINDOW: &[u8] = &[0, 0];
/// No window but a size of nothing.
const EMPTY: &[u8] = &[0x20, 0];
const NONE: &[u8] = &[0];
/// Two symbols, 0 and 1, of a bit each.
const TREE: &[u8] = &[128, 0x10];

struct Case {
    name: &'static str,
    header: &'static [u8],
    blocks: Vec<u8>,
    verdict: Verdict,
    /// Whether the decoder of the zstd project takes it.
    reference: bool,
}
fn case(name: &'static str, blocks: Vec<u8>, verdict: Verdict, reference: bool) -> Case {
    Case {
        name,
        header: WINDOW,
        blocks,
        verdict,
        reference,
    }
}
fn within(header: &'static [u8], case: Case) -> Case {
    Case { header, ..case }
}

fn cases() -> Vec<Case> {
    use Verdict::{Bad, Disputed, Stricter, Whole};
    let mut cases = Vec::new();
    for reserved in 0..4 {
        let mut sequence = one([2, 0, 0], 0);
        sequence[1] |= reserved;
        let sound = reserved == 0;
        cases.push(case(
            "reserved bits in the modes",
            compressed(&raw(b"ab"), &sequence),
            if sound { Whole } else { Bad },
            sound,
        ));
    }
    cases.extend([
        within(
            &[0x20, 20],
            case(
                "a block that is larger than the window, and gives as much",
                compressed(&raw(&[b'a'; 20]), NONE),
                Bad,
                false,
            ),
        ),
        case(
            "the last literals fill the block",
            compressed(&repeated(b'a', 1021), &one([2, 0, 0], 0)),
            Whole,
            true,
        ),
        case(
            "the last literals are one too many",
            compressed(&repeated(b'a', 1022), &one([2, 0, 0], 0)),
            Bad,
            false,
        ),
        case(
            "literals alone fill the block",
            compressed(&repeated(b'a', 1024), NONE),
            Whole,
            true,
        ),
        case(
            "literals alone are one too many",
            compressed(&repeated(b'a', 1025), NONE),
            Bad,
            false,
        ),
    ]);

    let noise: Vec<u8> = (0..1024usize)
        .map(|i| ((i * i * 7 + i * 13) % 251).to_le_bytes()[0])
        .collect();
    // This decoder can still reach what is outside the window here.
    for (over, verdict) in [(0, Whole), (1, Bad)] {
        let sequence = one([15, 10, 0], 3 + over);
        let second = compressed(&raw(&noise[..29]), &sequence);
        cases.push(case(
            "a match as far back as the window, and one behind it",
            [block(0, false, 1024, &noise), second].concat(),
            verdict,
            true,
        ));
    }
    // An offset of three, after three literals and after two.
    for (literals, verdict, sound) in [(&b"abc"[..], Whole, true), (b"ab", Bad, false)] {
        let sequence = one([literals.len().to_le_bytes()[0], 2, 0], 2);
        cases.push(case(
            "a match to the first byte, and one before it",
            compressed(&raw(literals), &sequence),
            verdict,
            sound,
        ));
    }
    cases.push(case(
        "the last offset less one, which is none",
        [block(1, false, 9, b"a"), {
            compressed(&raw(b""), &one([0, 1, 0], 1))
        }]
        .concat(),
        Bad,
        false,
    ));

    // Four streams, each with as many symbols as it is to have.
    for count in [3, 4, 5, 6, 7, 9, 10] {
        let each = usize::div_ceil(count, 4);
        let stream = |count: usize| backward(&vec![(1, 1); count]);
        let (full, last) = (stream(each), stream(count.saturating_sub(3 * each)));
        let sound = count >= 6;
        cases.push(case(
            "four streams for few literals",
            compressed(&coded(count, TREE, &[&full, &full, &full, &last]), NONE),
            if sound { Whole } else { Bad },
            sound,
        ));
    }
    // The last stream has no end mark. That passes where the streams are read in one go.
    let long = backward(&[(1, 1); 64]);
    let short = backward(&[(1, 1); 48]);
    let cut = |stream: &[u8]| [&stream[..stream.len() - 1], &[0]].concat();
    let four = |count: usize, tree: &[u8], full: &[u8], last: &[u8]| {
        compressed(&coded(count, tree, &[full, full, full, last]), NONE)
    };
    // Weights 1, 1, 2 and so on have codes of up to so many bits.
    let deep = |depth: u8| {
        let weights: Vec<u8> = [1].into_iter().chain(1..depth).collect();
        let packed = weights
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair.get(1).unwrap_or(&0));
        let head = 127 + weights.len().to_le_bytes()[0];
        [head].into_iter().chain(packed).collect::<Vec<_>>()
    };
    cases.extend([
        case("long streams", four(256, TREE, &long, &long), Whole, true),
        case(
            "a long stream without its end mark",
            four(256, TREE, &long, &cut(&long)),
            Disputed,
            true,
        ),
        case(
            "a short stream without its end mark",
            four(192, TREE, &short, &cut(&short)),
            Bad,
            false,
        ),
        case(
            "a long stream without its end mark that gives nothing",
            four(9, TREE, &long, &cut(&long)),
            Bad,
            false,
        ),
        case(
            "a stream without its end mark that stands alone",
            compressed(&coded(64, TREE, &[&cut(&long)]), NONE),
            Bad,
            false,
        ),
        case(
            "a long stream without its end mark in a tree of twelve bits",
            four(256, &deep(12), &long, &cut(&long)),
            Bad,
            false,
        ),
        case(
            "a tree of eleven bits",
            // The last symbol has the code of one bit, a one.
            compressed(&coded(3, &deep(11), &[&backward(&[(1, 1); 3])]), NONE),
            Whole,
            true,
        ),
        case(
            "a tree of twelve bits",
            compressed(&coded(3, &deep(12), &[&backward(&[(1, 1); 3])]), NONE),
            Disputed,
            true,
        ),
        case(
            "a tree of thirteen bits",
            compressed(&coded(3, &deep(13), &[&backward(&[(1, 1); 3])]), NONE),
            Bad,
            false,
        ),
        case(
            "no weight of one",
            compressed(&coded(3, &[128, 0x20], &[&backward(&[(1, 1); 3])]), NONE),
            Bad,
            false,
        ),
        case(
            "a stream of nothing",
            compressed(&coded(0, TREE, &[&backward(&[])]), NONE),
            Whole,
            true,
        ),
        case(
            "a stream without its symbol, and no sequences",
            [
                block(
                    2,
                    false,
                    7,
                    &[&coded(1, TREE, &[&backward(&[(1, 1)])])[..], NONE].concat(),
                ),
                block(2, true, 4, &[0x13, 0x40, 0, 1]),
            ]
            .concat(),
            Bad,
            false,
        ),
        case(
            "no stream",
            compressed(&coded(0, TREE, &[]), &[0, 0]),
            Bad,
            false,
        ),
    ]);

    // The weights 1 and 0 have nearly all states, and behind them come symbols that nothing uses.
    // In what order the states come is for the table to say.
    let weighed = |log: u32, symbols: usize| {
        let mut each = vec![0; symbols];
        each[0] = 1 << (log - 1);
        each[1] = (1 << (log - 1)) - usize::from(symbols > 2);
        if symbols > 2 {
            each[symbols - 1] = 1;
        }
        let table = shares(log, &each);
        let states = States::new(&Shares::read(&table, 6, 256).unwrap().0);
        let of = |weight: u8| states.rows.iter().position(|row| row.0 == weight).unwrap();
        (table, of(1), of(0))
    };
    for (log, symbols, verdict, sound) in [
        (6, 2, Whole, true),
        (6, 12, Whole, true),
        (6, 13, Stricter("too many weights"), false),
        (5, 92, Whole, true),
        (5, 93, Stricter("too many weights"), false),
    ] {
        let (table, first, second) = weighed(log, symbols);
        let states = backward(&[(first, log), (second, log)]);
        let packed = [table, states].concat();
        let tree = [&[packed.len().to_le_bytes()[0]], &packed[..]].concat();
        // The weight 1, then 0 and what the last bits, which are not there, make of the first.
        cases.push(case(
            "how many symbols the weights can have",
            compressed(&coded(1, &tree, &[&backward(&[(0, 1)])]), NONE),
            verdict,
            sound,
        ));
    }
    let (table, first, _) = weighed(5, 2);
    for states in [&[(first, 5), (0, 4)][..], &[(first >> 1, 4)]] {
        let packed = [table.clone(), backward(states)].concat();
        let tree = [&[packed.len().to_le_bytes()[0]], &packed[..]].concat();
        cases.push(case(
            "weights without both of their first states",
            compressed(&coded(1, &tree, &[&backward(&[(0, 1)])]), NONE),
            Bad,
            false,
        ));
    }

    // One symbol has all states of a table, which the next block uses again.
    let all = shares(5, &[32]);
    for (modes, before, behind) in [
        (0x94, &[][..], &[0, 0][..]),
        (0x64, &[1], &[0]),
        (0x58, &[1, 0], &[]),
    ] {
        let stream = backward(&[(0, 5)]);
        let sequence = [&[1, modes], before, &all, behind, &stream].concat();
        let content = [raw(b"a"), sequence].concat();
        let again = [&raw(b"a")[..], &[1, 0xfc], &stream].concat();
        cases.push(case(
            "one symbol with all states",
            [
                block(1, false, 9, b"b"),
                block(2, false, content.len(), &content),
                block(2, true, again.len(), &again),
            ]
            .concat(),
            Whole,
            true,
        ));
    }
    cases.push(case(
        "a table again that never was",
        compressed(&raw(b"a"), &[1, 0xfc, 0x20]),
        Bad,
        false,
    ));

    // How many sequences there are, in more bytes than it takes.
    for (count, sound) in [
        (&[0][..], true),
        (&[0x80, 0], true),
        (&[0, 0], false),
        (&[0x80, 0, 0], false),
    ] {
        cases.push(case(
            "no sequences",
            compressed(&raw(b"ab"), count),
            if sound { Whole } else { Bad },
            sound,
        ));
    }
    let wide = [&[0x80], &one([2, 0, 0], 0)[..]].concat();
    cases.push(case(
        "one sequence, counted in two bytes",
        compressed(&raw(b"ab"), &wide),
        Whole,
        true,
    ));

    cases.extend([
        case("an empty raw block", block(0, true, 0, b""), Whole, true),
        case("no byte, repeated", block(1, true, 0, b"a"), Whole, true),
        within(
            EMPTY,
            case(
                "no byte, repeated in an empty frame",
                block(1, true, 0, b"a"),
                Whole,
                true,
            ),
        ),
        case(
            "an empty compressed block",
            compressed(b"", b""),
            Bad,
            false,
        ),
        case("literals and no more", compressed(NONE, b""), Bad, false),
        case("a block of nothing", compressed(NONE, NONE), Whole, true),
        within(
            EMPTY,
            case(
                "a block of nothing that is larger than its frame",
                compressed(NONE, NONE),
                Bad,
                false,
            ),
        ),
        case(
            "a reserved kind of block",
            block(3, true, 0, b""),
            Bad,
            false,
        ),
        within(
            &[0x28, 0],
            case(
                "a reserved bit of the header",
                block(0, true, 0, b""),
                Bad,
                false,
            ),
        ),
        within(
            &[0x30, 0],
            case(
                "an unused bit of the header",
                block(0, true, 0, b""),
                Whole,
                true,
            ),
        ),
        // That decoder has it for a size that is not known, and the format reserves it.
        within(
            &[0xc0, 0, 255, 255, 255, 255, 255, 255, 255, 255],
            case("the largest size", block(0, true, 0, b""), Bad, true),
        ),
    ]);
    cases
}

fn reading(content: &[u8]) -> (Verdict, Vec<u8>, String) {
    let mut reading = Reading::new(content);
    let verdict = reading.run(Coding::Zstd);
    (verdict, reading.bytes, reading.why)
}
/// The client reads it too, and the target compares them.
fn compared(content: &[u8]) {
    let settings = [2, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(settings.len(), HEAD);
    bodies(&[&settings, content].concat(), &mut Marks::default());
}

/// A frame that the reference refuses is one that the client has to refuse.
#[test]
fn both_readings_know_the_rules() {
    for case in cases() {
        let content = [&MAGIC, case.header, &case.blocks].concat();
        let (verdict, bytes, why) = reading(&content);
        let name = case.name;
        assert_eq!(verdict, case.verdict, "{name}: {why}, {content:x?}");
        let refused = matches!(verdict, Verdict::Bad | Verdict::Stricter(_));
        assert!(case.reference || refused, "{name}");
        compared(&content);

        // Whatever there is of it: nothing is wrong with that until the first byte that is, and
        // then it stays so.
        let mut settled = None;
        for len in 1..content.len() {
            let (part, some, _) = reading(&content[..len]);
            assert!(bytes.starts_with(&some), "{name}, {len}");
            match settled {
                Some(settled) => assert_eq!(part, settled, "{name}, {len}"),
                None if part == Verdict::Short => {}
                None => {
                    assert_eq!(part, case.verdict, "{name}, {len}");
                    assert_ne!(part, Verdict::Whole, "{name}, {len}");
                    settled = Some(part);
                }
            }
            compared(&content[..len]);
        }
    }
}

#[test]
fn what_to_skip_has_a_limit() {
    let skipped = |len: u32| [&[0x5f, 0x2a, 0x4d, 0x18], &len.to_le_bytes()[..]].concat();
    let large = Verdict::Stricter("too much to skip");
    for (len, verdict) in [
        (0, Verdict::Whole),
        (1, Verdict::Short),
        (u32::MAX - 8, Verdict::Short),
        (u32::MAX - 7, large),
        (u32::MAX, large),
    ] {
        assert_eq!(reading(&skipped(len)).0, verdict, "{len}");
        compared(&skipped(len));
    }
}

/// Appendix A.
#[test]
fn the_tables_are_those_of_the_rfc() {
    let literals = [
        (0, 4, 0),
        (0, 4, 16),
        (1, 5, 32),
        (3, 5, 0),
        (4, 5, 0),
        (6, 5, 0),
        (7, 5, 0),
        (9, 5, 0),
        (10, 5, 0),
        (12, 5, 0),
        (14, 6, 0),
        (16, 5, 0),
        (18, 5, 0),
        (19, 5, 0),
        (21, 5, 0),
        (22, 5, 0),
        (24, 5, 0),
        (25, 5, 32),
        (26, 5, 0),
        (27, 6, 0),
        (29, 6, 0),
        (31, 6, 0),
        (0, 4, 32),
        (1, 4, 0),
        (2, 5, 0),
        (4, 5, 32),
        (5, 5, 0),
        (7, 5, 32),
        (8, 5, 0),
        (10, 5, 32),
        (11, 5, 0),
        (13, 6, 0),
        (16, 5, 32),
        (17, 5, 0),
        (19, 5, 32),
        (20, 5, 0),
        (22, 5, 32),
        (23, 5, 0),
        (25, 4, 0),
        (25, 4, 16),
        (26, 5, 32),
        (28, 6, 0),
        (30, 6, 0),
        (0, 4, 48),
        (1, 4, 16),
        (2, 5, 32),
        (3, 5, 32),
        (5, 5, 32),
        (6, 5, 32),
        (8, 5, 32),
        (9, 5, 32),
        (11, 5, 32),
        (12, 5, 32),
        (15, 6, 0),
        (17, 5, 32),
        (18, 5, 32),
        (20, 5, 32),
        (21, 5, 32),
        (23, 5, 32),
        (24, 5, 32),
        (35, 6, 0),
        (34, 6, 0),
        (33, 6, 0),
        (32, 6, 0),
    ];
    let offsets = [
        (0, 5, 0),
        (6, 4, 0),
        (9, 5, 0),
        (15, 5, 0),
        (21, 5, 0),
        (3, 5, 0),
        (7, 4, 0),
        (12, 5, 0),
        (18, 5, 0),
        (23, 5, 0),
        (5, 5, 0),
        (8, 4, 0),
        (14, 5, 0),
        (20, 5, 0),
        (2, 5, 0),
        (7, 4, 16),
        (11, 5, 0),
        (17, 5, 0),
        (22, 5, 0),
        (4, 5, 0),
        (8, 4, 16),
        (13, 5, 0),
        (19, 5, 0),
        (1, 5, 0),
        (6, 4, 16),
        (10, 5, 0),
        (16, 5, 0),
        (28, 5, 0),
        (27, 5, 0),
        (26, 5, 0),
        (25, 5, 0),
        (24, 5, 0),
    ];
    let matches = [
        (0, 6, 0),
        (1, 4, 0),
        (2, 5, 32),
        (3, 5, 0),
        (5, 5, 0),
        (6, 5, 0),
        (8, 5, 0),
        (10, 6, 0),
        (13, 6, 0),
        (16, 6, 0),
        (19, 6, 0),
        (22, 6, 0),
        (25, 6, 0),
        (28, 6, 0),
        (31, 6, 0),
        (33, 6, 0),
        (35, 6, 0),
        (37, 6, 0),
        (39, 6, 0),
        (41, 6, 0),
        (43, 6, 0),
        (45, 6, 0),
        (1, 4, 16),
        (2, 4, 0),
        (3, 5, 32),
        (4, 5, 0),
        (6, 5, 32),
        (7, 5, 0),
        (9, 6, 0),
        (12, 6, 0),
        (15, 6, 0),
        (18, 6, 0),
        (21, 6, 0),
        (24, 6, 0),
        (27, 6, 0),
        (30, 6, 0),
        (32, 6, 0),
        (34, 6, 0),
        (36, 6, 0),
        (38, 6, 0),
        (40, 6, 0),
        (42, 6, 0),
        (44, 6, 0),
        (1, 4, 32),
        (1, 4, 48),
        (2, 4, 16),
        (4, 5, 32),
        (5, 5, 32),
        (7, 5, 32),
        (8, 5, 32),
        (11, 6, 0),
        (14, 6, 0),
        (17, 6, 0),
        (20, 6, 0),
        (23, 6, 0),
        (26, 6, 0),
        (29, 6, 0),
        (52, 6, 0),
        (51, 6, 0),
        (50, 6, 0),
        (49, 6, 0),
        (48, 6, 0),
        (47, 6, 0),
        (46, 6, 0),
    ];
    for (kind, rows) in [
        (&LITERALS, &literals[..]),
        (&OFFSETS, &offsets),
        (&MATCHES, &matches),
    ] {
        let (log, shares) = kind.default;
        assert_eq!(States::new(&Shares::of(log, shares)).rows, rows);
    }
    let base = |kind: &Kind, symbol| {
        let zeros = backward(&[(0, 20), (0, 20)]);
        kind.value(symbol, &mut Backward::new(&zeros).unwrap())
    };
    for (symbol, value) in [
        (15, 15),
        (16, 16),
        (24, 48),
        (25, 64),
        (26, 128),
        (35, 65536),
    ] {
        assert_eq!(base(&LITERALS, symbol), value);
    }
    for (symbol, value) in [(0, 3), (31, 34), (32, 35), (42, 99), (43, 131), (52, 65539)] {
        assert_eq!(base(&MATCHES, symbol), value);
    }
    assert_eq!((base(&OFFSETS, 0), base(&OFFSETS, 31)), (1, 1 << 31));
}
