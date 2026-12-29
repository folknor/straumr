//! Inputs that get deep, one for each rule that takes a sequence of its own.

use straumr_fuzz_engine::Seed;

use super::script::{APPLICATION, INPUT, OPEN, OUTPUT, PEER};

const BLOCKING: u8 = 0;
const FUTURES: u8 = 1;
const TOKIO: u8 = 2;
const TLS13: u8 = 1 << 2;
const SERVER: u8 = 1 << 3;
const END_FIRST: u8 = 1 << 4;
const WAITS: u8 = 1 << 5;
const ONE_TASK: u8 = 1 << 6;
const TIMES_OUT: u8 = 1 << 7;

const FAILS: u8 = 1;
const SILENCE: u8 = 2;
const STRICT: u8 = 1 << 2;
const GONE: u8 = 1 << 3;
const NEW_WAKERS: u8 = 1 << 4;

/// Cues. The scale of a piece or a failure goes on top.
const PIECES: u8 = 0;
const ALL: u8 = 1 << 3;
const NOTHING: u8 = 2 << 3;
const PUT_OFF: u8 = 3 << 3;
const INTERRUPTED: u8 = 4 << 3;
const YIELDED: u8 = 5 << 3;
const BREAKS: u8 = 6 << 3;
const PANICS: u8 = BREAKS | 3 << 6;

const READ: u8 = APPLICATION;
const READ_PAST_LOSS: u8 = APPLICATION | 1 << 2;
const READ_UNTIL_LOSS: u8 = APPLICATION | 2 << 2;
const READ_PAST_OUTPUT: u8 = APPLICATION | 3 << 2;
const WRITE: u8 = APPLICATION | 4 << 2;
const FLUSH: u8 = APPLICATION | 5 << 2;
const CLOSE: u8 = APPLICATION | 6 << 2;
const UPDATE: u8 = APPLICATION | 7 << 2;
/// Gives up after a poll or a few.
const BRIEF: u8 = 1 << 7;

const SAY: u8 = PEER;
const SAY_MUCH: u8 = PEER | 1 << 2;
const NEW_KEYS: u8 = PEER | 2 << 2;
const GOODBYE: u8 = PEER | 3 << 2;
const ABORT: u8 = PEER | 4 << 2;
const GATE: u8 = PEER | 5 << 2;
const FORGE: u8 = PEER | 6 << 2;
const BEND: u8 = PEER | 7 << 2;
const DROP: u8 = PEER | 7 << 2 | 7 << 5;

fn seed(
    name: &'static str,
    [first, second]: [u8; 2],
    place: u16,
    pairs: &[[u8; 2]],
    reaches: &'static [&'static str],
) -> Seed {
    let [low, high] = place.to_le_bytes();
    let input = [&[first, second, low, high][..], pairs.as_flattened()].concat();
    Seed::new(name, input, reaches)
}

pub fn all() -> Vec<Seed> {
    let cut = [
        [INPUT | PIECES, 255],
        [OUTPUT | PIECES | 2 << 6, 90],
        [INPUT | OPEN | INTERRUPTED, 40],
        [INPUT | OPEN | PIECES, 99],
        [OUTPUT | OPEN | NOTHING, 2],
        [OUTPUT | OPEN | PUT_OFF, 2],
        [OUTPUT | OPEN | PIECES | 1 << 6, 40],
        [WRITE, 200],
        [READ, 0],
        [READ, 7],
        [FLUSH, 0],
        [WRITE | 2 << 5, 90],
        [READ, 200],
        [SAY, 99],
        [NEW_KEYS, 0],
        [SAY_MUCH, 40],
        [GATE, 200],
        [SAY, 9],
        [GOODBYE, 0],
    ];
    let lost = [
        [OUTPUT | OPEN | BREAKS, 0],
        [WRITE, 5],
        [SAY, 20],
        [READ, 30],
        [READ_PAST_LOSS, 30],
        [READ, 30],
    ];
    vec![
        seed(
            "cut, blocking",
            [BLOCKING | WAITS, 0],
            0,
            &cut,
            &["data", "end", "opened", "whole", "wrote"],
        ),
        seed(
            "cut, tokio",
            [TOKIO | TLS13 | SERVER, NEW_WAKERS],
            0,
            &cut,
            &[
                "data",
                "end",
                "opened",
                "turn of a handshake",
                "turn of a writer",
                "whole",
                "wrote",
            ],
        ),
        seed(
            "cut, futures",
            [FUTURES | ONE_TASK, 0],
            0,
            &cut,
            &[
                "answered",
                "data",
                "end",
                "opened",
                "turn of a handshake",
                "turn of a writer",
                "whole",
                "wrote",
            ],
        ),
        seed(
            "lost, tokio",
            [TOKIO | TLS13, SILENCE],
            0,
            &lost,
            &[
                "data",
                "lost",
                "opened",
                "searched",
                "waits past a loss",
                "wrote",
            ],
        ),
        seed(
            "news",
            [BLOCKING | TLS13 | WAITS | TIMES_OUT, SILENCE],
            0,
            &[
                [OUTPUT | OPEN | BREAKS, 0],
                [WRITE, 5],
                [READ_UNTIL_LOSS, 30],
                [READ_PAST_LOSS, 30],
                [READ, 30],
                [READ_PAST_OUTPUT, 30],
            ],
            &["lost", "news", "opened", "wrote"],
        ),
        seed(
            "no room",
            [BLOCKING | TLS13 | WAITS, FAILS],
            0,
            &[
                [OUTPUT | OPEN | NOTHING, 3],
                [WRITE, 50],
                [READ, 50],
                [READ, 50],
                [UPDATE, 0],
                [WRITE, 50],
                [UPDATE, 0],
                [SAY, 30],
            ],
            &[
                "data",
                "new keys",
                "opened",
                "read failed",
                "read without room",
                "whole",
                "wrote",
            ],
        ),
        seed(
            "closed and confirmed",
            [TOKIO | TLS13, GONE],
            0,
            &[
                [OUTPUT | OPEN | ALL, 3],
                [OUTPUT | OPEN | NOTHING, 1],
                [WRITE, 50],
                [CLOSE | BRIEF, 0],
                [CLOSE | BRIEF, 0],
                [WRITE, 50],
                [CLOSE, 0],
                [CLOSE, 0],
            ],
            &[
                "closed",
                "confirmed",
                "given up",
                "opened",
                "truncated",
                "wrote",
            ],
        ),
        seed(
            "answered late",
            [TOKIO, 0],
            0,
            &[
                [OUTPUT | OPEN | INTERRUPTED, 99],
                [READ, 100],
                [READ, 100],
                [SAY, 9],
                [GOODBYE, 0],
            ],
            &["answered", "data", "end", "opened", "waits to answer"],
        ),
        seed(
            "ends before the answer",
            [FUTURES | END_FIRST, 0],
            0,
            &[[OUTPUT | OPEN | YIELDED, 3], [SAY, 9], [GOODBYE, 0]],
            &["data", "end", "opened"],
        ),
        seed(
            "turns",
            [TOKIO | TLS13, 0],
            0,
            &[
                [INPUT | NOTHING, 0],
                [INPUT | PIECES, 255],
                [INPUT | OPEN | PIECES, 255],
                [SAY, 200],
            ],
            &[
                "data",
                "opened",
                "truncated",
                "turn",
                "turn of a handshake",
                "whole",
                "wrote",
            ],
        ),
        seed(
            "a write behind the rest of another",
            [BLOCKING | TLS13, 0],
            0,
            &[
                [OUTPUT | OPEN | ALL, 0],
                [OUTPUT | OPEN | NOTHING, 0],
                [WRITE, 50],
                [WRITE, 50],
            ],
            &["opened", "truncated", "wrote", "wrote behind the rest"],
        ),
        seed(
            "a search that is put off",
            [TOKIO | TLS13, SILENCE],
            0,
            &[
                [OUTPUT | OPEN | BREAKS, 0],
                [INPUT | OPEN | PUT_OFF, 99],
                [WRITE, 5],
            ],
            &["lost", "opened", "searched", "wrote"],
        ),
        seed(
            "the reader sends what the writer waits for",
            [TOKIO | TLS13, SILENCE],
            0,
            &[
                [OUTPUT | OPEN | NOTHING, 1],
                [WRITE, 50],
                [FLUSH, 0],
                [READ | BRIEF, 3],
                [READ, 3],
            ],
            &["given up", "opened", "wrote"],
        ),
        seed(
            "both wait for room",
            [FUTURES | TLS13, SILENCE],
            0,
            &[
                [OUTPUT | OPEN | NOTHING, 2],
                [WRITE, 50],
                [FLUSH, 0],
                [READ | BRIEF, 3],
                [READ, 3],
            ],
            &["given up", "opened", "wrote"],
        ),
        seed(
            "the reader hears of an alert that the writer waits behind",
            [TOKIO | TLS13, 0],
            0,
            &[
                [OUTPUT | OPEN | NOTHING, 3],
                [INPUT | OPEN | NOTHING, 0],
                [ABORT, 1],
                [WRITE, 50],
                [FLUSH, 0],
                [READ | BRIEF, 3],
                [READ, 3],
            ],
            &["given up", "opened", "wrote"],
        ),
        seed(
            "data lost behind a goodbye that was asked for",
            [BLOCKING | TLS13, 0],
            0,
            &[
                [OUTPUT | OPEN | NOTHING, 0],
                [OUTPUT | OPEN | BREAKS, 0],
                [WRITE, 50],
                [CLOSE, 0],
                [READ_PAST_OUTPUT, 9],
            ],
            &["lost", "opened", "wrote"],
        ),
        seed(
            "only the goodbye is lost",
            [BLOCKING | TLS13, 0],
            0,
            &[
                [OUTPUT | OPEN | ALL, 1],
                [OUTPUT | OPEN | BREAKS, 0],
                [WRITE, 50],
                [CLOSE, 0],
                [READ_PAST_OUTPUT, 9],
            ],
            &["opened", "truncated", "wrote"],
        ),
        seed(
            "one task, whose reader was woken before",
            [TOKIO | TLS13 | ONE_TASK, SILENCE],
            0,
            &[
                [OUTPUT | OPEN | NOTHING, 0],
                [OUTPUT | OPEN | ALL, 2],
                [OUTPUT | OPEN | BREAKS, 0],
                [NEW_KEYS, 0],
                [READ, 1],
                [FLUSH, 0],
                [FLUSH, 0],
            ],
            &["lost", "opened", "searched"],
        ),
        seed(
            "a forged goodbye",
            [TOKIO | TLS13, 0],
            0,
            &[[READ, 5], [SAY, 20], [FORGE, 0], [SAY, 20], [GOODBYE, 0]],
            &[
                "data",
                "data before a failure",
                "interference",
                "opened",
                "told the peer",
            ],
        ),
        seed(
            "a changed byte",
            [BLOCKING | SERVER, 0],
            0,
            &[[SAY, 20], [BEND, 9], [SAY, 20], [GOODBYE, 0]],
            &[
                "data",
                "data before a failure",
                "interference",
                "opened",
                "told the peer",
                "wrote",
            ],
        ),
        seed(
            "a record that is missing",
            [FUTURES | TLS13, 0],
            0,
            &[[SAY, 20], [DROP, 0], [SAY, 20], [SAY, 20], [GOODBYE, 0]],
            &[
                "data",
                "data before a failure",
                "interference",
                "opened",
                "told the peer",
                "wrote",
            ],
        ),
        seed(
            "an alert",
            [TOKIO | TLS13, 0],
            0,
            &[[SAY, 20], [ABORT, 1], [READ | BRIEF, 5]],
            &["data", "data before a failure", "opened"],
        ),
        seed(
            "a panic",
            [TOKIO | TLS13, 0],
            0,
            &[
                [INPUT | OPEN | ALL, 0],
                [INPUT | OPEN | PANICS, 0],
                [SAY, 20],
                [READ, 5],
                [READ, 50],
            ],
            &["data", "opened", "panic", "wrote"],
        ),
        seed(
            "a changed handshake",
            [TOKIO | TLS13, 0],
            60,
            &[],
            &["handshake refused"],
        ),
        seed(
            "a handshake without room",
            [BLOCKING, STRICT],
            0,
            &[[OUTPUT | NOTHING, 0]],
            &["handshake cut off"],
        ),
    ]
}
