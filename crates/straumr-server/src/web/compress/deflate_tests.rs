//! Apart from the encoder, since the fuzzers take that module as it is.
use super::deflate::{BLOCK, Deflater};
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
        ((x >> 8) % symbols).to_le_bytes()[0]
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
/// What a decoder has of `data`, which does not end there.
fn prefix(dec: &mut Inflate, data: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0; len + 1];
    let before = (dec.total_in(), dec.total_out());
    let status = dec.decompress(data, &mut out, InflateFlush::SyncFlush);
    assert_eq!(status, Ok(Status::Ok));
    assert_eq!(dec.total_in() - before.0, data.len() as u64);
    out.truncate(usize::try_from(dec.total_out() - before.1).unwrap());
    out
}

/// Short blocks in number, so that the buffer slides with a block under way, and positions
/// wrap. What was there before the flush is still found.
#[test]
fn a_flush_gives_all_there_is_and_keeps_the_history() {
    for (step, symbols) in [(1, 256), (7, 3), (999, 256), (32_768, 256), (65_535, 2)] {
        let data = noise(step.min(20_000), symbols).repeat(200_000 / step.min(20_000));
        let count = (data.len() / step).min(3_000);
        let data = &data[..count * step];
        let mut enc = Deflater::new();
        let mut dec = Inflate::new(false, 15);
        for piece in data.chunks(step) {
            let mut out = Vec::new();
            enc.push(piece, &mut out);
            enc.flush(&mut out);
            assert!(out.len() <= piece.len() + 5 * 3);
            assert!(prefix(&mut dec, &out, step) == piece, "{step}");
            let before = out.len();
            enc.flush(&mut out);
            assert_eq!(out.len(), before, "nothing is new");
        }
        let mut out = Vec::new();
        enc.finish(&mut out);
        assert_eq!(out, [3, 0]);
    }
    let period = noise(20_000, 256);
    let (mut enc, mut out) = (Deflater::new(), Vec::new());
    for _ in 0..10 {
        out.clear();
        enc.push(&period, &mut out);
        enc.flush(&mut out);
    }
    assert!(out.len() < 2_000, "{} bytes again", out.len());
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
    /// Only where the flushes are does.
    #[test]
    fn everything_before_a_flush_is_there(
        data in body(),
        cuts in proptest::collection::vec(any::<proptest::sample::Index>(), 1..40),
    ) {
        let mut cuts: Vec<_> = cuts.iter().map(|i| i.index(data.len() + 1)).collect();
        cuts.extend([0, data.len()]);
        cuts.sort_unstable();
        let (mut used, mut new) = (Deflater::new(), Deflater::new());
        used.push(&data, &mut Vec::new());
        used.flush(&mut Vec::new());
        used.reset();
        let mut dec = Inflate::new(false, 15);
        let (mut out, mut again) = (Vec::new(), Vec::new());
        for cut in cuts.windows(2) {
            let piece = &data[cut[0]..cut[1]];
            let from = out.len();
            used.push(piece, &mut out);
            used.flush(&mut out);
            for part in piece.chunks(1_000) {
                new.push(part, &mut again);
            }
            new.flush(&mut again);
            prop_assert!(out == again);
            if !piece.is_empty() {
                prop_assert!(prefix(&mut dec, &out[from..], piece.len()) == piece);
            }
        }
        used.finish(&mut out);
        prop_assert!(inflate(&out, data.len()) == data);
    }
}
