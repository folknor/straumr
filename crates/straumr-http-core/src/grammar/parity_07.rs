//! Parity with the http-net 0.7 grammar.

use super::*;

/// The http-net 0.7 grammar, copied verbatim as the reference.
mod old {
    use crate::error::PeerError;

    pub(super) const TCHAR: u8 = 1;
    pub(super) const FIELD: u8 = 2;
    pub(super) const TARGET: u8 = 4;
    pub(super) const HEX: u8 = 8;
    pub(super) const QDTEXT: u8 = 16;

    const fn build_classes() -> [u8; 256] {
        let mut t = [0u8; 256];
        let mut b = 0usize;
        while b < 256 {
            #[expect(clippy::cast_possible_truncation, reason = "`b` is below 256")]
            let c = b as u8;
            let mut class = 0u8;
            let alpha = c.is_ascii_alphabetic();
            let digit = c.is_ascii_digit();
            if alpha
                || digit
                || matches!(
                    c,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
            {
                class |= TCHAR;
            }
            if c == b'\t' || (c >= 0x20 && c != 0x7f) {
                class |= FIELD;
            }
            if alpha
                || digit
                || matches!(
                    c,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b':'
                        | b'@'
                        | b'/'
                        | b'?'
                        | b'%'
                )
            {
                class |= TARGET;
            }
            if c.is_ascii_hexdigit() {
                class |= HEX;
            }
            if c == b'\t'
                || c == b' '
                || c == 0x21
                || (c >= 0x23 && c <= 0x5b)
                || (c >= 0x5d && c <= 0x7e)
                || c >= 0x80
            {
                class |= QDTEXT;
            }
            t[b] = class;
            b += 1;
        }
        t
    }

    static CLASSES: [u8; 256] = build_classes();

    pub(super) fn has(b: u8, class: u8) -> bool {
        CLASSES[b as usize] & class != 0
    }

    pub(super) fn is_token(s: &[u8]) -> bool {
        !s.is_empty() && s.iter().all(|&b| has(b, TCHAR))
    }

    pub(super) fn is_ows(b: u8) -> bool {
        b == b' ' || b == b'\t'
    }

    pub(super) fn trim_ows(mut s: &[u8]) -> &[u8] {
        while let [first, rest @ ..] = s {
            if is_ows(*first) {
                s = rest;
            } else {
                break;
            }
        }
        while let [rest @ .., last] = s {
            if is_ows(*last) {
                s = rest;
            } else {
                break;
            }
        }
        s
    }

    pub(super) fn check_field_value(value: &[u8]) -> Result<(), PeerError> {
        let (chunks, rest) = value.as_chunks::<8>();
        for chunk in chunks {
            let w = u64::from_le_bytes(*chunk);
            let low = w.wrapping_sub(0x2020_2020_2020_2020) & !w & 0x8080_8080_8080_8080;
            let del = {
                let x = w ^ 0x7f7f_7f7f_7f7f_7f7f;
                x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
            };
            let high = w & 0x8080_8080_8080_8080;
            if low | del | high != 0 {
                check_field_bytes(chunk)?;
            }
        }
        check_field_bytes(rest)
    }

    pub(super) fn check_field_bytes(bytes: &[u8]) -> Result<(), PeerError> {
        for &b in bytes {
            if !has(b, FIELD) {
                return Err(if b == b'\r' {
                    PeerError::BareCr
                } else {
                    PeerError::InvalidHeaderValue
                });
            }
        }
        Ok(())
    }

    pub(super) fn is_reason(s: &[u8]) -> bool {
        s.iter().all(|&b| has(b, FIELD))
    }

    pub(super) fn parse_decimal(s: &[u8]) -> Option<u64> {
        if s.is_empty() {
            return None;
        }
        let mut n: u64 = 0;
        for &b in s {
            if !b.is_ascii_digit() {
                return None;
            }
            n = n.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        }
        Some(n)
    }

    pub(super) fn hex_value(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
}

/// A small deterministic generator (xorshift64*), so the corpus is the
/// same on every run and needs no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "the remainder is below `n`"
    )]
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn test_classifiers_match_07_tables_for_every_byte() {
    for b in 0u8..=255 {
        assert_eq!(is_tchar(b), old::has(b, old::TCHAR), "tchar {b:#04x}");
        assert_eq!(is_qdtext(b), old::has(b, old::QDTEXT), "qdtext {b:#04x}");
        assert_eq!(class::is_hexdig(b), old::has(b, old::HEX), "hex {b:#04x}");
        assert_eq!(
            class::is_field_text(b),
            old::has(b, old::FIELD),
            "field {b:#04x}"
        );
        assert_eq!(
            is_host_char(b),
            old::has(b, old::TARGET) && !matches!(b, b':' | b'@' | b'/' | b'?' | b'%'),
            "host {b:#04x}"
        );
        assert_eq!(
            is_target_char(b),
            old::has(b, old::TARGET),
            "target {b:#04x}"
        );
        assert_eq!(is_ows(b), old::is_ows(b), "ows {b:#04x}");
        assert_eq!(hex_value(b), old::hex_value(b), "hex value {b:#04x}");
        assert_eq!(is_reason(&[b]), old::is_reason(&[b]), "reason {b:#04x}");
    }
}

#[test]
fn test_is_token_matches_07_on_every_one_and_two_byte_input() {
    assert_eq!(is_token(b""), old::is_token(b""));
    for a in 0u8..=255 {
        assert_eq!(is_token(&[a]), old::is_token(&[a]), "{a:#04x}");
        for b in 0u8..=255 {
            let s = [a, b];
            assert_eq!(is_token(&s), old::is_token(&s), "{a:#04x} {b:#04x}");
            let s = [b'x', a, b'y', b];
            assert_eq!(is_token(&s), old::is_token(&s), "{a:#04x} {b:#04x}");
        }
    }
}

#[test]
fn test_field_value_check_matches_07_for_every_byte_at_every_position() {
    // Filler bytes that keep the SWAR fast path (a), sit on its edges
    // (SP, `~`), or force the bytewise path (HTAB, obs-text).
    for filler in [b'a', b' ', b'~', b'\t', 0x80, 0xff] {
        for b in 0u8..=255 {
            for pos in 0..17 {
                let mut v = vec![filler; 17];
                v[pos] = b;
                assert_eq!(
                    check_field_value(&v),
                    old::check_field_value(&v),
                    "filler {filler:#04x} byte {b:#04x} at {pos}"
                );
                assert_eq!(
                    old::check_field_value(&v),
                    old::check_field_bytes(&v),
                    "reference fast path, byte {b:#04x} at {pos}"
                );
            }
        }
    }
}

#[test]
fn test_field_value_check_reports_the_first_of_two_bad_bytes_as_07() {
    // CR against every other refused byte, in either order: the error
    // kind depends on which comes first.
    let bad: Vec<u8> = (0u8..=255).filter(|&b| !old::has(b, old::FIELD)).collect();
    for &x in &bad {
        for &y in &bad {
            for i in 0..17 {
                for j in 0..17 {
                    if i == j {
                        continue;
                    }
                    let mut v = vec![b'a'; 17];
                    v[i] = x;
                    v[j] = y;
                    assert_eq!(
                        check_field_value(&v),
                        old::check_field_value(&v),
                        "{x:#04x} at {i}, {y:#04x} at {j}"
                    );
                }
            }
        }
    }
    for len in 0..40 {
        let v = vec![b'a'; len];
        assert_eq!(check_field_value(&v), old::check_field_value(&v));
    }
}

#[test]
fn test_trim_ows_matches_07_for_every_byte_pair_at_both_ends() {
    for a in 0u8..=255 {
        for b in 0u8..=255 {
            for s in [
                &[a, b][..],
                &[a, b, b'x'],
                &[b'x', a, b],
                &[a, b, b'x', a, b],
                &[a, b, b'x', b'y', b, a],
            ] {
                assert_eq!(trim_ows(s), old::trim_ows(s), "{s:?}");
            }
        }
    }
    assert_eq!(trim_ows(b""), old::trim_ows(b""));
}

#[test]
fn test_parse_decimal_matches_07_on_edge_cases() {
    let mut cases: Vec<Vec<u8>> = [
        &b""[..],
        b"0",
        b"00",
        b"007",
        b"+1",
        b"-1",
        b" 1",
        b"1 ",
        b"1\t",
        b"1_000",
        b"1,000",
        b"0x10",
        b"1e3",
        b"\xef\xbc\x91",
        b"18446744073709551615",
        b"18446744073709551616",
        b"18446744073709551620",
        b"99999999999999999999",
        b"184467440737095516150",
        b"000000000000000000000000000018446744073709551615",
        b"000000000000000000000000000018446744073709551616",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect();
    // Every power of ten and its neighbours, to the edge of u64.
    let mut p: u64 = 1;
    loop {
        for n in [p - 1, p, p + 1] {
            cases.push(format!("{n}").into_bytes());
        }
        match p.checked_mul(10) {
            Some(next) => p = next,
            None => break,
        }
    }
    for d in 0..=9u8 {
        let mut over = b"1844674407370955161".to_vec();
        over.push(b'0' + d);
        cases.push(over);
    }
    for s in &cases {
        assert_eq!(parse_decimal(s), old::parse_decimal(s), "{s:?}");
    }
    for a in 0u8..=255 {
        assert_eq!(parse_decimal(&[a]), old::parse_decimal(&[a]), "{a:#04x}");
        for b in 0u8..=255 {
            let s = [a, b];
            assert_eq!(parse_decimal(&s), old::parse_decimal(&s), "{s:?}");
        }
    }
}

#[test]
fn test_parse_decimal_matches_07_on_a_generated_corpus() {
    // Mostly digits, with the bytes a Content-Length attack uses mixed in.
    const ALPHABET: &[u8] = b"0123456789012345678901234567890123456789+- \t,.x\x00\xff";
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..200_000 {
        let len = rng.below(26);
        let s: Vec<u8> = (0..len)
            .map(|_| ALPHABET[rng.below(ALPHABET.len())])
            .collect();
        assert_eq!(parse_decimal(&s), old::parse_decimal(&s), "{s:?}");
    }
    for _ in 0..200_000 {
        let n = rng.next() >> rng.below(64);
        let s = format!("{n}").into_bytes();
        assert_eq!(parse_decimal(&s), Some(n));
        assert_eq!(parse_decimal(&s), old::parse_decimal(&s));
    }
}
