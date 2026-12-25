//! Exhaustive byte and boundary checks against the syntax rules.

use super::*;

fn expected_field(bytes: &[u8]) -> Result<(), PeerError> {
    for &byte in bytes {
        match byte {
            b'\t' | 32..=126 | 128..=255 => {}
            b'\r' => return Err(PeerError::BareCr),
            _ => return Err(PeerError::InvalidHeaderValue),
        }
    }
    Ok(())
}

fn decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.starts_with(b"+") {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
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
fn test_uri_and_field_classes_for_every_byte() {
    for b in 0u8..=255 {
        let host = b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b);
        let field = matches!(b, b'\t' | 32..=126 | 128..=255);
        assert_eq!(is_ows(b), matches!(b, b' ' | b'\t'));
        assert_eq!(class::is_field_text(b), field);
        assert_eq!(is_host_char(b), host);
        assert_eq!(is_target_char(b), host || b":@/?%".contains(&b));
        assert_eq!(is_reason(&[b]), field);
        assert_eq!(is_qdtext(b), field && !matches!(b, b'"' | b'\\'));
        assert_eq!(class::is_hexdig(b), b.is_ascii_hexdigit());
        assert_eq!(hex_value(b).map(u32::from), char::from(b).to_digit(16));
    }
}

#[test]
fn test_is_token_on_every_one_and_two_byte_input() {
    let token = |s: &[u8]| !s.is_empty() && s.iter().copied().all(is_tchar);
    assert_eq!(is_token(b""), token(b""));
    for a in 0u8..=255 {
        assert_eq!(is_token(&[a]), token(&[a]), "{a:#04x}");
        for b in 0u8..=255 {
            let s = [a, b];
            assert_eq!(is_token(&s), token(&s), "{a:#04x} {b:#04x}");
            let s = [b'x', a, b'y', b];
            assert_eq!(is_token(&s), token(&s), "{a:#04x} {b:#04x}");
        }
    }
}

#[test]
fn test_field_value_check_for_every_byte_at_every_position() {
    // Filler bytes that keep the SWAR fast path (a), sit on its edges
    // (SP, `~`), or force the bytewise path (HTAB, obs-text).
    for filler in [b'a', b' ', b'~', b'\t', 0x80, 0xff] {
        for b in 0u8..=255 {
            for pos in 0..17 {
                let mut v = [filler; 17];
                v[pos] = b;
                assert_eq!(
                    check_field_value(&v),
                    expected_field(&v),
                    "filler {filler:#04x} byte {b:#04x} at {pos}"
                );
            }
        }
    }
}

#[test]
fn test_field_value_check_reports_the_first_of_two_bad_bytes() {
    // CR against every other refused byte, in either order: the error
    // kind depends on which comes first.
    let bad: Vec<u8> = (0u8..=255).filter(|&b| !class::is_field_text(b)).collect();
    for &x in &bad {
        for &y in &bad {
            for i in 0..17 {
                for j in 0..17 {
                    if i == j {
                        continue;
                    }
                    let mut v = [b'a'; 17];
                    v[i] = x;
                    v[j] = y;
                    assert_eq!(
                        check_field_value(&v),
                        expected_field(&v),
                        "{x:#04x} at {i}, {y:#04x} at {j}"
                    );
                }
            }
        }
    }
    for len in 0..40 {
        let v = vec![b'a'; len];
        assert_eq!(check_field_value(&v), expected_field(&v));
    }
}

#[test]
fn test_trim_ows_for_every_byte_pair_at_both_ends() {
    for a in 0u8..=255 {
        for b in 0u8..=255 {
            for s in [
                &[a, b][..],
                &[a, b, b'x'],
                &[b'x', a, b],
                &[a, b, b'x', a, b],
                &[a, b, b'x', b'y', b, a],
            ] {
                let start = s.iter().position(|&c| !is_ows(c)).unwrap_or(s.len());
                let end = s.iter().rposition(|&c| !is_ows(c)).map_or(start, |i| i + 1);
                assert_eq!(trim_ows(s), &s[start..end], "{s:?}");
            }
        }
    }
    assert_eq!(trim_ows(b""), b"");
}

#[test]
fn test_parse_decimal_on_edge_cases() {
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
        assert_eq!(parse_decimal(s), decimal(s), "{s:?}");
    }
    for a in 0u8..=255 {
        assert_eq!(parse_decimal(&[a]), decimal(&[a]), "{a:#04x}");
        for b in 0u8..=255 {
            let s = [a, b];
            assert_eq!(parse_decimal(&s), decimal(&s), "{s:?}");
        }
    }
}

#[test]
fn test_parse_decimal_on_a_generated_corpus() {
    // Mostly digits, with the bytes a Content-Length attack uses mixed in.
    const ALPHABET: &[u8] = b"0123456789012345678901234567890123456789+- \t,.x\x00\xff";
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..200_000 {
        let len = rng.below(26);
        let s: Vec<u8> = (0..len)
            .map(|_| ALPHABET[rng.below(ALPHABET.len())])
            .collect();
        assert_eq!(parse_decimal(&s), decimal(&s), "{s:?}");
    }
    for _ in 0..200_000 {
        let n = rng.next() >> rng.below(64);
        let s = format!("{n}").into_bytes();
        assert_eq!(parse_decimal(&s), Some(n));
        assert_eq!(parse_decimal(&s), decimal(&s));
    }
}
