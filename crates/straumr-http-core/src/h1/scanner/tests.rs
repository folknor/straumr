use super::*;
use crate::h1::UpgradeHeadScan;

/// A field line read the slow way, rule by rule: the line up to its LF,
/// then the name, then the value.
fn by_the_rules(input: &[u8]) -> Result<Option<(FieldSpan, usize)>, HttpRule> {
    let Some(lf) = input.iter().position(|&b| b == b'\n') else {
        return Ok(None);
    };
    let line = input[..lf].strip_suffix(b"\r").ok_or(HttpRule::BareLf)?;
    let ows = |b: &u8| matches!(b, b' ' | b'\t');
    let name = line.split(|&b| b == b':').next().unwrap();
    let bad_name = if line.first().is_some_and(ows) {
        Some(HttpRule::ObsFold)
    } else if name.len() < line.len() && name.last().is_some_and(ows) {
        Some(HttpRule::WhitespaceBeforeColon)
    } else if name.contains(&b'\r') {
        Some(HttpRule::BareCr)
    } else if name.is_empty()
        || name.len() == line.len()
        || !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
    {
        Some(HttpRule::InvalidHeaderName)
    } else {
        None
    };
    if let Some(error) = bad_name {
        return Err(error);
    }
    let mut value = name.len() + 1..line.len();
    while line[value.clone()].first().is_some_and(ows) {
        value.start += 1;
    }
    while line[value.clone()].last().is_some_and(ows) {
        value.end -= 1;
    }
    match line[value.clone()]
        .iter()
        .find(|&&b| b != b'\t' && (b < 0x20 || b == 0x7f))
    {
        Some(b'\r') => Err(HttpRule::BareCr),
        Some(_) => Err(HttpRule::InvalidHeaderValue),
        None => Ok(Some((
            FieldSpan {
                name: Span::new(0, name.len()),
                value: Span::new(value.start, value.end),
            },
            lf + 1,
        ))),
    }
}

/// What the scanner's two functions make of the line at the start of
/// `input`.
fn read_line(input: &[u8]) -> Result<Option<(FieldSpan, usize)>, HttpRule> {
    let mut scan = 0;
    let end = find_line(input, 0, &mut scan, usize::MAX, || {
        Limits::new().over_head().into()
    })?;
    let seen = field_line(input, 0);
    let Some(end) = end else {
        assert!(!matches!(seen, FieldScan::Complete(..)), "{input:?}");
        return Ok(None);
    };
    let complete = complete_field(&input[..end + 2], 0);
    if let FieldScan::Complete(field, next) = seen {
        assert_eq!((next, complete), (end + 2, Ok((field, next))), "{input:?}");
    } else {
        assert!(complete.is_err(), "{input:?}");
    }
    complete.map(Some)
}

/// Lines built from the bytes that decide field parsing, at random.
fn random_lines(count: usize) -> Vec<Vec<u8>> {
    const BYTES: &[u8] = b"aZ09-!~:: \t\r\n\x00\x7f\x80\xff\"(,";
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    // Mostly the shape a field line has (a name, a colon, a value), with
    // the deciding bytes mixed in now and then, so lines are both
    // accepted and refused.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "remainders of small lengths"
    )]
    let mut pick = move |plain: &[u8]| {
        if next() % 12 == 0 {
            BYTES[(next() % BYTES.len() as u64) as usize]
        } else {
            plain[(next() % plain.len() as u64) as usize]
        }
    };
    (0..count)
        .map(|i| {
            let mut line = Vec::new();
            for _ in 0..(i % 9) {
                line.push(pick(b"abcXYZ019-_.!~"));
            }
            line.push(pick(b":"));
            for _ in 0..(i % 23) {
                line.push(pick(b"  abc XYZ 019 ,;=/\"()[]{}"));
            }
            if i % 5 != 0 {
                line.extend_from_slice(b"\r\n");
            }
            line
        })
        .collect()
}

#[test]
fn test_field_line_agrees_with_the_rules() {
    let (mut accepted, mut refused) = (0, 0);
    for line in random_lines(300_000) {
        let expected = by_the_rules(&line);
        assert_eq!(read_line(&line), expected, "{line:?}");
        match expected {
            Ok(Some(_)) => accepted += 1,
            Ok(None) => {}
            Err(_) => refused += 1,
        }
    }
    assert!(
        accepted > 1_000 && refused > 1_000,
        "accepted {accepted}, refused {refused}"
    );
}

#[test]
fn test_field_line_spans_and_error_precedence() {
    // An empty value sits where its whitespace ends, before the CR.
    for (line, value) in [
        (&b"X:\r\n"[..], 2..2),
        (b"X: \t \r\n", 5..5),
        (b"X:  a  b \t\r\n", 4..8),
        (b"X: a\tb\r\n", 3..6),
        (b"X: \x80\xff\t\r\n", 3..5),
    ] {
        let field = FieldSpan {
            name: Span::new(0, 1),
            value: Span::new(value.start, value.end),
        };
        assert_eq!(read_line(line), Ok(Some((field, line.len()))), "{line:?}");
        assert_eq!(
            by_the_rules(line),
            Ok(Some((field, line.len()))),
            "{line:?}"
        );
    }
    for (line, error) in [
        (&b" X\ry: v\r\n"[..], HttpRule::ObsFold),
        (b"X\ry : v\r\n", HttpRule::WhitespaceBeforeColon),
        (b"X \r\n", HttpRule::InvalidHeaderName),
        (b"X\ry\r\n", HttpRule::BareCr),
        (b"X!\x00\ry: v\r\n", HttpRule::BareCr),
        (b"X!: \x00\ry\r\n", HttpRule::InvalidHeaderValue),
        (b"X!: \r\x00y\r\n", HttpRule::BareCr),
        (b"X@: a\rb\r\n", HttpRule::InvalidHeaderName),
        (b"X: a\r\r\n", HttpRule::BareCr),
        (b"X: a\n", HttpRule::BareLf),
    ] {
        assert_eq!(read_line(line), Err(error), "{line:?}");
        assert_eq!(by_the_rules(line), Err(error), "{line:?}");
    }
    for line in [&b""[..], b"X", b"X:", b"X: a", b"X: a\r", b"X: a\rb"] {
        assert_eq!(read_line(line), Ok(None), "{line:?}");
    }
}

#[test]
fn test_line_budget_decides_before_the_line_end_and_grammar() {
    // The LF is there, one byte past the budget: the budget decides,
    // before the bare LF does.
    let limits = Limits::new()
        .try_with_max_field_line(crate::ByteCount(6))
        .unwrap();
    for (line, error) in [
        (&b"A: 1\r\n"[..], None),
        (b"A: 12\r\n", Some(limits.over_field_line().into())),
        (b"A: 123\n", Some(limits.over_field_line().into())),
        (b"A: 12\r", Some(limits.over_field_line().into())),
        (b"A: \x001\r\n", Some(limits.over_field_line().into())),
    ] {
        for first in 0..=line.len() {
            let mut s = HeadScanner::new();
            let mut result = Ok(ScanResult::Partial);
            for end in [first, line.len()] {
                result = s.advance(&line[..end], &limits, HeadKind::Trailer);
                if result.is_err() {
                    break;
                }
            }
            assert_eq!(result.err(), error, "{line:?} at {first}");
        }
    }
}

#[cfg(test)]
#[test]
fn test_shared_upgrade_scanner_advances_once_per_byte() {
    let mut wire = Vec::from(&b"GET / HTTP/1.1\r\n"[..]);
    while wire.len() < 16 * 1024 - 40 {
        wire.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    let mut state = UpgradeHeadScan::default();
    for end in 1..=wire.len() {
        assert_eq!(state.scanned(), end - 1);
        let head = state.scan(&wire[..end], 16 * 1024).unwrap();
        assert_eq!(head.map(|(len, _)| len), (end == wire.len()).then_some(end));
        assert_eq!(state.scanned(), end);
    }
}

#[cfg(test)]
#[test]
fn test_upgrade_scanner_respects_a_budget_below_the_h2_preface_size() {
    let wire = b"HTTP/1.1 101 X\r\n\r\nextra";
    let boundary = wire.len() - b"extra".len();
    let mut scan = UpgradeHeadScan::default();
    assert_eq!(
        scan.scan(wire, boundary).unwrap().map(|(len, _)| len),
        Some(boundary)
    );
    let mut scan = UpgradeHeadScan::default();
    assert_eq!(
        scan.scan(wire, boundary - 1),
        Err(Limits::head_left(boundary - 1).over_head().into())
    );
}

#[test]
fn test_upgrade_scanner_keeps_its_answer() {
    for (wire, max, error) in [
        (
            &b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            30,
            Limits::head_left(30).over_head().into(),
        ),
        (
            b"GET /\r HTTP/1.1\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
            99,
            HttpRule::BareCr,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX : b\r\nY: c\r\n\r\n",
            99,
            HttpRule::WhitespaceBeforeColon,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n",
            99,
            HttpRule::BareCr,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nX: a",
            28,
            Limits::head_left(28).over_head().into(),
        ),
        (
            b"GET / HTTP/1.1\r\n\r\nHost: a\r\n\r\n",
            99,
            HttpRule::MissingHost,
        ),
    ] {
        let mut state = UpgradeHeadScan::default();
        let mut longer = wire.to_vec();
        for _ in 0..3 {
            assert_eq!(
                state.request(&longer, max).unwrap_err(),
                error.into(),
                "{wire:?}"
            );
            longer.extend_from_slice(b"\r\nHost: a\r\n\r\n");
        }
    }
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nHost: b\r\n\r\n";
    let mut state = UpgradeHeadScan::default();
    for _ in 0..3 {
        let Ok(crate::h1::Parsed::Complete { head, len }) = state.request(wire, 99) else {
            panic!("a valid head");
        };
        assert_eq!((head.view().host(), len), (Some("a"), 27));
        // Too small a budget now refuses this call, not the head.
        assert_eq!(
            state.request(wire, 26).unwrap_err(),
            Limits::head_left(26).over_head().into()
        );
    }
}

/// A shorter buffer is another one: nothing that was read in the last counts.
#[test]
fn test_upgrade_scanner_starts_over_with_a_shorter_buffer() {
    const LONG: &[u8] = b"\r\nGET /long HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\nbehind it";
    const SHORT: &[u8] = b"GET /b HTTP/1.1\r\nHost: b\r\n\r\n";
    for first in SHORT.len() + 1..=LONG.len() {
        for second in 0..=SHORT.len() {
            let mut state = UpgradeHeadScan::default();
            let _ = state.request(&LONG[..first], 99).unwrap();
            let read = state.request(&SHORT[..second], 99).unwrap();
            assert_eq!(
                matches!(read, crate::h1::Parsed::Partial),
                second < SHORT.len()
            );
            let Ok(crate::h1::Parsed::Complete { head, len }) = state.request(SHORT, 99) else {
                panic!("a valid head, {first} {second}");
            };
            assert_eq!((head.view().path(), len), ("/b", SHORT.len()));
            assert_eq!(head.view().headers().len(), 1);
        }
    }
}

/// What is left can be less than what was read, and more again.
#[test]
fn test_upgrade_scanner_forgets_a_budget_below_what_was_read() {
    let wire = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let mut state = UpgradeHeadScan::default();
    assert!(matches!(
        state.request(&wire[..20], 99),
        Ok(crate::h1::Parsed::Partial)
    ));
    for max in [0, 1, 19] {
        assert_eq!(
            state.request(&wire[..20], max).unwrap_err(),
            Limits::head_left(max).over_head().into()
        );
    }
    assert!(matches!(
        state.request(wire, wire.len()),
        Ok(crate::h1::Parsed::Complete { len, .. }) if len == wire.len()
    ));
}

/// The budget of the whole head is that of a response as well.
#[test]
fn test_a_response_head_is_held_to_the_budget_of_the_whole() {
    let wire = b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\n";
    let mut slots = [crate::FieldSpan::default(); 1];
    for (max, fits) in [(wire.len(), true), (wire.len() - 1, false)] {
        let limits = Limits::new()
            .try_with_max_head_bytes(crate::ByteCount(max))
            .unwrap();
        let over = (!fits).then(|| limits.over_head().into());
        let read = crate::h1::parse_response_head(
            wire,
            &limits,
            crate::h1::ResponseContext::origin(crate::Method::GET),
            &mut slots,
        );
        assert_eq!(read.err(), over.map(crate::h1::ParseError::Peer));
        let mut conn = crate::h1::ClientConn::with_limits(limits);
        let get = crate::h1::Request::get("/").header("host", "a");
        conn.send_request(&get, &mut Vec::new()).unwrap();
        assert_eq!(conn.feed(wire), wire.len());
        assert_eq!(conn.poll().err(), over);
    }
}

/// What a response head says depends on the method it answers; a refusal
/// for one method says nothing about the scanned head.
#[test]
fn test_upgrade_scanner_reads_a_complete_head_for_each_method() {
    use crate::Method;
    let wire = b"HTTP/1.1 200 OK\r\nContent-Length: bad\r\n\r\n";
    let mut state = UpgradeHeadScan::default();
    for _ in 0..2 {
        assert_eq!(
            state
                .response(wire, 99, crate::h1::ResponseContext::origin(Method::GET))
                .unwrap_err(),
            HttpRule::InvalidContentLength.into()
        );
        assert!(matches!(
            state.response(wire, 99, crate::h1::ResponseContext::origin(Method::CONNECT)),
            Ok(crate::h1::Parsed::Complete { len, .. }) if len == wire.len()
        ));
    }
}

#[test]
fn test_scan_whole_and_bytewise_agree() {
    // Whole input is read as it is found; one byte at a time, a line is
    // read only once its end is. Both must report the same fields and
    // errors.
    let heads: [&[u8]; 6] = [
        b"GET / HTTP/1.1\r\nHost: a\r\nX:  b  \r\nY:\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: a\tb\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX : b\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n X: b\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: \x80\x81\r\n\r\n",
    ];
    let fields = |s: &HeadScanner| {
        s.fields
            .iter()
            .map(|f| (f.name, f.value))
            .collect::<Vec<_>>()
    };
    for head in heads {
        let mut whole = HeadScanner::new();
        let whole_result = whole.advance(head, &Limits::new(), HeadKind::Head);
        let mut split = HeadScanner::new();
        let mut split_result = Ok(ScanResult::Partial);
        for end in 1..=head.len() {
            split_result = split.advance(&head[..end], &Limits::new(), HeadKind::Head);
            if !matches!(split_result, Ok(ScanResult::Partial)) {
                break;
            }
        }
        assert_eq!(whole_result, split_result, "{head:?}");
        assert_eq!(fields(&whole), fields(&split), "{head:?}");
    }
}

fn scan(msg: &[u8], kind: HeadKind) -> Result<(HeadScanner, usize), HttpRule> {
    let mut s = HeadScanner::new();
    match s.advance(msg, &Limits::new(), kind)? {
        ScanResult::Done(n) => Ok((s, n)),
        ScanResult::Partial => Err(HttpRule::UnexpectedEof),
    }
}

#[test]
fn test_scanner_resumes_without_rescanning() {
    for size in [1, 31, 512, 4096] {
        let mut msg = b"GET / HTTP/1.1\r\nHost: ".to_vec();
        msg.resize(msg.len() + size, b'a');
        msg.extend_from_slice(b"\r\n\r\n");
        for step in [1, 2, 17, 256] {
            let mut s = HeadScanner::new();
            SEARCH_BYTES.set(0);
            for end in (1..msg.len()).step_by(step) {
                assert!(matches!(
                    s.advance(&msg[..end], &Limits::new(), HeadKind::Head),
                    Ok(ScanResult::Partial)
                ));
                // At most one last search per line can see the rest of a chunk.
                assert!(SEARCH_BYTES.get() <= end + 2 * (step - 1));
                if step == 1 {
                    assert_eq!(SEARCH_BYTES.get(), end);
                }
            }
            assert!(matches!(
                s.advance(&msg, &Limits::new(), HeadKind::Head),
                Ok(ScanResult::Done(n)) if n == msg.len()
            ));
            assert_eq!(s.fields.len(), 1);
            assert!(SEARCH_BYTES.get() <= msg.len() + 2 * (step - 1));
        }
    }
}

#[test]
fn test_scanner_rejects_line_shapes() {
    let cases: &[(&[u8], HttpRule)] = &[
        (b"GET / HTTP/1.1\nHost: a\r\n\r\n", HttpRule::BareLf),
        (b"GET / HTTP/1.1\r\n Host: a\r\n\r\n", HttpRule::ObsFold),
        (
            b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
            HttpRule::WhitespaceBeforeColon,
        ),
        (
            b"GET / HTTP/1.1\r\nHost\r\n\r\n",
            HttpRule::InvalidHeaderName,
        ),
        (
            b"GET / HTTP/1.1\r\n: a\r\n\r\n",
            HttpRule::InvalidHeaderName,
        ),
        (b"GET / HTTP/1.1\r\nHo\rst: a\r\n\r\n", HttpRule::BareCr),
        (b"GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n", HttpRule::BareCr),
        (b"GET /\r HTTP/1.1\r\n\r\n", HttpRule::BareCr),
        (
            b"GET / HTTP/1.1\r\nHost: a\x00\r\n\r\n",
            HttpRule::InvalidHeaderValue,
        ),
    ];
    for (msg, err) in cases {
        assert_eq!(scan(msg, HeadKind::Head).err(), Some(*err), "{msg:?}");
    }
}

#[test]
fn test_a_head_starts_with_its_start_line() {
    let error = scan(b"\r\nGET / HTTP/1.1\r\n\r\n", HeadKind::Head).err();
    assert_eq!(error, Some(HttpRule::InvalidStartLine));
    // What is taken off before it is whole empty lines, once, and only
    // while there is no start line.
    let mut s = HeadScanner::new();
    let limits = Limits::new();
    for (msg, empty) in [
        (&b""[..], 0),
        (b"\r", 0),
        (b"\r\n\r\n\r", 4),
        (b"\r\nG\r\n", 2),
        (b"G\r\n", 0),
    ] {
        assert_eq!(s.skip_empty_lines(msg, &limits), empty, "{msg:?}");
        let left = s.advance(&msg[empty..], &limits, HeadKind::Head);
        assert_eq!(left, Ok(ScanResult::Partial), "{msg:?}");
    }
    assert_eq!((s.start_line(), s.lines.skipped), (1, 6));
    assert_eq!(s.skip_empty_lines(b"\r\n", &limits), 0);
}

/// The upgrade scanner's answers count the empty lines before a request,
/// and none of them depends on what it was asked before.
#[test]
fn test_upgrade_scanner_with_empty_lines_before_a_request() {
    let wire = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n\x81\x80";
    let whole = wire.len() - 2;
    let mut state = UpgradeHeadScan::default();
    for end in 0..=wire.len() {
        match state.request(&wire[..end], whole).unwrap() {
            crate::h1::Parsed::Complete { head, len } => {
                assert!(end >= whole);
                assert_eq!(len, whole);
                assert_eq!(head.view().raw().bytes(), &wire[2..whole]);
            }
            crate::h1::Parsed::Partial => assert!(end < whole),
        }
    }
    // Too small a budget now refuses this call, not the head.
    for max in [whole - 2, whole - 1] {
        assert_eq!(
            state.request(wire, max).unwrap_err(),
            Limits::head_left(max).over_head().into()
        );
    }
    assert!(matches!(
        state.request(wire, whole),
        Ok(crate::h1::Parsed::Complete { len, .. }) if len == whole
    ));
    let mut state = UpgradeHeadScan::default();
    assert_eq!(
        state.request(wire, whole - 1).unwrap_err(),
        Limits::head_left(whole - 1).over_head().into()
    );
    // The line ending decides a bare CR even behind an empty line.
    let mut state = UpgradeHeadScan::default();
    assert!(matches!(
        state.request(b"\r", 99),
        Ok(crate::h1::Parsed::Partial)
    ));
    assert!(matches!(
        state.request(b"\r\n\rX", 99),
        Ok(crate::h1::Parsed::Partial)
    ));
    assert_eq!(
        state.request(b"\r\n\rX\r\n", 99).unwrap_err(),
        HttpRule::BareCr.into()
    );
    let mut state = UpgradeHeadScan::default();
    assert_eq!(
        state.request(b"\r\n", 1).unwrap_err(),
        Limits::head_left(1).over_head().into()
    );
}

#[test]
fn test_upgrade_scanner_refuses_an_empty_line_before_a_response_only() {
    use crate::Method;
    let request = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    for first in [0, 1, 2, 9, request.len()] {
        let mut state = UpgradeHeadScan::default();
        for end in [first, request.len()] {
            let error = state
                .response(
                    &request[..end],
                    99,
                    crate::h1::ResponseContext::origin(Method::GET),
                )
                .err();
            assert_eq!(
                error,
                (end > 1).then_some(HttpRule::InvalidStartLine.into())
            );
            assert_eq!(
                matches!(
                    state.request(&request[..end], 99),
                    Ok(crate::h1::Parsed::Complete { .. })
                ),
                end == request.len()
            );
        }
    }
    // A scan that was refused stays refused, for the same reason.
    let mut state = UpgradeHeadScan::default();
    for (bytes, max) in [(&b"\r"[..], 1), (b"\r\n", 99)] {
        assert_eq!(
            state
                .response(bytes, max, crate::h1::ResponseContext::origin(Method::GET))
                .unwrap_err(),
            Limits::head_left(1).over_head().into()
        );
    }
    // The whole head has a budget, and it decides before a bare CR does.
    assert_eq!(
        UpgradeHeadScan::default()
            .response(
                b"HTTP/1.1 101 X\r\nX: abc\rZ",
                24,
                crate::h1::ResponseContext::origin(Method::GET)
            )
            .unwrap_err(),
        Limits::head_left(24).over_head().into()
    );
}

/// Empty lines use up the budgets of the request line and of the whole
/// head. The error is that of whichever runs out first, at the byte where
/// it does.
#[test]
fn test_empty_lines_count_against_both_budgets() {
    const GET: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let limits = |start, whole| {
        Limits::new()
            .try_with_max_start_line(crate::ByteCount(start))
            .unwrap()
            .try_with_max_head_bytes(crate::ByteCount(whole))
            .unwrap()
    };
    let lines = "\r\n".repeat(12);
    for (start, whole, wire, at, answer) in [
        (16, 99, &lines[..14], 15, Ok(0)),
        (
            16,
            99,
            &lines[..16],
            16,
            Err(limits(16, 99).over_start_line().into()),
        ),
        (17, 99, &lines[..16], 17, Ok(0)),
        (
            17,
            99,
            &lines[..17],
            17,
            Err(limits(17, 99).over_start_line().into()),
        ),
        (
            17,
            99,
            &[&lines[..16], "\n"].concat(),
            17,
            Err(HttpRule::BareLf),
        ),
        (
            24,
            24,
            &lines,
            24,
            Err(limits(24, 24).over_start_line().into()),
        ),
        (32, 24, &lines, 24, Err(limits(32, 24).over_head().into())),
        (18, 99, &["\r\n", GET].concat(), 29, Ok(29)),
        (
            17,
            99,
            &["\r\n", GET].concat(),
            17,
            Err(limits(17, 99).over_start_line().into()),
        ),
        (99, 29, &["\r\n", GET].concat(), 29, Ok(29)),
        (
            99,
            28,
            &["\r\n", GET].concat(),
            28,
            Err(limits(99, 28).over_head().into()),
        ),
    ] {
        let (limits, wire) = (limits(start, whole), wire.as_bytes());
        // Whole, at every cut, and one byte at a time.
        let mut arrivals: Vec<Vec<usize>> =
            (0..=wire.len()).map(|cut| vec![cut, wire.len()]).collect();
        arrivals.push((0..=wire.len()).collect());
        for ends in arrivals {
            let mut s = HeadScanner::new();
            let mut pos = 0;
            for end in ends {
                pos += s.skip_empty_lines(&wire[pos..end], &limits);
                let got =
                    s.advance(&wire[pos..end], &limits, HeadKind::Head)
                        .map(|scan| match scan {
                            ScanResult::Done(len) => pos + len,
                            ScanResult::Partial => 0,
                        });
                let wanted = if end < at { Ok(0) } else { answer };
                assert_eq!(got, wanted, "{start} {whole} {wire:?} {end}");
                if end >= at {
                    break;
                }
            }
        }
    }
}

#[test]
fn test_scanner_enforces_limits_at_boundaries() {
    let limits = Limits::new()
        .try_with_max_start_line(crate::ByteCount(16))
        .unwrap();
    // "GET / HTTP/1.1\r\n" is exactly 16 bytes.
    let mut s = HeadScanner::new();
    assert!(
        s.advance(b"GET / HTTP/1.1\r\n\r\n", &limits, HeadKind::Head)
            .is_ok()
    );
    let mut s = HeadScanner::new();
    assert_eq!(
        s.advance(b"GET /a HTTP/1.1\r\n\r\n", &limits, HeadKind::Head)
            .err(),
        Some(limits.over_start_line().into())
    );
    // Partial input already at the budget fails without waiting for LF.
    let mut s = HeadScanner::new();
    assert_eq!(
        s.advance(b"GET /aaaaaaaaaaaa", &limits, HeadKind::Head)
            .err(),
        Some(limits.over_start_line().into())
    );

    let limits = Limits::new()
        .try_with_max_headers(crate::FieldCount(1))
        .unwrap();
    let mut s = HeadScanner::new();
    assert_eq!(
        s.advance(
            b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n",
            &limits,
            HeadKind::Head
        )
        .err(),
        Some(limits.over_headers().into())
    );

    // "A: 1\r\n" is 6 bytes; with 8 the final CRLF still fits.
    let limits = Limits::new()
        .try_with_max_header_bytes(crate::ByteCount(8))
        .unwrap();
    let mut s = HeadScanner::new();
    assert!(
        s.advance(b"GET / HTTP/1.1\r\nA: 1\r\n\r\n", &limits, HeadKind::Head)
            .is_ok()
    );
    let mut s = HeadScanner::new();
    assert_eq!(
        s.advance(
            b"GET / HTTP/1.1\r\nA: 12\r\nB: 1\r\n\r\n",
            &limits,
            HeadKind::Head
        )
        .err(),
        Some(limits.over_header_bytes().into())
    );
}

#[test]
fn replaced_upgrade_storage_never_lends_stale_spans() {
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    for end in [wire.len() - 2, wire.len()] {
        for suffix in [b"".as_slice(), b"extra"] {
            let mut state = UpgradeHeadScan::default();
            let _ = state.request(&wire[..end], 99).unwrap();
            let mut changed = wire.to_vec();
            changed[20] = b' ';
            changed.extend_from_slice(suffix);
            assert_eq!(
                state.request(&changed, 99).unwrap_err(),
                HttpRule::InvalidHeaderName.into()
            );
        }
    }
}

/// Other bytes where the scan has been already can end a line earlier. The line
/// ends where it is read to end, and is charged as that.
#[test]
fn replaced_upgrade_storage_can_end_a_line_earlier() {
    let first = b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaa";
    let second = b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\nY: 2\r\n\r\n";
    for cut in first.len()..=second.len() {
        let mut state = UpgradeHeadScan::default();
        assert!(matches!(
            state.request(first, 99),
            Ok(crate::h1::Parsed::Partial)
        ));
        let _ = state.request(&second[..cut], 99).unwrap();
        let Ok(crate::h1::Parsed::Complete { head, len }) = state.request(second, 99) else {
            panic!("a valid head, {cut}");
        };
        assert_eq!((head.view().host(), len), (Some("a"), second.len()));
        assert_eq!(head.view().headers().len(), 3);
    }
}

/// The scan knows its head, and gives none before the end or with other fields.
#[test]
fn a_finished_head_is_the_one_that_was_scanned() {
    let wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nHost: b\r\n\r\n";
    let given = |end: usize, msg: &[u8], stored: usize| {
        let mut s = HeadScanner::new();
        s.advance(&wire[..end], &Limits::new(), HeadKind::Head)
            .unwrap();
        s.fields.truncate(stored);
        std::panic::catch_unwind(|| s.lines.finished(msg, &s.fields).bytes().len()).ok()
    };
    assert_eq!(given(wire.len(), wire, 1), Some(27));
    assert_eq!(given(wire.len(), &wire[..27], 1), Some(27));
    assert_eq!(given(wire.len(), &wire[..26], 1), None);
    assert_eq!(given(wire.len(), wire, 0), None);
    for end in [0, 9, 16, 20, 25, 26] {
        assert_eq!(given(end, wire, 1), None, "{end}");
    }
}

/// A search goes on within the input, whatever is left of the budget.
#[test]
fn a_search_does_not_resume_behind_the_input() {
    let find = |msg: &[u8], mut scan: usize, budget: usize| {
        std::panic::catch_unwind(move || {
            find_line(msg, 0, &mut scan, budget, || HttpRule::InvalidStartLine)
        })
        .ok()
    };
    assert_eq!(find(b"abc\r\n", 3, 9), Some(Ok(Some(3))));
    assert_eq!(find(b"abc", 3, 9), Some(Ok(None)));
    for budget in [2, 3] {
        let over = Some(Err(HttpRule::InvalidStartLine));
        assert_eq!(find(b"abc", 3, budget), over);
    }
    for budget in [2, 9] {
        assert_eq!(find(b"abc", 4, budget), None);
    }
}
