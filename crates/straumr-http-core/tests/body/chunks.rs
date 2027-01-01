use super::super::*;

// ---------------------------------------------------------------------------
// Chunked bodies
// ---------------------------------------------------------------------------

fn chunked_head() -> Vec<u8> {
    b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()
}

#[test]
fn test_chunk_extensions_are_budgeted_across_the_message() {
    // Each chunk line is under the line limit, but together the extensions
    // would let one 1 MiB body cost gigabytes on the wire (the
    // CVE-2024-22019 pattern). The total is capped at the header budget.
    let mut input = chunked_head();
    let ext = format!(";e={}", "x".repeat(1000));
    for _ in 0..40 {
        input.extend_from_slice(format!("1{ext}\r\nz\r\n").as_bytes());
    }
    input.extend_from_slice(b"0\r\n\r\n");
    assert_eq!(
        server_error(&input).and_then(HttpRule::limit),
        Some(LimitKind::ChunkExtensionBytes)
    );

    // Just under the budget is fine.
    let mut input = chunked_head();
    for _ in 0..15 {
        input.extend_from_slice(format!("1{ext}\r\nz\r\n").as_bytes());
    }
    input.extend_from_slice(b"0\r\n\r\n");
    assert_eq!(server_error(&input), None);
}

#[test]
fn test_chunk_size_edges() {
    let cases: &[(&[u8], HttpRule)] = &[
        (
            b"1ffffffffffffffff\r\n",
            HttpRule::OverLimit(straumr_http_core::OverLimit::CHUNK_DIGITS),
        ),
        (b"ffffffffffffffff\r\n", Limits::new().max_body().exceeded()),
        (b"-1\r\n", HttpRule::InvalidChunkSize),
        (b"\r\n", HttpRule::InvalidChunkSize),
        (b" 1\r\nz\r\n0\r\n\r\n", HttpRule::InvalidChunkSize),
        (b"1\nz\r\n0\r\n\r\n", HttpRule::BareLf),
        (b"1\rz\r\n0\r\n\r\n", HttpRule::InvalidChunkSize),
        (b"1\r\nz\n0\r\n\r\n", HttpRule::InvalidChunkTerminator),
        (b"1\r\nzz\r\n0\r\n\r\n", HttpRule::InvalidChunkTerminator),
        (b"1\r\nz\r\n0\r\nX: 1\n\r\n", HttpRule::BareLf),
        (b"1\r\nz\r\n0\r\n folded\r\n\r\n", HttpRule::ObsFold),
        (
            b"1\r\nz\r\n0\r\nX\x00: 1\r\n\r\n",
            HttpRule::InvalidHeaderName,
        ),
        // Missing the CRLF that ends the trailer section.
        (b"1\r\nz\r\n0\r\n", HttpRule::UnexpectedEof),
        (b"1\r\nz\r\n0\r\nX: 1\r\n", HttpRule::UnexpectedEof),
        (b"1\r\nz\r\n0", HttpRule::UnexpectedEof),
    ];
    for (body, err) in cases {
        let mut input = chunked_head();
        input.extend_from_slice(body);
        assert_eq!(
            server_error(&input),
            Some(*err),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn test_trailer_fields_cannot_reframe_the_message() {
    // Framing fields in a trailer are discarded; the next pipelined
    // request is framed by its own head.
    let mut input = chunked_head();
    input.extend_from_slice(
        b"3\r\nabc\r\n0\r\nContent-Length: 50\r\nTransfer-Encoding: chunked\r\n\r\n",
    );
    input.extend_from_slice(b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n");
    let events = drive_server(&[&input], Limits::new());
    let targets: Vec<&str> = events
        .iter()
        .filter_map(|e| match e {
            Ev::Head { target, .. } => Some(target.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(targets, ["/", "/next"]);
    assert!(events.contains(&Ev::Body(b"abc".to_vec())));
}

#[test]
fn test_trailer_count_and_size_are_limited() {
    let limits = Limits::new()
        .try_with_max_headers(straumr_http_core::FieldCount(3))
        .unwrap();
    let mut input = chunked_head();
    input.extend_from_slice(b"0\r\nA: 1\r\nB: 1\r\nC: 1\r\nD: 1\r\n\r\n");
    assert_eq!(
        drive_server(&[&input], limits).last().and_then(Ev::over),
        Some(LimitKind::TrailerFields)
    );
    let limits = Limits::new()
        .try_with_max_header_bytes(straumr_http_core::ByteCount(64))
        .unwrap();
    let mut input = chunked_head();
    input.extend_from_slice(b"0\r\nA: ");
    input.extend_from_slice(&[b'x'; 80]);
    input.extend_from_slice(b"\r\n\r\n");
    assert_eq!(
        drive_server(&[&input], limits).last().and_then(Ev::over),
        Some(LimitKind::TrailerBytes)
    );
}

#[test]
fn test_chunk_sizes_cannot_overflow_the_running_total() {
    let limits = Limits::new().with_max_body(straumr_http_core::BodyLimit(u64::MAX));
    let mut input = chunked_head();
    input.extend_from_slice(b"1\r\nz\r\nffffffffffffffff\r\n");
    assert_eq!(
        drive_server(&[&input], limits).last().and_then(Ev::over),
        Some(LimitKind::Body)
    );
}

/// A chunked request whose first chunk line is `1;e=` followed by `ext`
/// bytes of `x` and CRLF, then one data byte and the last chunk.
fn chunk_line_request(ext: usize) -> Vec<u8> {
    let mut input = chunked_head();
    input.extend_from_slice(b"1;e=");
    input.extend(std::iter::repeat_n(b'x', ext));
    input.extend_from_slice(b"\r\nz\r\n0\r\n\r\n");
    input
}

/// One chunk-size line longer than the line budget
/// (`Limits::max_start_line`, 8 KiB by default) is refused with
/// `LimitKind::ChunkLine`, whole and split at every byte, before any chunk data
/// is delivered.
#[test]
fn test_chunk_line_over_the_line_budget_is_chunk_line_too_long() {
    let events = whole_and_split(&chunk_line_request(8200));
    assert_eq!(
        events.last().and_then(Ev::over),
        Some(LimitKind::ChunkLine),
        "{:?}",
        events.first()
    );
    assert_eq!(targets(&events), ["/"]);
    assert!(!events.iter().any(|e| matches!(e, Ev::Body(_))));
}

/// The chunk-line budget counts the whole line with its CRLF
/// (`find_line` refuses a line whose LF ends past `max_start_line` bytes,
/// and a partial line once it holds `max_start_line` bytes with no LF). A
/// line of exactly the budget is accepted; one byte more is
/// `ChunkLineTooLong`. Both whole and at every split.
#[test]
fn test_chunk_line_of_exactly_the_budget_is_accepted_one_more_is_refused() {
    let budget = Limits::new().max_start_line().0;
    // "1;e=" (4 bytes) + ext + CRLF (2 bytes) is the line length.
    let at = whole_and_split(&chunk_line_request(budget - 6));
    assert!(at.contains(&Ev::Body(b"z".to_vec())), "{at:?}");
    assert!(at.contains(&Ev::End), "{at:?}");
    assert!(!at.iter().any(|e| matches!(e, Ev::Err(_))), "{at:?}");

    let over = whole_and_split(&chunk_line_request(budget - 5));
    assert_eq!(
        over.last().and_then(Ev::over),
        Some(LimitKind::ChunkLine),
        "{over:?}"
    );
    assert!(!over.iter().any(|e| matches!(e, Ev::Body(_))));
}
