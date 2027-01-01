//! Request smuggling vectors. Each one is a message that two HTTP
//! implementations have been known to frame differently (CL.TE, TE.CL,
//! TE.TE obfuscation, line-ending confusion). Every vector must be refused
//! with its specific error, whole or split, and the connection must not
//! produce a second request from the leftover bytes.

use straumr_http_core::{
    FieldSpan, HttpRule, Limits, Method, Response, UsageError,
    h1::{
        BodyFraming, ClientConn, ParseError, Parsed, Request, ServerConn, ServerEvent,
        parse_request_head,
    },
};
use straumr_test_http1::{Ev, drive_server};

const VECTORS: &[(&str, &[u8], HttpRule)] = &[
    (
        "CL.TE: both framings present",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGPOST / HTTP/1.1\r\n\r\n",
        HttpRule::ConflictingFraming,
    ),
    (
        "TE.CL: both framings present, other order",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n8\r\nSMUGGLED\r\n0\r\n\r\n",
        HttpRule::ConflictingFraming,
    ),
    (
        "TE.TE: space before colon",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n",
        HttpRule::WhitespaceBeforeColon,
    ),
    (
        "TE.TE: obfuscated coding name",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "TE.TE: second header hides chunked",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-encoding: cow\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "TE.TE: identity after chunked",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "TE.TE: folded continuation",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:\r\n chunked\r\n\r\n",
        HttpRule::ObsFold,
    ),
    (
        "TE.TE: leading space makes it a fold of the request line",
        b"POST / HTTP/1.1\r\n Transfer-Encoding: chunked\r\nHost: a\r\n\r\n",
        HttpRule::ObsFold,
    ),
    (
        "TE.TE: vertical tab before the value",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \x0bchunked\r\n\r\n",
        HttpRule::InvalidHeaderValue,
    ),
    (
        "TE.TE: form feed after the value",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\x0c\r\n\r\n",
        HttpRule::InvalidHeaderValue,
    ),
    (
        "TE.TE: NUL inside the field name",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer\x00-Encoding: chunked\r\n\r\n",
        HttpRule::InvalidHeaderName,
    ),
    (
        "TE.TE: bare CR inside the value",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chun\rked\r\n\r\n",
        HttpRule::BareCr,
    ),
    (
        "bare LF splits a header in two for lenient parsers",
        b"POST / HTTP/1.1\r\nHost: a\r\nX: y\nTransfer-Encoding: chunked\r\n\r\n",
        HttpRule::BareLf,
    ),
    (
        "bare CR as a line ending",
        b"POST / HTTP/1.1\r\nHost: a\rContent-Length: 5\r\n\r\n",
        HttpRule::BareCr,
    ),
    (
        "duplicate Content-Length with different values",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
        HttpRule::DuplicateContentLength,
    ),
    (
        "duplicate Content-Length with equal values",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        HttpRule::DuplicateContentLength,
    ),
    (
        "Content-Length as a list",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 5\r\n\r\nhello",
        HttpRule::InvalidContentLength,
    ),
    (
        "hexadecimal Content-Length",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x5\r\n\r\nhello",
        HttpRule::InvalidContentLength,
    ),
    (
        "Transfer-Encoding in HTTP/1.0",
        b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
        HttpRule::TransferEncodingInHttp10,
    ),
    (
        "chunk size with a sign",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
        HttpRule::InvalidChunkSize,
    ),
    (
        "chunk size wrapping past 64 bits",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff1\r\n",
        HttpRule::OverLimit(straumr_http_core::OverLimit::CHUNK_DIGITS),
    ),
    (
        "chunk size followed by junk instead of an extension",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5 x\r\nhello\r\n0\r\n\r\n",
        HttpRule::InvalidChunkExtension,
    ),
    (
        "chunk data longer than declared",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhello\r\n0\r\n\r\n",
        HttpRule::InvalidChunkTerminator,
    ),
    (
        "chunk extension with an unterminated quote swallowing the next chunk",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;a=\"x\r\nhello\r\n0\r\n\r\n",
        HttpRule::InvalidChunkExtension,
    ),
    (
        "CONNECT with a length: a request in its body",
        b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nContent-Length: 35\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::ConnectBody,
    ),
    (
        "CONNECT with chunks, waiting for a 100",
        b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::ConnectBody,
    ),
    (
        "CONNECT with both framings on HTTP/1.0",
        b"CONNECT a:443 HTTP/1.0\r\nConnection: keep-alive\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::ConnectBody,
    ),
    (
        "two Host fields",
        b"GET / HTTP/1.1\r\nHost: good.example\r\nHost: evil.example\r\n\r\n",
        HttpRule::InvalidHost,
    ),
];

#[test]
fn test_smuggling_vectors_are_refused() {
    for (name, input, expected) in VECTORS {
        let whole = drive_server(&[input], Limits::new());
        assert_eq!(whole.last(), Some(&Ev::Err(*expected)), "{name}: {whole:?}");
        // No request is ever reported from a refused message's bytes.
        let heads = whole
            .iter()
            .filter(|e| matches!(e, Ev::Head { .. }))
            .count();
        assert!(heads <= 1, "{name}: {whole:?}");
        for cut in 1..input.len() {
            let split = drive_server(&[&input[..cut], &input[cut..]], Limits::new());
            assert_eq!(whole, split, "{name}: split at {cut} changed the result");
        }
    }
}

#[test]
fn test_connection_is_dead_after_an_error() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx\
          GET /next HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    assert_eq!(conn.poll().unwrap_err(), HttpRule::DuplicateContentLength);
    // The pipelined request after the bad one is never parsed.
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    let mut out = Vec::new();
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::BAD_REQUEST),
        &mut out,
    )
    .unwrap();
    assert!(out.windows(17).any(|w| w == b"connection: close"));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

#[test]
fn test_pipelined_requests_are_framed_by_their_own_lengths() {
    // The body of the first request looks like a request; it must stay body.
    let input = b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\n\
                  GET /smuggled HTTP/1.1\r\nX: y\r\n\
                  GET /b HTTP/1.1\r\nHost: a\r\n\r\n";
    let events = drive_server(&[input], Limits::new());
    let targets: Vec<&str> = events
        .iter()
        .filter_map(|e| match e {
            Ev::Head { target, .. } => Some(target.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(targets, ["/a", "/b"]);
    assert!(events.contains(&Ev::Body(b"GET /smuggled HTTP/1.1\r\nX: y\r\n".to_vec())));
}

#[test]
fn test_outgoing_messages_cannot_inject_framing() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    let mut out = Vec::new();
    for (bad, expected) in [
        (
            Response::new(straumr_http_core::FinalStatus::OK).header("x", "a\r\nContent-Length: 0"),
            straumr_http_core::FieldRule::BareCr,
        ),
        (
            Response::new(straumr_http_core::FinalStatus::OK).header("x", "a\nb"),
            straumr_http_core::FieldRule::InvalidHeaderValue,
        ),
        (
            Response::new(straumr_http_core::FinalStatus::OK)
                .header("Transfer-Encoding", "chunked"),
            straumr_http_core::FieldRule::ReservedHeader,
        ),
        (
            Response::new(straumr_http_core::FinalStatus::OK).header("Content-Length", "1"),
            straumr_http_core::FieldRule::ReservedHeader,
        ),
        (
            Response::new(straumr_http_core::FinalStatus::OK).header("Connection", "keep-alive"),
            straumr_http_core::FieldRule::ReservedHeader,
        ),
        (
            Response::new(straumr_http_core::FinalStatus::OK).header("Upgrade", "x"),
            straumr_http_core::FieldRule::ReservedHeader,
        ),
        (
            Response::new(straumr_http_core::FinalStatus::OK).header("x\r\ny", "1"),
            straumr_http_core::FieldRule::InvalidHeaderName,
        ),
    ] {
        assert_eq!(
            conn.respond(&bad, &mut out),
            Err(expected.at(straumr_http_core::FieldSection::Response.field(0))),
            "{bad:?}"
        );
        assert!(out.is_empty(), "nothing is written for a refused response");
    }
    conn.respond(&Response::new(straumr_http_core::FinalStatus::OK), &mut out)
        .unwrap();
}

/// Response splitting and CRLF injection through the builders: a CR,
/// LF, or space in a request target or method, and a NUL, VT, CR, bare LF,
/// or surrounding space in a field value, is refused with its documented
/// error when the message is written (`send_request` / `respond`). Nothing
/// is written, and the connection stays usable for a valid message.
#[test]
fn test_builder_injection_is_refused_and_writes_nothing() {
    let mut client = ClientConn::new();
    let mut out = Vec::new();
    for (request, expected) in [
        (
            Request::get("/a HTTP/1.1\r\nX: y"),
            UsageError::InvalidTarget,
        ),
        (Request::get("/a\r\nX: y"), UsageError::InvalidTarget),
        (Request::get("/a\nX: y"), UsageError::InvalidTarget),
        (Request::get("/a b"), UsageError::InvalidTarget),
        (
            Request::get("/").header("x", "a\r\nX-Injected: 1"),
            straumr_http_core::FieldRule::BareCr
                .at(straumr_http_core::FieldSection::Request.field(0)),
        ),
        (
            Request::get("/").header("x", "a\nX-Injected: 1"),
            straumr_http_core::FieldRule::InvalidHeaderValue
                .at(straumr_http_core::FieldSection::Request.field(0)),
        ),
        (
            Request::get("/").header("x", "a\0b"),
            straumr_http_core::FieldRule::InvalidHeaderValue
                .at(straumr_http_core::FieldSection::Request.field(0)),
        ),
    ] {
        let request = request.header("host", "a");
        assert_eq!(
            client.send_request(&request, &mut out),
            Err(expected),
            "{request:?}"
        );
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    }
    client
        .send_request(&Request::get("/").header("host", "a"), &mut out)
        .unwrap();
    assert!(out.starts_with(b"GET / HTTP/1.1\r\n"));

    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    let mut out = Vec::new();
    for (value, expected) in [
        (
            &b"a\0b"[..],
            straumr_http_core::FieldRule::InvalidHeaderValue,
        ),
        (b"a\x0bb", straumr_http_core::FieldRule::InvalidHeaderValue),
        (b"a ", straumr_http_core::FieldRule::InvalidHeaderValue),
        (b" a", straumr_http_core::FieldRule::InvalidHeaderValue),
        (b"a\t", straumr_http_core::FieldRule::InvalidHeaderValue),
        (
            b"a\nX-Injected: 1",
            straumr_http_core::FieldRule::InvalidHeaderValue,
        ),
        (b"a\r\nX-Injected: 1", straumr_http_core::FieldRule::BareCr),
    ] {
        let response = Response::new(straumr_http_core::FinalStatus::OK).header("x-value", value);
        assert_eq!(
            conn.respond(&response, &mut out),
            Err(expected.at(straumr_http_core::FieldSection::Response.field(0))),
            "{:?}",
            String::from_utf8_lossy(value)
        );
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    }
    conn.respond(&Response::new(straumr_http_core::FinalStatus::OK), &mut out)
        .unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
}

/// Caller-set framing fields on the request side: `content-length`,
/// `transfer-encoding`, `connection`, and `upgrade`, in any case, are owned
/// by the connection. Setting one by hand is `ReservedHeader` at
/// `send_request`, nothing is written, and the connection stays usable.
#[test]
fn test_request_builder_refuses_framing_fields_in_any_case() {
    let mut conn = ClientConn::new();
    let mut out = Vec::new();
    for name in [
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
    ] {
        let mixed: String = name
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        for spelled in [name.to_string(), name.to_ascii_uppercase(), mixed] {
            let request = Request::get("/").header("host", "a").header(&spelled, "x");
            assert_eq!(
                conn.send_request(&request, &mut out),
                Err(straumr_http_core::FieldRule::ReservedHeader
                    .at(straumr_http_core::FieldSection::Request.field(1))),
                "{spelled}"
            );
            assert!(
                out.is_empty(),
                "{spelled}: {}",
                String::from_utf8_lossy(&out)
            );
        }
    }
    conn.send_request(&Request::get("/").header("host", "a"), &mut out)
        .unwrap();
}

/// RFC 9110 section 9.3.6: a `CONNECT` request has no content. A proxy that
/// ignores its framing fields would read a body as tunnel data, or behind a
/// refused tunnel as the next request, so the client never writes one, nor
/// passes one on.
#[test]
fn test_connect_is_never_sent_with_a_body() {
    let connect = || Request::new(Method::CONNECT, "a:443").header("host", "a:443");
    let mut conn = ClientConn::new();
    let mut out = Vec::new();
    for request in [
        connect().body(&b"GET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n"[..]),
        connect().content_length(0),
        connect().content_length(5),
        connect().content_length(5).expect_continue(),
        connect().chunked(),
    ] {
        assert_eq!(
            conn.send_request(&request, &mut out),
            Err(UsageError::BodyNotAllowed),
            "{request:?}"
        );
        assert!(out.is_empty());
    }
    for body in [
        "Content-Length: 2\r\n\r\nzz",
        "Transfer-Encoding: chunked\r\n\r\n2\r\nzz\r\n0\r\n\r\n",
    ] {
        let wire = format!("CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n{body}");
        let mut server = ServerConn::new();
        assert_eq!(server.feed(wire.as_bytes()), wire.len());
        assert_eq!(server.poll().unwrap_err(), HttpRule::ConnectBody);
        assert!(matches!(server.poll(), Ok(ServerEvent::Closed)));
    }
    let mut server = ServerConn::new();
    let wire = b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nContent-Length: 0\r\n\r\nTLS";
    assert_eq!(server.feed(wire), wire.len());
    let ServerEvent::Request(head) = server.poll().unwrap() else {
        panic!("expected a bodyless CONNECT")
    };
    conn.send_request(&Request::forward_from(&head), &mut out)
        .unwrap();
    assert!(matches!(server.poll(), Ok(ServerEvent::RequestEnd)));
    assert_eq!(server.remaining_input(), b"TLS");
    assert_eq!(out, b"CONNECT a:443 HTTP/1.1\r\nhost: a:443\r\n\r\n");
}

/// TE.TE across fields: the coding list is every `Transfer-Encoding`
/// field joined in order, so `chunked` in two fields repeats it
/// (`InvalidTransferEncoding`), and `gzip` then `chunked` in two fields
/// asks for a coding other than chunked (`UnsupportedTransferEncoding`,
/// answered 501). Whole and at every split, with no body delivered.
#[test]
fn test_transfer_encoding_split_across_fields_is_refused() {
    for (input, expected) in [
        (
            &b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"[..],
            HttpRule::InvalidTransferEncoding,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            HttpRule::UnsupportedTransferEncoding,
        ),
    ] {
        let name = String::from_utf8_lossy(input);
        let whole = drive_server(&[input], Limits::new());
        assert_eq!(whole, [Ev::Err(expected)], "{name}");
        for cut in 1..input.len() {
            let split = drive_server(&[&input[..cut], &input[cut..]], Limits::new());
            assert_eq!(whole, split, "{name}: split at {cut} changed the result");
        }
    }
    assert_eq!(
        straumr_http_core::RefusalStatus::for_request(HttpRule::InvalidTransferEncoding),
        400
    );
    assert_eq!(
        straumr_http_core::RefusalStatus::for_request(HttpRule::UnsupportedTransferEncoding),
        501
    );
}

/// Funky Chunks (TERM.EXT and EXT.TERM): a CR or LF inside a chunk
/// extension that one hop reads as a line end and another as extension
/// bytes (Netty CVE-2025-58056 and CVE-2026-33870, Jetty CVE-2026-2332,
/// ASP.NET Core CVE-2025-55315). Chunk lines end only at CRLF: a lone LF is
/// `BareLf`, and a CR inside an extension or a quoted value fails the
/// extension grammar. Nothing after the bad chunk line is parsed, whole or
/// split at any byte.
const FUNKY_CHUNKS: &[(&str, &[u8], HttpRule)] = &[
    (
        "TERM.EXT: LF ends the extension for a lenient hop",
        b"5;a=b\nX\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::BareLf,
    ),
    (
        "EXT.TERM: CR inside an extension name",
        b"5;a\rb\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidChunkExtension,
    ),
    (
        "CR inside a quoted extension value",
        b"5;a=\"x\ry\"\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidChunkExtension,
    ),
    (
        "LF inside a quoted extension",
        b"5;\"\n\"\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::BareLf,
    ),
    (
        "CR after an extension value",
        b"5;a=b\rX\r\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidChunkExtension,
    ),
    (
        "LF straight after the chunk size",
        b"5\nhello\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::BareLf,
    ),
    (
        "LF after the last chunk's extension",
        b"0;a=b\n\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::BareLf,
    ),
];

/// Every Funky Chunks vector is refused with its exact error, whole and
/// at every split, and the request smuggled after it is never parsed.
#[test]
fn test_funky_chunks_vectors_split_anywhere_are_refused() {
    let head: &[u8] = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (name, chunks, expected) in FUNKY_CHUNKS {
        let input = [head, chunks].concat();
        let whole = drive_server(&[&input], Limits::new());
        assert_eq!(whole.last(), Some(&Ev::Err(*expected)), "{name}: {whole:?}");
        let targets: Vec<&str> = whole
            .iter()
            .filter_map(|e| match e {
                Ev::Head { target, .. } => Some(target.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(targets, ["/"], "{name}: {whole:?}");
        assert!(
            !whole.iter().any(|e| matches!(e, Ev::Body(_))),
            "{name}: data of the bad chunk was delivered: {whole:?}"
        );
        for cut in 1..input.len() {
            let split = drive_server(&[&input[..cut], &input[cut..]], Limits::new());
            assert_eq!(whole, split, "{name}: split at {cut} changed the result");
        }
    }
}

/// The fault of the peer, where the slice has a place for every field.
fn fault(error: ParseError) -> HttpRule {
    match error {
        ParseError::Peer(error) => error,
        _ => panic!("a slot for each field"),
    }
}

/// The verdict on a chunked POST with the field lines `te`.
fn transfer_encoding_verdict(te: &str) -> Result<BodyFraming, HttpRule> {
    let input = format!("POST / HTTP/1.1\r\nHost: a\r\n{te}\r\n");
    let mut fields = [FieldSpan::default(); 8];
    match parse_request_head(input.as_bytes(), &Limits::new(), &mut fields).map_err(fault)? {
        Parsed::Complete { head, .. } => Ok(head.view().framing()),
        _ => panic!("incomplete: {input}"),
    }
}

/// Chunked framing has one spelling: a single field that says `chunked`, in
/// any case. Every sequence of up to four of the pieces a value is made of
/// is refused unless it is that.
#[test]
fn test_transfer_encoding_is_accepted_only_as_a_single_chunked() {
    const PIECES: &[&str] = &[
        "chunked", "CHUNKED", "gzip", ",", ";", "x", "=", "\"a,b\"", " ", "\t",
    ];
    let mut accepted = 0;
    let mut values = vec![String::new()];
    for _ in 0..=4 {
        for value in &values {
            let verdict = transfer_encoding_verdict(&format!("Transfer-Encoding: {value}\r\n"));
            if value
                .trim_matches([' ', '\t'])
                .eq_ignore_ascii_case("chunked")
            {
                assert_eq!(verdict, Ok(BodyFraming::Chunked), "{value:?}");
                accepted += 1;
            } else {
                assert!(
                    matches!(
                        verdict,
                        Err(HttpRule::InvalidTransferEncoding
                            | HttpRule::UnsupportedTransferEncoding)
                    ),
                    "{value:?}: {verdict:?}"
                );
            }
        }
        values = values
            .iter()
            .flat_map(|v| PIECES.iter().map(move |p| format!("{v}{p}")))
            .collect();
    }
    assert!(accepted > 50, "{accepted}");
}

/// Empty elements and repeated fields are where a stricter hop and a laxer
/// one part ways (RFC 9110 section 5.6.1.2 would have them ignored), so they
/// are malformed. `501` is for a well-formed chain of codings this server
/// does not have.
#[test]
fn test_transfer_encoding_refusals_have_the_right_error() {
    const TE: &str = "Transfer-Encoding";
    let invalid = Err(HttpRule::InvalidTransferEncoding);
    let unsupported = Err(HttpRule::UnsupportedTransferEncoding);
    for (te, expected) in [
        (format!("{TE}: , chunked\r\n"), invalid),
        (format!("{TE}: chunked,\r\n"), invalid),
        (format!("{TE}: chunked, ,\r\n"), invalid),
        (format!("{TE}:\r\n{TE}: chunked\r\n"), invalid),
        (format!("{TE}: chunked\r\n{TE}:\r\n"), invalid),
        (format!("{TE}: chunked\r\n{TE}: ,\r\n"), invalid),
        (format!("{TE}: gzip,, chunked\r\n"), invalid),
        (format!("{TE}: gzip;level, chunked\r\n"), invalid),
        (format!("{TE}: gzip\r\n"), invalid),
        (format!("{TE}: gzip, chunked\r\n"), unsupported),
        (format!("{TE}: gzip;x=\"a,b\", chunked\r\n"), unsupported),
        (
            format!("{TE}: gzip, chunked\r\nContent-Length: 1\r\n"),
            Err(HttpRule::ConflictingFraming),
        ),
        (
            format!("{TE}: chunked\r\nContent-Length: 1\r\n"),
            Err(HttpRule::ConflictingFraming),
        ),
    ] {
        assert_eq!(transfer_encoding_verdict(&te), expected, "{te:?}");
    }
}
