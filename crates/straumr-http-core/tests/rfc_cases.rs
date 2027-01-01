//! RFC 9112 cases as data: requests and responses that must parse, with
//! what they must parse to, and malformed messages with the exact error
//! each must produce. Every case is run fed whole and fed one byte at a
//! time, and both runs must agree.

#[path = "rfc_cases/request_head.rs"]
mod request_head;
#[path = "rfc_cases/responses.rs"]
mod responses;

use straumr_http_core::{
    HttpRule, LimitKind, Limits, Response, TargetForm,
    h1::{BodyFraming, ClientConn, ClientEvent, Request, ServerConn, ServerEvent, Version},
};
use straumr_test_http1::{Ev, drive_client, drive_server};

struct Accept {
    name: &'static str,
    input: &'static [u8],
    method: &'static str,
    target: &'static str,
    version: Version,
    framing: BodyFraming,
    body: &'static [u8],
    keep_alive: bool,
}

const ACCEPT: &[Accept] = &[
    Accept {
        name: "RFC 9112 3.2.1 origin-form",
        input: b"GET /where?q=now HTTP/1.1\r\nHost: www.example.com\r\n\r\n",
        method: "GET",
        target: "/where?q=now",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "RFC 9112 3.2.2 absolute-form",
        input: b"GET http://www.example.org/pub/WWW/TheProject.html HTTP/1.1\r\nHost: www.example.org\r\n\r\n",
        method: "GET",
        target: "http://www.example.org/pub/WWW/TheProject.html",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "RFC 9112 3.2.3 authority-form",
        input: b"CONNECT www.example.com:80 HTTP/1.1\r\nHost: www.example.com:80\r\n\r\n",
        method: "CONNECT",
        target: "www.example.com:80",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "RFC 9112 3.2.4 asterisk-form",
        input: b"OPTIONS * HTTP/1.1\r\nHost: www.example.org:8001\r\n\r\n",
        method: "OPTIONS",
        target: "*",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "RFC 9112 7.1 chunked with extensions and trailer",
        input: b"POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                 4;name=value\r\nWiki\r\n5;q=\"quoted \\\" text\"\r\npedia\r\n\
                 e\r\n in\r\n\r\nchunks.\r\n0\r\nExpires: never\r\n\r\n",
        method: "POST",
        target: "/upload",
        version: Version::Http11,
        framing: BodyFraming::Chunked,
        body: b"Wikipedia in\r\n\r\nchunks.",
        keep_alive: true,
    },
    Accept {
        name: "Content-Length body",
        input: b"PUT /f HTTP/1.1\r\nHost: a\r\nContent-Length: 11\r\n\r\nhello world",
        method: "PUT",
        target: "/f",
        version: Version::Http11,
        framing: BodyFraming::Length(std::num::NonZeroU64::new(11).unwrap()),
        body: b"hello world",
        keep_alive: true,
    },
    Accept {
        name: "RFC 9112 2.2 leading empty lines ignored",
        input: b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
        method: "GET",
        target: "/",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "HTTP/1.0 needs no Host and closes by default",
        input: b"GET /old HTTP/1.0\r\n\r\n",
        method: "GET",
        target: "/old",
        version: Version::Http10,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: false,
    },
    Accept {
        name: "HTTP/1.0 keep-alive",
        input: b"GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n",
        method: "GET",
        target: "/",
        version: Version::Http10,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "Connection: close",
        input: b"GET / HTTP/1.1\r\nHost: a\r\nConnection: foo, close\r\n\r\n",
        method: "GET",
        target: "/",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: false,
    },
    Accept {
        name: "RFC 9110 2.5 higher minor version processed as 1.1",
        input: b"GET / HTTP/1.7\r\nHost: a\r\n\r\n",
        method: "GET",
        target: "/",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "extension method and empty Host",
        input: b"M-SEARCH /upnp HTTP/1.1\r\nHost:\r\n\r\n",
        method: "M-SEARCH",
        target: "/upnp",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "request transfer coding name is case-insensitive",
        input: b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
        method: "POST",
        target: "/",
        version: Version::Http11,
        framing: BodyFraming::Chunked,
        body: b"x",
        keep_alive: true,
    },
    Accept {
        name: "request transfer coding name is case-insensitive, with surrounding OWS",
        input: b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \t Chunked \r\n\r\n1\r\nx\r\n0\r\n\r\n",
        method: "POST",
        target: "/",
        version: Version::Http11,
        framing: BodyFraming::Chunked,
        body: b"x",
        keep_alive: true,
    },
    Accept {
        name: "Content-Length: 0 means no body",
        input: b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
        method: "POST",
        target: "/",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        name: "OWS around values, tabs, obs-text",
        input: b"GET / HTTP/1.1\r\nHost: \t a \t\r\nX-Text:caf\xc3\xa9 \x80\xff\r\nX-Empty:\r\n\r\n",
        method: "GET",
        target: "/",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        // A one-byte method is a token.
        name: "one-byte extension method",
        input: b"X / HTTP/1.1\r\nHost: a\r\n\r\n",
        method: "X",
        target: "/",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
    Accept {
        // The scheme is the application's decision, not the parser's.
        name: "absolute-form with a non-http scheme",
        input: b"GET ftp://h/ HTTP/1.1\r\nHost: h\r\n\r\n",
        method: "GET",
        target: "ftp://h/",
        version: Version::Http11,
        framing: BodyFraming::None,
        body: b"",
        keep_alive: true,
    },
];

#[test]
fn test_rfc_accept_cases_parse_whole_and_bytewise() {
    for case in ACCEPT {
        let whole = drive_server(&[case.input], Limits::new());
        let bytes: Vec<&[u8]> = case.input.chunks(1).collect();
        let bytewise = drive_server(&bytes, Limits::new());
        assert_eq!(whole, bytewise, "{}: split changed the result", case.name);
        match &whole[0] {
            Ev::Head {
                method,
                target,
                version,
                framing,
                keep_alive,
                ..
            } => {
                assert_eq!(method, case.method, "{}", case.name);
                assert_eq!(target, case.target, "{}", case.name);
                assert_eq!(*version, case.version, "{}", case.name);
                assert_eq!(*framing, case.framing, "{}", case.name);
                assert_eq!(*keep_alive, case.keep_alive, "{}", case.name);
            }
            other => panic!("{}: expected a request, got {other:?}", case.name),
        }
        let body: Vec<u8> = whole
            .iter()
            .filter_map(|e| match e {
                Ev::Body(b) => Some(b.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(body, case.body, "{}", case.name);
        assert!(whole.contains(&Ev::End), "{}: no end", case.name);
    }
}

#[test]
fn test_header_values_are_trimmed_and_kept_as_bytes() {
    let input =
        b"GET / HTTP/1.1\r\nHost: \t a \t\r\nX-Text:caf\xc3\xa9 \x80\xff\r\nX-Empty:\r\n\r\n";
    let events = drive_server(&[input], Limits::new());
    let Ev::Head { headers, .. } = &events[0] else {
        panic!("expected a request");
    };
    assert_eq!(
        headers,
        &[
            ("Host".to_string(), b"a".to_vec()),
            ("X-Text".to_string(), b"caf\xc3\xa9 \x80\xff".to_vec()),
            ("X-Empty".to_string(), Vec::new()),
        ]
    );
}

const REJECT: &[(&str, &[u8], HttpRule)] = &[
    (
        "HTTP/1.1 without Host",
        b"GET / HTTP/1.1\r\n\r\n",
        HttpRule::MissingHost,
    ),
    (
        "two Host fields",
        b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        HttpRule::InvalidHost,
    ),
    (
        "Host with a space",
        b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n",
        HttpRule::InvalidHost,
    ),
    (
        "Host with a path",
        b"GET / HTTP/1.1\r\nHost: a/b\r\n\r\n",
        HttpRule::InvalidHost,
    ),
    (
        "double space before target",
        b"GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "space inside target",
        b"GET /a b HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "trailing space after version",
        b"GET / HTTP/1.1 \r\nHost: a\r\n\r\n",
        HttpRule::InvalidVersion,
    ),
    (
        "tab as separator",
        b"GET\t/ HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidStartLine,
    ),
    (
        "asterisk with an extension method",
        b"M-SEARCH * HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "HTTP/0.9 request line",
        b"GET /\r\n\r\n",
        HttpRule::InvalidStartLine,
    ),
    (
        "HTTP/2.0",
        b"GET / HTTP/2.0\r\nHost: a\r\n\r\n",
        HttpRule::UnsupportedVersion,
    ),
    (
        "lowercase protocol name",
        b"GET / http/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidVersion,
    ),
    (
        "two-digit minor",
        b"GET / HTTP/1.10\r\nHost: a\r\n\r\n",
        HttpRule::InvalidVersion,
    ),
    (
        "non-token method",
        b"G(T / HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidMethod,
    ),
    (
        "asterisk outside OPTIONS",
        b"GET * HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "fragment in target",
        b"GET /a#b HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "bad percent-encoding",
        b"GET /%zz HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "non-ASCII target",
        b"GET /\xc3\xa9 HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "CONNECT with origin-form",
        b"CONNECT / HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "CONNECT without port",
        b"CONNECT example.com HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "CONNECT with an empty port",
        b"CONNECT example.com: HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "CONNECT to port zero",
        b"CONNECT example.com:0 HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "CONNECT to a port above 65535",
        b"CONNECT example.com:65536 HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::InvalidTarget,
    ),
    (
        "RFC 9112 5.2 obs-fold",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n 2\r\n\r\n",
        HttpRule::ObsFold,
    ),
    (
        "whitespace before first field",
        b"GET / HTTP/1.1\r\n Host: a\r\n\r\n",
        HttpRule::ObsFold,
    ),
    (
        "RFC 9112 5.1 space before colon",
        b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
        HttpRule::WhitespaceBeforeColon,
    ),
    (
        "tab before colon",
        b"GET / HTTP/1.1\r\nHost\t: a\r\n\r\n",
        HttpRule::WhitespaceBeforeColon,
    ),
    (
        "space inside field name",
        b"GET / HTTP/1.1\r\nHo st: a\r\n\r\n",
        HttpRule::InvalidHeaderName,
    ),
    (
        "field line without colon",
        b"GET / HTTP/1.1\r\nHost a\r\n\r\n",
        HttpRule::InvalidHeaderName,
    ),
    (
        "empty field name",
        b"GET / HTTP/1.1\r\n: a\r\nHost: a\r\n\r\n",
        HttpRule::InvalidHeaderName,
    ),
    (
        "obs-text in field name",
        b"GET / HTTP/1.1\r\nH\xe9: a\r\nHost: a\r\n\r\n",
        HttpRule::InvalidHeaderName,
    ),
    (
        "NUL in field value",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x00b\r\n\r\n",
        HttpRule::InvalidHeaderValue,
    ),
    (
        "DEL in field value",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x7fb\r\n\r\n",
        HttpRule::InvalidHeaderValue,
    ),
    (
        "vertical tab in field value",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: \x0ba\r\n\r\n",
        HttpRule::InvalidHeaderValue,
    ),
    (
        "bare LF ends the request line",
        b"GET / HTTP/1.1\nHost: a\r\n\r\n",
        HttpRule::BareLf,
    ),
    (
        "bare LF ends a field",
        b"GET / HTTP/1.1\r\nHost: a\n\r\n",
        HttpRule::BareLf,
    ),
    (
        "bare LF ends the head",
        b"GET / HTTP/1.1\r\nHost: a\r\n\n",
        HttpRule::BareLf,
    ),
    (
        "bare CR in a field value",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r2\r\n\r\n",
        HttpRule::BareCr,
    ),
    (
        "bare CR in the request line",
        b"GET /\rx HTTP/1.1\r\nHost: a\r\n\r\n",
        HttpRule::BareCr,
    ),
    (
        "negative Content-Length",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
        HttpRule::InvalidContentLength,
    ),
    (
        "signed Content-Length",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\n",
        HttpRule::InvalidContentLength,
    ),
    (
        "Content-Length list",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1, 1\r\n\r\nx",
        HttpRule::InvalidContentLength,
    ),
    (
        "Content-Length with inner space",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1 1\r\n\r\n",
        HttpRule::InvalidContentLength,
    ),
    (
        "empty Content-Length",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\n",
        HttpRule::InvalidContentLength,
    ),
    (
        "Content-Length overflow",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551616\r\n\r\n",
        HttpRule::InvalidContentLength,
    ),
    (
        "duplicate Content-Length",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
        HttpRule::DuplicateContentLength,
    ),
    (
        "Content-Length and Transfer-Encoding",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        HttpRule::ConflictingFraming,
    ),
    (
        "empty elements in request Transfer-Encoding",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: , Chunked ,\r\n\r\n1\r\nx\r\n0\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "chunked not final",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "only gzip",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "chunked twice",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "chunked with parameters",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked;q=1\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "empty Transfer-Encoding",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:\r\n\r\n",
        HttpRule::InvalidTransferEncoding,
    ),
    (
        "gzip then chunked",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        HttpRule::UnsupportedTransferEncoding,
    ),
    (
        "RFC 9112 6.1 TE in HTTP/1.0",
        b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        HttpRule::TransferEncodingInHttp10,
    ),
    (
        "chunk size with 0x prefix",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\n",
        HttpRule::InvalidChunkSize,
    ),
    (
        "chunk size with leading space",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\n",
        HttpRule::InvalidChunkSize,
    ),
    (
        "empty chunk size",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\r\n",
        HttpRule::InvalidChunkSize,
    ),
    (
        "chunk size overflow",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n",
        HttpRule::OverLimit(straumr_http_core::OverLimit::CHUNK_DIGITS),
    ),
    (
        "chunk size with trailing space",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5 \r\n",
        HttpRule::InvalidChunkExtension,
    ),
    (
        "chunk extension without name",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;\r\n",
        HttpRule::InvalidChunkExtension,
    ),
    (
        "chunk data without CRLF",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n",
        HttpRule::InvalidChunkTerminator,
    ),
    (
        "chunk data ended by LF",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\n0\r\n\r\n",
        HttpRule::InvalidChunkTerminator,
    ),
    (
        "chunk-size line ended by LF",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\nab\r\n",
        HttpRule::BareLf,
    ),
    (
        "obs-fold in trailer",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nT: 1\r\n 2\r\n\r\n",
        HttpRule::ObsFold,
    ),
    (
        "Content-Length over the body limit",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n",
        Limits::new().max_body().exceeded(),
    ),
    (
        "chunk over the body limit",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n100001\r\n",
        Limits::new().max_body().exceeded(),
    ),
    (
        "body cut short",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nshort",
        HttpRule::UnexpectedEof,
    ),
    (
        "head cut short",
        b"GET / HTTP/1.1\r\nHost: a\r\n",
        HttpRule::UnexpectedEof,
    ),
    (
        // Prior-knowledge HTTP/2 to an HTTP/1.1-only listener,
        // recognised before version parsing from 0.5 (505 either way).
        "HTTP/2 connection preface",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        HttpRule::Http2Preface,
    ),
    (
        // The preface's first 18 bytes alone are an HTTP/1.1-shaped head
        // with version 2.0; without the rest it is that, not the preface.
        "HTTP/2.0 request line without the rest of the preface",
        b"PRI * HTTP/2.0\r\n\r\n",
        HttpRule::UnsupportedVersion,
    ),
];

#[test]
fn test_rfc_reject_cases_produce_exact_errors() {
    for (name, input, expected) in REJECT {
        let whole = drive_server(&[input], Limits::new());
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        let bytewise = drive_server(&bytes, Limits::new());
        assert_eq!(whole, bytewise, "{name}: split changed the result");
        assert_eq!(whole.last(), Some(&Ev::Err(*expected)), "{name}: {whole:?}");
        assert!(
            (400..600).contains(&straumr_http_core::RefusalStatus::for_request(*expected).as_u16()),
            "{name}"
        );
    }
}

#[test]
fn test_limit_cases_at_the_boundary() {
    // 100 fields pass, 101 do not (Host counts).
    let mut ok = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
    for i in 0..99 {
        ok.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
    }
    let mut too_many = ok.clone();
    ok.extend_from_slice(b"\r\n");
    too_many.extend_from_slice(b"X-Last: v\r\n\r\n");
    assert!(matches!(
        drive_server(&[&ok], Limits::new())[0],
        Ev::Head { .. }
    ));
    assert_eq!(
        straumr_test_http1::server_error(&too_many).and_then(HttpRule::limit),
        Some(LimitKind::Headers)
    );

    // A request line of exactly 8 KiB passes; one byte more does not.
    let fit = 8192 - "GET  HTTP/1.1\r\n".len();
    let line = |n: usize| {
        let mut v = b"GET /".to_vec();
        v.extend(std::iter::repeat_n(b'a', n - 1));
        v.extend_from_slice(b" HTTP/1.1\r\nHost: a\r\n\r\n");
        v
    };
    assert!(matches!(
        drive_server(&[&line(fit)], Limits::new())[0],
        Ev::Head { .. }
    ));
    assert_eq!(
        straumr_test_http1::server_error(&line(fit + 1)).and_then(HttpRule::limit),
        Some(LimitKind::StartLine)
    );

    // A header section of exactly 16 KiB (fields plus the final CRLF) passes.
    let section = |n: usize| {
        let mut v = b"GET / HTTP/1.1\r\n".to_vec();
        let fixed = "Host: a\r\nX: \r\n\r\n".len();
        v.extend_from_slice(b"Host: a\r\nX: ");
        v.extend(std::iter::repeat_n(b'v', n - fixed));
        v.extend_from_slice(b"\r\n\r\n");
        v
    };
    // The one long line is allowed by a raised field-line budget, so only
    // the section budget is under test here.
    let long_lines = Limits::new().try_with_max_field_line(16 * 1024).unwrap();
    assert!(matches!(
        drive_server(&[&section(16 * 1024)], long_lines)[0],
        Ev::Head { .. }
    ));
    let over = drive_server(&[&section(16 * 1024 + 1)], long_lines);
    assert_eq!(over.last().and_then(Ev::over), Some(LimitKind::HeaderBytes));
    // With the default 8 KiB field-line budget the same line is refused as a
    // line, before the section budget is reached.
    assert_eq!(
        straumr_test_http1::server_error(&section(16 * 1024)).and_then(HttpRule::limit),
        Some(LimitKind::FieldLine)
    );

    // Body: exactly the limit passes.
    let limits = Limits::new().with_max_body(straumr_http_core::BodyLimit(5));
    let at = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n12345";
    assert!(drive_server(&[at], limits).contains(&Ev::Body(b"12345".to_vec())));
    let over = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\n123456";
    assert_eq!(
        drive_server(&[over], limits).last().and_then(Ev::over),
        Some(LimitKind::Body)
    );
}

#[test]
fn test_ten_thousand_one_byte_chunks_decode_correctly() {
    let mut input = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let mut expected = Vec::new();
    for i in 0..10_000u32 {
        let b = b'a' + (i % 26) as u8;
        input.extend_from_slice(b"1\r\n");
        input.push(b);
        input.extend_from_slice(b"\r\n");
        expected.push(b);
    }
    input.extend_from_slice(b"0\r\n\r\n");
    let whole = drive_server(&[&input], Limits::new());
    assert!(whole.contains(&Ev::Body(expected)), "body differs");
    assert!(whole.contains(&Ev::End));
    // Odd-sized reads split chunk lines everywhere.
    let pieces: Vec<&[u8]> = input.chunks(7).collect();
    assert_eq!(drive_server(&pieces, Limits::new()), whole);
}
