//! HTTP/1.1 targets: the field grammar, and a
//! whole server connection against the independent reference parser that the
//! tests of straumr-http-core have too, and both connections against themselves under
//! other splits of the same input.

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_http_core::{
    BodyLimit, HttpRule, Limits, OverLimit,
    h1::{ChunkStep, ChunkedDecoder, ParseError, Request},
};
use straumr_test_http1::{
    Ev, Opts, drive_client_opts, drive_server_opts, observe_server, reference_input, sections,
    split,
};
use straumr_test_support::http1::{Section, Seen, Stop, chunk_size, field_section, reference};

/// One field section, everywhere one can be.
fn everywhere(data: &[u8], marks: &mut Marks) {
    let data = reference_input(data);
    sections::check(data);
    // The check holds every reader to what the reference finds.
    if let Section::Complete { fields, .. } = field_section(data)
        && !fields.is_empty()
    {
        marks.reached("section");
    }
}

/// Every request of a connection: accepted or not, its fields, body and
/// trailers, where it ends, and what follows it.
fn reference_diff(data: &[u8], marks: &mut Marks) {
    let data = reference_input(data);
    let seen = observe_server(data);
    assert_eq!(seen, reference(data));
    for seen in seen {
        match seen {
            Seen::Head { .. } => marks.reached("request"),
            Seen::Body(_) => marks.reached("body"),
            Seen::Trailers(_) => marks.reached("trailers"),
            Seen::Stop(Stop::Upgraded(_)) => marks.reached("upgrade"),
            Seen::End(_) | Seen::Stop(_) => {}
        }
    }
}

/// A chunk-size line, whole and one byte at a time. The size is read back
/// from the decoder, so every 64-bit size is checked without its data.
fn chunk_line(data: &[u8], marks: &mut Marks) {
    let line = reference_input(data)
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or(&[]);
    let wire = [line, b"\r\n"].concat();
    let limits = Limits::new().with_max_body(BodyLimit(u64::MAX));
    let mut pieces = ChunkedDecoder::new(&limits);
    for end in 0..wire.len() {
        assert_eq!(
            pieces.decode(&wire[..end], false),
            Ok(ChunkStep::NeedMore { consumed: 0 }),
            "{end} bytes"
        );
    }
    let mut whole = ChunkedDecoder::new(&limits);
    let answer = whole.decode(&wire, false);
    assert_eq!(pieces.decode(&wire, false), answer, "bytewise");
    for mut decoder in [whole, pieces] {
        let step = answer;
        let Some(size) = chunk_size(line) else {
            let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
            if digits > 16 {
                assert_eq!(
                    step,
                    Err(HttpRule::OverLimit(OverLimit::CHUNK_DIGITS).into())
                );
                continue;
            }
            assert!(matches!(
                step,
                Err(ParseError::Peer(
                    HttpRule::InvalidChunkSize | HttpRule::InvalidChunkExtension
                ))
            ));
            continue;
        };
        let consumed = wire.len();
        assert_eq!(step, Ok(ChunkStep::NeedMore { consumed }));
        assert_eq!(decoder.remaining_chunk_data(), size);
        marks.reached("size");
        if size == 0 {
            assert_eq!(
                decoder.decode(b"\r\n", false),
                Ok(ChunkStep::Done { consumed: 2 })
            );
        }
    }
    if line.last() != Some(&b'\r') {
        let wire = [line, b"\n"].concat();
        assert_eq!(
            ChunkedDecoder::new(&limits).decode(&wire, false),
            Err(HttpRule::BareLf.into())
        );
    }
}

const LIMITED: u8 = 1;
const TRAILERS: u8 = 2;
const INFORMATIONAL: u8 = 4;
prefix!(Split {
    flags,
    line,
    head,
    count,
    field,
    trailer,
    trailers,
    body,
    interim,
    total,
    a,
    b,
    c,
    d
});

fn split_seed(informational: bool, wire: &[u8]) -> Vec<u8> {
    Split {
        flags: LIMITED | TRAILERS | if informational { INFORMATIONAL } else { 0 },
        line: 64,
        head: 64,
        count: 5,
        field: 32,
        trailer: 32,
        trailers: 5,
        body: 32,
        interim: 2,
        total: 96,
        a: 16,
        b: 32,
        c: 48,
        d: 64,
    }
    .with(wire)
}

#[test]
fn split_layout() {
    let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let (header, rest) = Split::read(&bytes).unwrap();
    assert_eq!(
        header,
        Split {
            flags: 1,
            line: 2,
            head: 3,
            count: 4,
            field: 5,
            trailer: 6,
            trailers: 7,
            body: 8,
            interim: 9,
            total: 10,
            a: 11,
            b: 12,
            c: 13,
            d: 14
        }
    );
    assert_eq!(header.with(rest), bytes);
    assert!(Setup::new(&bytes[..13]).is_none());
    assert_eq!(
        split_seed(true, &[]),
        [7, 64, 64, 5, 32, 32, 5, 32, 2, 96, 16, 32, 48, 64]
    );
}

/// How a split target runs its input, from the input's first bytes: small
/// budgets or the defaults, what is reported, which request, where to cut.
struct Setup<'a> {
    limits: Limits,
    opts: Opts,
    request: u8,
    cuts: Vec<usize>,
    input: &'a [u8],
}

impl<'a> Setup<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        let (h, input) = Split::read(reference_input(data))?;
        let flags = h.flags;
        let limits = if flags & LIMITED == 0 {
            Limits::new()
        } else {
            Limits::new()
                .try_with_max_start_line(straumr_http_core::ByteCount(16 + usize::from(h.line)))
                .and_then(|l| {
                    l.try_with_max_header_bytes(straumr_http_core::ByteCount(
                        2 + usize::from(h.head),
                    ))
                })
                .and_then(|l| {
                    l.try_with_max_headers(straumr_http_core::FieldCount(usize::from(h.count) % 8))
                })
                .and_then(|l| {
                    l.try_with_max_field_line(straumr_http_core::ByteCount(
                        4 + usize::from(h.field),
                    ))
                })
                .and_then(|l| {
                    l.try_with_max_trailer_bytes(straumr_http_core::ByteCount(
                        2 + usize::from(h.trailer),
                    ))
                })
                .and_then(|l| {
                    l.try_with_max_trailer_fields(straumr_http_core::FieldCount(
                        usize::from(h.trailers) % 8,
                    ))
                })
                .and_then(|l| {
                    l.try_with_max_head_bytes(straumr_http_core::ByteCount(
                        24 + usize::from(h.total),
                    ))
                })
                .expect("budgets in range")
                .with_max_body(BodyLimit(u64::from(h.body)))
                .with_max_interim(straumr_http_core::InterimCount(u16::from(h.interim) % 8))
        };
        Some(Self {
            limits,
            opts: Opts {
                report_trailers: flags & TRAILERS != 0,
                report_informational: flags & INFORMATIONAL != 0,
            },
            request: flags >> 3,
            cuts: [h.a, h.b, h.c, h.d].map(usize::from).to_vec(),
            input,
        })
    }

    /// The input whole, cut, and one byte at a time must give one record.
    fn check(&self, run: impl Fn(&[&[u8]]) -> Vec<Ev>) -> Vec<Ev> {
        let whole = run(&[self.input]);
        assert_eq!(run(&split(self.input, &self.cuts)), whole, "cut");
        let bytes: Vec<&[u8]> = self.input.chunks(1).collect();
        assert_eq!(run(&bytes), whole, "bytewise");
        whole
    }
}

/// What both sides of a connection can report.
fn reported(events: &[Ev], marks: &mut Marks) {
    for event in events {
        match event {
            Ev::Head { .. } => marks.reached("request"),
            Ev::Status { .. } => marks.reached("response"),
            Ev::Body(_) => marks.reached("body"),
            Ev::Trailers(_) => marks.reached("trailers"),
            Ev::Informational { .. } => marks.reached("interim"),
            Ev::Continue | Ev::End | Ev::Upgraded(_) | Ev::Closed | Ev::Err(_) => {}
        }
    }
}

fn server_split(data: &[u8], marks: &mut Marks) {
    if let Some(s) = Setup::new(data) {
        let events = s.check(|pieces| drive_server_opts(pieces, s.limits, s.opts));
        reported(&events, marks);
    }
}

fn client_split(data: &[u8], marks: &mut Marks) {
    if let Some(s) = Setup::new(data) {
        let request = match s.request % 4 {
            0 => Request::get("/"),
            1 => Request::head("/"),
            2 => Request::put("/").content_length(4).expect_continue(),
            _ => Request::new(straumr_http_core::Method::CONNECT, "a:443"),
        }
        .header("host", "a");
        let events = s.check(|pieces| drive_client_opts(&request, pieces, s.limits, s.opts));
        reported(&events, marks);
    }
}

const WORDS: &[&[u8]] = &[
    b"GET / HTTP/1.1\r\nHost: a\r\n",
    b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"CONNECT a:443 HTTP/1.1\r\n",
    b"HTTP/1.1 200 OK\r\n",
    b"HTTP/1.1 100 Continue\r\n\r\n",
    b"HTTP/1.1 103 Early Hints\r\n",
    b"HTTP/1.1 101 S\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
    b"HTTP/1.0",
    b"Content-Length: 3\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Connection: close\r\n",
    b"Connection: upgrade\r\nUpgrade: x\r\n",
    b"Host: ",
    b"X-A: b\r\n",
    b"X:\r\n",
    b"\r\n\r\n",
    b"\r\n",
    b"\r",
    b"\n",
    b"\t",
    b" ",
    b":",
    b"\r\n ",
    b"\r\n\t",
    b"Connection: \"a,",
    b"Upgrade: h2c, y/2\r\n",
    b"keep-alive",
    b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"\xc3\xa9",
    b"3\r\nabc\r\n",
    b"0\r\n",
    b"0\r\n\r\n",
    b";a=\"b\\\"\"",
    b"ffffffffffffffff",
    b"0000000000000000",
];

pub const TARGETS: &[Target] = &[
    Target {
        name: "field_section",
        run: everywhere,
        words: WORDS,
        seeds: || {
            let fields = b"X-A: 1\r\nX-B: \t two words \r\nObs: \xc3\xa9\r\n\r\n";
            vec![Seed::new("fields", fields, &["section"])]
        },
        mutate: None,
    },
    Target {
        name: "reference_diff",
        run: reference_diff,
        words: WORDS,
        seeds: || {
            let wire = b"POST /up HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4;x=\"y\"\r\nWiki\r\n0\r\nT: v\r\n\r\n\r\nGET /u HTTP/1.1\r\nHost: a\r\nConnection: x, upgrade\r\nUpgrade: y/2\r\n\r\n";
            let all = &["request", "body", "trailers", "upgrade"];
            vec![Seed::new("two requests", wire, all)]
        },
        mutate: None,
    },
    Target {
        name: "chunk_line",
        run: chunk_line,
        words: WORDS,
        seeds: || {
            let line = b"1aF;name=\"va lue\";x";
            vec![Seed::new("extensions", line, &["size"])]
        },
        mutate: None,
    },
    Target {
        name: "http1_server",
        run: server_split,
        words: WORDS,
        seeds: || {
            let wire = split_seed(false,b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nT: v\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n");
            let all = &["request", "body", "trailers"];
            vec![Seed::new("two requests", wire, all)]
        },
        mutate: None,
    },
    Target {
        name: "http1_client",
        run: client_split,
        words: WORDS,
        seeds: || {
            let wire = split_seed(true,b"HTTP/1.1 103 E\r\nX: 1\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nT: v\r\n\r\n");
            let all = &["interim", "response", "body", "trailers"];
            vec![Seed::new("two heads", wire, all)]
        },
        mutate: None,
    },
];
