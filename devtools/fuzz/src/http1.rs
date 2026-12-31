//! HTTP/1.1 targets: the field grammar, with and without line folds, and a
//! whole server connection against the independent reference parser that the
//! tests of straumr-http-core have too, and both connections against themselves under
//! other splits of the same input.

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_http_core::{
    BodyLimit, ChunkStep, ChunkedDecoder, HttpRule, Limits, OverLimit, ParseError, Request,
};
use straumr_test_http1::{
    Ev, Opts, drive_client_opts, drive_server_opts, observe_server, reference_input, sections,
    split,
};
use straumr_test_support::http1::{
    Section, Seen, Stop, chunk_size, field_section, reference, unfold,
};

/// One field section, everywhere one can be.
fn everywhere(data: &[u8], marks: &mut Marks) {
    let data = reference_input(data);
    sections::check(data);
    complete(data, marks);
}

/// The check holds every reader to what the reference finds.
fn complete(section: &[u8], marks: &mut Marks) {
    if let Section::Complete { fields, .. } = field_section(section)
        && !fields.is_empty()
    {
        marks.reached("section");
    }
}

/// One field section, everywhere a client that undoes folds reads one.
fn obs_fold(data: &[u8], marks: &mut Marks) {
    let data = reference_input(data);
    sections::check_folded(data);
    let unfolded = unfold(data);
    if unfolded != data {
        complete(&unfolded, marks);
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
        let (setup, input) = reference_input(data).split_first_chunk::<14>()?;
        let [
            flags,
            line,
            head,
            count,
            field,
            trailer,
            trailers,
            body,
            _,
            total,
            cuts @ ..,
        ] = setup.map(usize::from);
        let limits = if flags & 1 == 0 {
            Limits::new()
        } else {
            Limits::new()
                .try_with_max_start_line(16 + line)
                .and_then(|l| l.try_with_max_header_bytes(2 + head))
                .and_then(|l| l.try_with_max_headers(count % 8))
                .and_then(|l| l.try_with_max_field_line(4 + field))
                .and_then(|l| l.try_with_max_trailer_bytes(2 + trailer))
                .and_then(|l| l.try_with_max_trailer_fields(trailers % 8))
                .and_then(|l| l.try_with_max_head_bytes(24 + total))
                .expect("budgets in range")
                .with_max_body(BodyLimit(body as u64))
                .with_max_interim(u16::from(setup[8]) % 8)
        };
        Some(Self {
            limits,
            opts: Opts {
                report_trailers: flags & 2 != 0,
                report_informational: flags & 4 != 0,
                unfold: flags & 32 != 0,
            },
            request: setup[0] >> 3,
            cuts: cuts.to_vec(),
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
        name: "obs_fold",
        run: obs_fold,
        words: WORDS,
        seeds: || {
            let folded = b"X-A: 1\r\n 2\r\nContent-Length:\r\n\t3\r\nX-B: a \r\n \r\n\tb\r\n\r\n";
            vec![Seed::new("folds", folded, &["section"])]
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
            let wire = b"\x03\x40\x40\x05\x20\x20\x05\x20\x02\x60\x10\x20\x30\x40POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nT: v\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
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
            let wire = b"\x07\x40\x40\x05\x20\x20\x05\x20\x02\x60\x10\x20\x30\x40HTTP/1.1 103 E\r\nX: 1\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nT: v\r\n\r\n";
            let all = &["interim", "response", "body", "trailers"];
            vec![Seed::new("two heads", wire, all)]
        },
        mutate: None,
    },
];
