//! One arbitrary field section, read by every parser in every place a field
//! section can be, against the reference reading of it
//! ([`super::reference::field_section`]). Used by the property test in
//! `tests/prop_reference.rs` and the `field_section` fuzz target.
//!
//! The parsers scan a head before they interpret it. A section the reference
//! refuses must be refused with the same error, and one it finds incomplete
//! must leave the parser waiting; the upgrade scanner alone may answer
//! sooner, at a bare CR's next byte. A section the reference accepts must be
//! accepted with the same fields and length, unless what its fields say is
//! wrong for the head around it: which those are is worked out here too, so
//! neither a wrong refusal nor a wrong accept passes.
//!
//! [`check_folded`] does the same for a client that undoes obsolete line folds,
//! against the reference reading of the unfolded section. Used by the same
//! property tests and the `obs_fold` fuzz target.

use straumr_http_core::{
    BodyFraming, BodyLimit, ChunkStep, ChunkedDecoder, FieldSpan, Limits, Method, ParseError,
    Parsed, PeerError, RawHead, Request, ServerConn, ServerEvent, UpgradeHeadScan,
    parse_request_head, parse_response_head,
};

use super::reference::{
    FieldRanges, Framing, NameValue, ResponseVerdict, Section, Then, field_section, framing,
    is_dropped_trailer, name_values, response_verdict, unfold,
};
use super::{Ev, Opts, drive_client_heads, drive_client_opts, drive_server_opts};

const REPORT: Opts = Opts {
    report_trailers: true,
    report_informational: true,
    unfold: false,
};

/// The fields' ranges in the message and the head's length, or `None` for an
/// incomplete head.
type Read = Result<Option<(Vec<FieldRanges>, usize)>, PeerError>;

fn ranges(raw: &RawHead<'_>) -> Vec<FieldRanges> {
    raw.fields()
        .iter()
        .map(|f| {
            (
                f.name.start as usize..f.name.end as usize,
                f.value.start as usize..f.value.end as usize,
            )
        })
        .collect()
}

/// What a head parser must make of `prefix` followed by the section, where
/// `injected` fields are in the prefix.
fn expected(section: &Section, prefix: usize, injected: &[FieldRanges]) -> Read {
    match section {
        Section::Complete { fields, len } => {
            let moved = fields.iter().map(|(n, v)| {
                (
                    prefix + n.start..prefix + n.end,
                    prefix + v.start..prefix + v.end,
                )
            });
            Ok(Some((
                injected.iter().cloned().chain(moved).collect(),
                prefix + len,
            )))
        }
        Section::Refused { error, .. } => Err(*error),
        Section::Incomplete { .. } => Ok(None),
    }
}

fn has(fields: &[NameValue], name: &[u8]) -> bool {
    fields.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
}

/// Whether a request that already has its `Host` may have these fields.
fn request_may_say(fields: &[NameValue]) -> bool {
    !has(fields, b"host") && framing(fields).is_some()
}

/// Whether an interim response may: it has no body, so no coding, and a
/// length is ignored but must be one.
fn interim_may_say(fields: &[NameValue]) -> bool {
    matches!(framing(fields), Some(Framing::Length(_)))
}

/// The errors about what framing fields say, not how they are written. (No
/// length is over the body budget here.)
fn is_framing(error: PeerError) -> bool {
    matches!(
        error,
        PeerError::DuplicateContentLength
            | PeerError::InvalidContentLength
            | PeerError::ConflictingFraming
            | PeerError::InvalidTransferEncoding
            | PeerError::UnsupportedTransferEncoding
    )
}

/// Budgets no input of `len` bytes reaches.
fn roomy(len: usize) -> Limits {
    let bytes = len + 1024;
    Limits::new()
        .try_with_max_head_bytes(bytes)
        .and_then(|l| l.try_with_max_start_line(bytes))
        .and_then(|l| l.try_with_max_header_bytes(bytes))
        .and_then(|l| l.try_with_max_field_line(bytes))
        .and_then(|l| l.try_with_max_trailer_bytes(bytes))
        .and_then(|l| l.try_with_max_interim_bytes(bytes))
        .and_then(|l| l.try_with_max_headers(bytes))
        .and_then(|l| l.try_with_max_trailer_fields(bytes))
        .expect("budgets in range")
        .with_max_body(BodyLimit(u64::MAX))
}

/// The fault of the peer, where the slice has a place for every field.
fn fault(error: ParseError) -> PeerError {
    match error {
        ParseError::Peer(error) => error,
        _ => panic!("a slot for each field"),
    }
}

/// The longest section the budgets here have room for.
pub const MAX_SECTION: usize = 32 * 1024;

/// Checks every reading of `data`, at most [`MAX_SECTION`] bytes, as a field
/// section.
pub fn check(data: &[u8]) {
    let section = field_section(data);
    let said = match &section {
        Section::Complete { fields, .. } => name_values(data, fields),
        _ => Vec::new(),
    };
    let limits = roomy(data.len());
    check_heads(data, &section, &said, &limits);
    check_decoder_trailers(data, &section, &limits);
    check_connections(data, &section, &said, limits);
}

fn check_heads(data: &[u8], section: &Section, said: &[NameValue], limits: &Limits) {
    let mut slots = vec![FieldSpan::default(); data.len() / 4 + 2];

    // A 2xx to CONNECT ignores the framing fields, and nothing else in a
    // response is refused for what it says.
    const TUNNEL: &[u8] = b"HTTP/1.1 200 OK\r\n";
    let wire = [TUNNEL, data].concat();
    let right = expected(section, TUNNEL.len(), &[]);
    let read = parse_response_head(&wire, limits, Method::CONNECT, &mut slots)
        .map_err(fault)
        .map(|p| match p {
            Parsed::Complete { head, len } => Some((ranges(&head.view().raw()), len)),
            _ => None,
        });
    assert_eq!(read, right, "response");
    check_upgrade("response", data, section, &right, |state, end| {
        state
            .response(&wire[..TUNNEL.len() + end], wire.len() + 1, Method::CONNECT)
            .map(|p| match p {
                Parsed::Complete { head, len } => Some((ranges(&head.view().raw()), len)),
                _ => None,
            })
    });

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n";
    let wire = [REQUEST, data].concat();
    let mut right = expected(section, REQUEST.len(), &[(16..20, 22..23)]);
    let read = parse_request_head(&wire, limits, &mut slots)
        .map_err(fault)
        .map(|p| match p {
            Parsed::Complete { head, len } => Some((ranges(&head.view().raw()), len)),
            _ => None,
        });
    if !request_may_say(said) && right.is_ok() {
        let Err(error) = read else {
            panic!("request accepted: {read:?}");
        };
        assert!(
            is_framing(error) || (error == PeerError::InvalidHost && has(said, b"host")),
            "request: {error:?}"
        );
        right = Err(error);
    }
    assert_eq!(read, right, "request");
    check_upgrade("request", data, section, &right, |state, end| {
        state
            .request(&wire[..REQUEST.len() + end], wire.len() + 1)
            .map(|p| match p {
                Parsed::Complete { head, len } => Some((ranges(&head.view().raw()), len)),
                _ => None,
            })
    });
}

/// How many bytes of the section show a bare CR in the line that is refused
/// or incomplete: the upgrade scanner refuses it there, before the line ends.
fn early_bare_cr(data: &[u8], section: &Section) -> Option<usize> {
    let (Section::Refused { line, .. } | Section::Incomplete { line }) = section else {
        return None;
    };
    data[*line..]
        .split(|&b| b == b'\n')
        .next()
        .and_then(|l| l.windows(2).position(|w| w[0] == b'\r'))
        .map(|at| line + at + 2)
}

/// The upgrade scanner on the first `end` bytes of the section, for each
/// `end`. Given all of it, it answers `right`, or refuses a bare CR in a line
/// still incomplete. One byte at a time it waits, and then answers at exactly
/// one byte: a bare CR's next byte, or the end of the line that decides.
fn check_upgrade(
    what: &str,
    data: &[u8],
    section: &Section,
    right: &Read,
    read: impl Fn(&mut UpgradeHeadScan, usize) -> Read,
) {
    let early = early_bare_cr(data, section);
    let whole = match section {
        Section::Incomplete { .. } if early.is_some() => &Err(PeerError::BareCr),
        _ => right,
    };
    let got = read(&mut UpgradeHeadScan::default(), data.len());
    assert_eq!(&got, whole, "upgrade {what}");

    let (at, answer) = match (early, section) {
        (Some(at), _) => (at, &Err(PeerError::BareCr)),
        (None, Section::Complete { len, .. }) => (*len, right),
        (None, Section::Refused { line, .. }) => {
            let lf = data[*line..].iter().position(|&b| b == b'\n');
            (line + lf.expect("a refused line ends") + 1, right)
        }
        (None, Section::Incomplete { .. }) => (data.len() + 1, right),
    };
    let mut state = UpgradeHeadScan::default();
    for end in 0..=data.len().min(at) {
        let got = read(&mut state, end);
        let wanted = if end < at { &Ok(None) } else { answer };
        assert_eq!(&got, wanted, "upgrade {what}, {end} bytes");
    }
}

/// The standalone decoder locates the section, hidden fields included.
fn check_decoder_trailers(data: &[u8], section: &Section, limits: &Limits) {
    let wire = [b"0\r\n", data].concat();
    let expected = match section {
        Section::Complete { fields, len } if fields.is_empty() => {
            Ok(ChunkStep::Done { consumed: 3 + len })
        }
        Section::Complete { len, .. } => Ok(ChunkStep::Trailers { skip: 3, len: *len }),
        Section::Refused { error, .. } => Err(*error),
        Section::Incomplete { .. } => Ok(ChunkStep::NeedMore { consumed: 3 }),
    };
    assert_eq!(
        ChunkedDecoder::new(limits).decode(&wire, false),
        expected,
        "decoder"
    );
}

/// What a connection must make of a section on the wire.
struct Reading<'a> {
    /// The section, without what follows it if it is accepted.
    wire: &'a [u8],
    /// Why the connection stops in it, or `None` if it is accepted.
    error: Option<PeerError>,
    /// The fields as [`Ev`] shows them.
    fields: Vec<(String, Vec<u8>)>,
    said: &'a [NameValue],
}

impl<'a> Reading<'a> {
    /// `data` where the reference reads it, as long, as `section`.
    fn new(data: &'a [u8], section: &Section, said: &'a [NameValue]) -> Self {
        let (wire, error) = match section {
            Section::Complete { len, .. } => (&data[..*len], None),
            Section::Refused { error, .. } => (data, Some(*error)),
            Section::Incomplete { .. } => (data, Some(PeerError::UnexpectedEof)),
        };
        let fields = said
            .iter()
            .map(|(n, v)| (String::from_utf8(n.clone()).expect("a token"), v.clone()))
            .collect();
        Self {
            wire,
            error,
            fields,
            said,
        }
    }

    /// The events after the message's head, when the section is its trailers.
    fn trailer_events(&self) -> Vec<Ev> {
        if let Some(error) = self.error {
            return vec![Ev::Err(error)];
        }
        let mut shown = self.fields.clone();
        shown.retain(|(name, _)| !is_dropped_trailer(name.as_bytes()));
        let trailers = (!shown.is_empty()).then_some(Ev::Trailers(shown));
        trailers.into_iter().chain([Ev::End]).collect()
    }
}

/// Trailers in both directions and interim heads, through the connections.
/// What follows an accepted section arrives in the same read, so a connection
/// that stops a byte short or takes one too many misreads it.
fn check_connections(data: &[u8], section: &Section, said: &[NameValue], limits: Limits) {
    let reading = Reading::new(data, section, said);
    let (data, error) = (reading.wire, reading.error);
    let after_head = reading.trailer_events();

    const REQUEST: &[u8] = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    const NEXT: &[u8] = b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n";
    let next = if error.is_none() { NEXT } else { b"" };
    let events = drive_server_opts(&[&[REQUEST, data, next].concat()], limits, REPORT);
    let (seen, rest) = events[1..].split_at(after_head.len().min(events.len() - 1));
    assert_eq!(seen, after_head, "request trailers: {events:?}");
    if error.is_none() {
        assert!(
            matches!(rest, [Ev::Head { method, target, .. }, Ev::End, Ev::Closed]
                if method == "GET" && target == "/next"),
            "after the request trailers: {events:?}"
        );
        // Leading empty lines are skipped, so look at the bytes too.
        let mut conn = ServerConn::with_limits(limits);
        let wire = [REQUEST, data, next].concat();
        assert_eq!(conn.feed(&wire), wire.len());
        while !matches!(conn.poll(), Ok(ServerEvent::RequestEnd)) {}
        assert_eq!(conn.remaining_input(), next, "after the request trailers");
    }

    check_response_trailers(&reading, limits, REPORT);
    let last = (&b"HTTP/1.1 204 N\r\n\r\n"[..], &[][..]);
    check_interim(&reading, last, limits, REPORT);
}

/// The input whole and one byte at a time.
fn arrivals(wire: &[u8]) -> [Vec<&[u8]>; 2] {
    [vec![wire], wire.chunks(1).collect()]
}

/// The section as a response's trailers.
fn check_response_trailers(reading: &Reading<'_>, limits: Limits, opts: Opts) {
    // Anything left of the response is an error on the idle connection.
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    let get = Request::get("/").header("host", "a");
    let wire = [RESPONSE, reading.wire].concat();
    for pieces in arrivals(&wire) {
        let events = drive_client_opts(&get, &pieces, limits, opts);
        assert_eq!(
            events[1..],
            reading.trailer_events(),
            "response trailers: {events:?}"
        );
    }
}

/// The section as an interim response's fields. `last` is the final head that
/// follows, a 204, and the fields it has.
fn check_interim(
    reading: &Reading<'_>,
    (last, last_fields): (&[u8], &[(String, Vec<u8>)]),
    limits: Limits,
    opts: Opts,
) {
    let get = Request::get("/").header("host", "a");
    let upload = Request::put("/")
        .header("host", "a")
        .content_length(4)
        .expect_continue();
    for (request, start, status) in [
        (&get, &b"HTTP/1.1 103 E\r\n"[..], Some(103)),
        (&get, b"HTTP/1.1 100 C\r\n", Some(100)),
        (&upload, b"HTTP/1.1 100 C\r\n", None),
    ] {
        let last = if reading.error.is_none() { last } else { b"" };
        let wire = [start, reading.wire, last].concat();
        let what = String::from_utf8_lossy(start);
        for pieces in arrivals(&wire) {
            let events = drive_client_opts(request, &pieces, limits, opts);
            if let Some(error) = reading.error {
                assert_eq!(events, [Ev::Err(error)], "{what}");
            } else if interim_may_say(reading.said) {
                // A 100 the request waited for is reported without its fields.
                let interim = status.map_or(Ev::Continue, |status| Ev::Informational {
                    status,
                    headers: reading.fields.clone(),
                });
                let mut expected = vec![
                    interim,
                    Ev::Status {
                        status: 204,
                        headers: last_fields.to_vec(),
                        framing: BodyFraming::None,
                    },
                    Ev::End,
                ];
                // A close on any head is the end of the connection, whatever the last one says.
                let closes = matches!(
                    response_verdict(b"GET", status.unwrap_or(100), reading.said, u64::MAX),
                    ResponseVerdict::Read {
                        then: Then::Close,
                        ..
                    }
                );
                // Without a status, the body it asked for was never sent.
                if closes || status.is_none() {
                    expected.push(Ev::Closed);
                }
                assert_eq!(events, expected, "{what}");
            } else {
                assert!(
                    matches!(events[..], [Ev::Err(e)] if is_framing(e)),
                    "{what}: {events:?}"
                );
            }
        }
    }
}

/// Checks every place where a client that undoes folds reads `data`, at most
/// [`MAX_SECTION`] bytes, as a field section.
pub fn check_folded(data: &[u8]) {
    let unfolded = unfold(data);
    assert_eq!(unfolded.len(), data.len());
    let section = field_section(&unfolded);
    let said = match &section {
        Section::Complete { fields, .. } => name_values(&unfolded, fields),
        _ => Vec::new(),
    };
    // The wire has the folds; only what is read from it has not.
    let reading = Reading::new(data, &section, &said);
    let limits = roomy(data.len());
    let opts = Opts {
        unfold: true,
        ..REPORT
    };

    // A tunnel's head may say anything about framing, and what follows it
    // comes out as it went in, so nothing hides what was rewritten.
    const TUNNEL: &[u8] = b"HTTP/1.1 200 OK\r\n";
    const TAIL: &[u8] = b" \r\n\tx: y\r\n z\r\n\r\n q";
    let connect = Request::new(Method::CONNECT, "a:443").header("host", "a:443");
    let tail = if reading.error.is_none() { TAIL } else { b"" };
    let wire = [TUNNEL, reading.wire, tail].concat();
    let (events, head) = match expected(&section, TUNNEL.len(), &[]) {
        Ok(Some((fields, len))) => (
            vec![
                Ev::Status {
                    status: 200,
                    headers: reading.fields.clone(),
                    framing: BodyFraming::None,
                },
                Ev::Upgraded(TAIL.to_vec()),
            ],
            Some((fields, [TUNNEL, &unfolded].concat()[..len].to_vec())),
        ),
        _ => (reading.error.map(Ev::Err).into_iter().collect(), None),
    };
    for pieces in arrivals(&wire) {
        let mut shown = None;
        let got = drive_client_heads(&[&connect], &pieces, limits, opts, |r| {
            shown = Some((ranges(&r.raw()), r.raw().bytes().to_vec()));
        });
        assert_eq!(got, events, "tunnel");
        assert_eq!(shown, head, "tunnel head");
    }

    // The head after an interim one is unfolded afresh.
    let folded = b"HTTP/1.1 204 N\r\nA: 1\r\n 2\r\n\r\n";
    let last = [("A".to_owned(), b"1   2".to_vec())];
    check_interim(&reading, (folded, &last), limits, opts);

    // Trailers are never unfolded.
    let strict = field_section(data);
    let said = match &strict {
        Section::Complete { fields, .. } => name_values(data, fields),
        _ => Vec::new(),
    };
    check_response_trailers(&Reading::new(data, &strict, &said), limits, opts);
}
