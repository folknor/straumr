//! Drivers for HTTP/1.1 connections, shared by the integration tests of straumr-http-core and the
//! fuzz targets: run a connection over input
//! split into arbitrary pieces and record what it reports, with body runs
//! merged so the record does not depend on where the input was split. Beside them is a reading of
//! the same input that has nothing from the crate, in [`straumr_test_support::http1`], and in [`sections`] what holds
//! every parser to it.
//!
//! This stands on the finished library. The unit tests of straumr-http-core have other types than it.
#![forbid(unsafe_code)]

use straumr_test_support::http1 as reference;
pub mod sections;

use reference::{Framing, NameValue, Seen, Stop};
use straumr_http_core::{
    BodyFraming, ClientConn, ClientEvent, ClientLeniency, HandOff, HttpRule, LimitKind, Limits,
    Request, Response, ResponseHead, ServerConn, ServerEvent, Version,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ev {
    Head {
        method: String,
        target: String,
        version: Version,
        headers: Vec<(String, Vec<u8>)>,
        framing: BodyFraming,
        keep_alive: bool,
        upgrade: bool,
    },
    Status {
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        framing: BodyFraming,
    },
    Body(Vec<u8>),
    /// Reported trailer fields (only when the driver asked for them).
    Trailers(Vec<(String, Vec<u8>)>),
    /// A reported interim response (client, only when asked for).
    Informational {
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
    },
    /// `100 Continue` to an `expect_continue` request (client).
    Continue,
    End,
    Upgraded(Vec<u8>),
    Closed,
    Err(HttpRule),
}

/// What the drivers ask of the connection beyond the defaults.
#[derive(Clone, Copy, Debug, Default)]
pub struct Opts {
    pub report_trailers: bool,
    pub report_informational: bool,
    /// Undo obsolete line folding in response heads (client).
    pub unfold: bool,
}

fn fields_of<'a>(it: impl Iterator<Item = (&'a str, &'a [u8])>) -> Vec<(String, Vec<u8>)> {
    it.map(|(n, v)| (n.to_string(), v.to_vec())).collect()
}

fn push_body(events: &mut Vec<Ev>, chunk: &[u8]) {
    if let Some(Ev::Body(b)) = events.last_mut() {
        b.extend_from_slice(chunk);
    } else {
        events.push(Ev::Body(chunk.to_vec()));
    }
}

/// Splits `input` at the given cut points (taken modulo the length).
pub fn split<'a>(input: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
    if input.is_empty() {
        return vec![input];
    }
    let mut points: Vec<usize> = cuts.iter().map(|c| c % input.len()).collect();
    points.sort_unstable();
    points.dedup();
    let mut pieces = Vec::new();
    let mut last = 0;
    for p in points {
        pieces.push(&input[last..p]);
        last = p;
    }
    pieces.push(&input[last..]);
    pieces
}

/// The first protocol a request's `Upgrade` offers that a `101` can name.
pub fn first_offered(r: &straumr_http_core::RequestHead<'_>) -> Option<String> {
    r.upgrade_protocols()
        .find(|p| straumr_http_core::grammar::is_protocol(p))
        .and_then(|p| std::str::from_utf8(p).ok())
        .map(str::to_string)
}

/// Feeds `pieces` to a server connection, answering every request with an
/// empty 200 (or 101 for upgrades), then signals EOF. Returns the events.
pub fn drive_server(pieces: &[&[u8]], limits: Limits) -> Vec<Ev> {
    drive_server_opts(pieces, limits, Opts::default())
}

/// As [`drive_server`], with the reports `opts` asks for. Freeing the memory
/// of an idle connection must not change what it reads, so input in pieces is
/// run both ways.
pub fn drive_server_opts(pieces: &[&[u8]], limits: Limits, opts: Opts) -> Vec<Ev> {
    let events = run_server(pieces, limits, opts, false);
    if pieces.len() > 1 {
        assert_eq!(run_server(pieces, limits, opts, true), events, "shrinking");
    }
    events
}

fn run_server(pieces: &[&[u8]], limits: Limits, opts: Opts, shrink: bool) -> Vec<Ev> {
    let input = pieces.concat();
    let mut fed = 0;
    let mut conn = ServerConn::with_limits(limits);
    conn.set_report_trailers(opts.report_trailers);
    let mut out = Vec::new();
    let mut events = Vec::new();
    let mut next = 0;
    let mut pending: &[u8] = &[];
    let mut eof = false;
    // The protocol to answer an upgrade request with: the first one the
    // request offered (a 101 must name an offered protocol).
    let mut upgrade_to: Option<String> = None;
    for _ in 0..10_000_000 {
        match conn.poll() {
            Ok(ServerEvent::Request(r)) => {
                let raw = r.raw();
                assert_eq!(raw.start_line().start, 0);
                assert!(raw.bytes().starts_with(r.method_str().as_bytes()));
                let raw = raw.bytes().to_vec();
                upgrade_to = r.is_upgrade().then(|| first_offered(&r)).flatten();
                events.push(Ev::Head {
                    method: r.method_str().to_string(),
                    target: r.target().to_string(),
                    version: r.version(),
                    headers: r
                        .headers()
                        .map(|(n, v)| (n.to_string(), v.to_vec()))
                        .collect(),
                    framing: r.framing(),
                    keep_alive: r.persistence().is_keep_alive(),
                    upgrade: r.is_upgrade(),
                });
                let end = fed - conn.remaining_input().len();
                assert_eq!(raw, input[end - raw.len()..end], "the head's own bytes");
            }
            Ok(ServerEvent::Body(b)) => push_body(&mut events, b),
            Ok(ServerEvent::Trailers(t)) => events.push(Ev::Trailers(fields_of(t))),
            Ok(ServerEvent::RequestEnd) => {
                events.push(Ev::End);
                let response = match &upgrade_to {
                    Some(protocol) => Response::switching_protocols(protocol).into_wire(),
                    None => Response::new(straumr_http_core::FinalStatus::OK).into_wire(),
                };
                conn.respond(&response, &mut out).expect("respond");
            }
            Ok(ServerEvent::NeedInput) => {
                assert!(!eof, "NeedInput after EOF");
                if shrink {
                    let _freed = conn.shrink_idle();
                }
                while pending.is_empty() && next < pieces.len() {
                    pending = pieces[next];
                    next += 1;
                }
                if pending.is_empty() {
                    conn.feed_eof();
                    eof = true;
                } else {
                    let n = conn.feed(pending);
                    assert!(n > 0, "buffer full while the parser waits for input");
                    fed += n;
                    pending = &pending[n..];
                }
            }
            Ok(ServerEvent::AwaitingResponse) => panic!("driver always responds"),
            Ok(ServerEvent::Upgraded) => {
                let mut rest = conn.remaining_input().to_vec();
                rest.extend_from_slice(pending);
                for p in &pieces[next..] {
                    rest.extend_from_slice(p);
                }
                events.push(Ev::Upgraded(rest));
                return events;
            }
            Ok(ServerEvent::Closed) => {
                events.push(Ev::Closed);
                return events;
            }
            Err(e) => {
                events.push(Ev::Err(e));
                return events;
            }
        }
    }
    panic!("driver did not terminate");
}

/// What a server connection with the default limits makes of `input` and its
/// end, for comparison with [`reference::reference`]. Each request is answered
/// as [`drive_server`] does. The input arrives in one read, so the positions
/// are what the connection has consumed of it.
pub fn observe_server(input: &[u8]) -> Vec<Seen> {
    let bytes = |fields: Vec<(String, Vec<u8>)>| -> Vec<NameValue> {
        fields
            .into_iter()
            .map(|(n, v)| (n.into_bytes(), v))
            .collect()
    };
    let mut conn = ServerConn::new();
    conn.set_report_trailers(true);
    assert_eq!(conn.feed(input), input.len(), "one read");
    let mut seen = Vec::new();
    let mut offer = None;
    let mut eof = false;
    let stop = loop {
        match conn.poll() {
            Ok(ServerEvent::Request(r)) => {
                offer = first_offered(&r);
                let raw = r.raw().bytes().to_vec();
                let mut head = Seen::Head {
                    method: r.method_str().as_bytes().to_vec(),
                    target: r.target().as_bytes().to_vec(),
                    http11: r.version() == Version::Http11,
                    fields: bytes(fields_of(r.headers())),
                    framing: match r.framing() {
                        BodyFraming::None => Framing::Length(0),
                        BodyFraming::Length(n) => Framing::Length(n.get()),
                        BodyFraming::Chunked => Framing::Chunked,
                        // Nothing runs until close, and no length is zero.
                        other @ BodyFraming::UntilClose => {
                            panic!("a request framed as {other:?}")
                        }
                    },
                    keep_alive: r.persistence().is_keep_alive(),
                    upgrade: r.is_upgrade(),
                    start: 0,
                    end: 0,
                };
                if let Seen::Head { start, end, .. } = &mut head {
                    *end = input.len() - conn.remaining_input().len();
                    *start = *end - raw.len();
                    assert_eq!(raw, input[*start..*end], "the head's own bytes");
                }
                seen.push(head);
            }
            Ok(ServerEvent::Body(b)) => {
                if let Some(Seen::Body(body)) = seen.last_mut() {
                    body.extend_from_slice(b);
                } else {
                    seen.push(Seen::Body(b.to_vec()));
                }
            }
            Ok(ServerEvent::Trailers(t)) => seen.push(Seen::Trailers(bytes(fields_of(t)))),
            Ok(ServerEvent::RequestEnd) => {
                seen.push(Seen::End(input.len() - conn.remaining_input().len()));
                let response = match &offer {
                    Some(protocol) => Response::switching_protocols(protocol).into_wire(),
                    None => Response::new(straumr_http_core::FinalStatus::OK).into_wire(),
                };
                conn.respond(&response, &mut Vec::new()).expect("respond");
            }
            Ok(ServerEvent::NeedInput) => {
                assert!(!eof, "NeedInput after EOF");
                conn.feed_eof();
                eof = true;
            }
            Ok(ServerEvent::Upgraded) => {
                let end = input.len() - conn.remaining_input().len();
                assert_eq!(seen.last(), Some(&Seen::End(end)), "nothing more is read");
                break match (conn.persistence().hand_off(), offer) {
                    (Some(HandOff::Upgrade), Some(protocol)) => {
                        Stop::Upgraded(protocol.into_bytes())
                    }
                    (Some(HandOff::Tunnel), None) => Stop::Tunnel,
                    other => panic!("handed over as {other:?}"),
                };
            }
            Ok(ServerEvent::Closed) => break Stop::Closed,
            Ok(ServerEvent::AwaitingResponse) => panic!("unexpected wait for response"),
            Err(HttpRule::UnexpectedEof) => break Stop::Incomplete,
            Err(_) => break Stop::Refused,
        }
    };
    seen.push(Seen::Stop(stop));
    seen
}

/// Sends `request` on a client connection, feeds `pieces` as the response,
/// then EOF. Returns the events.
pub fn drive_client(request: &Request, pieces: &[&[u8]], limits: Limits) -> Vec<Ev> {
    drive_client_opts(request, pieces, limits, Opts::default())
}

/// As [`drive_client`], with what `opts` asks for.
pub fn drive_client_opts(
    request: &Request,
    pieces: &[&[u8]],
    limits: Limits,
    opts: Opts,
) -> Vec<Ev> {
    drive_client_heads(&[request], pieces, limits, opts, |_| {})
}

/// As [`drive_client_opts`], with every request sent before the first response
/// (`limits` must allow it), and each reported head shown to `head` as well.
pub fn drive_client_heads(
    requests: &[&Request],
    pieces: &[&[u8]],
    limits: Limits,
    opts: Opts,
    mut head: impl FnMut(&ResponseHead<'_>),
) -> Vec<Ev> {
    let mut conn = ClientConn::with_limits(limits);
    conn.set_report_trailers(opts.report_trailers);
    conn.set_report_informational(opts.report_informational);
    conn.set_leniency(ClientLeniency::new().with_obs_fold_in_responses(opts.unfold));
    let mut out = Vec::new();
    for &request in requests {
        conn.send_request(request, &mut out).expect("send");
    }
    let mut events = Vec::new();
    let mut next = 0;
    let mut pending: &[u8] = &[];
    let mut eof = false;
    for _ in 0..10_000_000 {
        match conn.poll() {
            Ok(ClientEvent::Response(r)) => {
                head(&r);
                events.push(Ev::Status {
                    status: r.status().as_u16(),
                    headers: fields_of(r.headers()),
                    framing: r.framing(),
                });
            }
            Ok(ClientEvent::Body(b)) => push_body(&mut events, b),
            Ok(ClientEvent::Trailers(t)) => events.push(Ev::Trailers(fields_of(t))),
            Ok(ClientEvent::Informational(r)) => {
                head(&r);
                events.push(Ev::Informational {
                    status: r.status().as_u16(),
                    headers: fields_of(r.headers()),
                });
            }
            Ok(ClientEvent::Continue) => events.push(Ev::Continue),
            Ok(ClientEvent::ResponseEnd) => events.push(Ev::End),
            Ok(ClientEvent::NeedInput) => {
                assert!(!eof, "NeedInput after EOF");
                while pending.is_empty() && next < pieces.len() {
                    pending = pieces[next];
                    next += 1;
                }
                if pending.is_empty() {
                    conn.feed_eof();
                    eof = true;
                } else {
                    let n = conn.feed(pending);
                    assert!(n > 0, "buffer full while the parser waits for input");
                    pending = &pending[n..];
                }
            }
            Ok(ClientEvent::Idle) => {
                // Bytes still to come after the response are unsolicited;
                // feed them so the record does not depend on whether they
                // arrived in the same read as the response.
                while pending.is_empty() && next < pieces.len() {
                    pending = pieces[next];
                    next += 1;
                }
                if pending.is_empty() {
                    return events;
                }
                let n = conn.feed(pending);
                assert!(n > 0, "buffer full while idle");
                pending = &pending[n..];
            }
            Ok(ClientEvent::Upgraded) => {
                // Everything after the switch, buffered or not yet fed, so
                // the record does not depend on where the input was split.
                let mut rest = conn.remaining_input().to_vec();
                rest.extend_from_slice(pending);
                for p in &pieces[next..] {
                    rest.extend_from_slice(p);
                }
                events.push(Ev::Upgraded(rest));
                return events;
            }
            Ok(ClientEvent::Closed) => {
                events.push(Ev::Closed);
                return events;
            }
            Err(e) => {
                events.push(Ev::Err(e));
                return events;
            }
        }
    }
    panic!("driver did not terminate");
}

/// The first error a server reports for `input` fed whole, if any.
pub fn server_error(input: &[u8]) -> Option<HttpRule> {
    drive_server(&[input], Limits::new())
        .into_iter()
        .find_map(|e| match e {
            Ev::Err(e) => Some(e),
            _ => None,
        })
}

impl Ev {
    /// Which limit this says was reached.
    pub fn over(&self) -> Option<LimitKind> {
        match self {
            Self::Err(error) => error.limit(),
            _ => None,
        }
    }
}

/// The refusal of a start line that has all of `max` bytes and no end.
pub fn over_start_line(max: usize) -> HttpRule {
    let limits = Limits::new().try_with_max_start_line(max).unwrap();
    let mut conn = ServerConn::with_limits(limits);
    assert_eq!(conn.feed(&vec![b'M'; max]), max);
    let error = conn.poll().unwrap_err();
    assert_eq!(error.limit(), Some(LimitKind::StartLine));
    error
}

// Keep the translation on the observation side of the comparison.
pub fn field_rule(error: reference::FieldError) -> HttpRule {
    match error {
        reference::FieldError::BareLf => HttpRule::BareLf,
        reference::FieldError::BareCr => HttpRule::BareCr,
        reference::FieldError::ObsFold => HttpRule::ObsFold,
        reference::FieldError::WhitespaceBeforeColon => HttpRule::WhitespaceBeforeColon,
        reference::FieldError::InvalidHeaderName => HttpRule::InvalidHeaderName,
        reference::FieldError::InvalidHeaderValue => HttpRule::InvalidHeaderValue,
    }
}

/// The reference omits byte budgets. Keep the same prefix on replay even
/// when a generator changes the lengths it produces.
pub const REFERENCE_BYTES: usize = 4096;

pub fn reference_input(data: &[u8]) -> &[u8] {
    &data[..data.len().min(REFERENCE_BYTES)]
}

const _: () = {
    let limits = Limits::new();
    assert!(REFERENCE_BYTES < limits.max_head_bytes());
    assert!(REFERENCE_BYTES < limits.max_start_line());
    assert!(REFERENCE_BYTES < limits.max_field_line());
    assert!(REFERENCE_BYTES < limits.max_header_bytes());
    assert!(REFERENCE_BYTES < limits.max_trailer_bytes());
    assert!(REFERENCE_BYTES < limits.max_chunk_line());
    assert!(REFERENCE_BYTES < limits.max_chunk_extension_bytes());
    assert!(limits.max_body().0 == reference::MAX_BODY as u64);
    assert!(limits.max_headers() == reference::MAX_FIELDS);
    assert!(limits.max_trailer_fields() == reference::MAX_FIELDS);
};

#[test]
fn bodyless_methods_reject_framing_that_can_carry_content() {
    for (line, error) in [
        ("CONNECT a:443", HttpRule::ConnectBody),
        ("TRACE /", HttpRule::TraceBody),
    ] {
        for (framing, refused) in [
            ("", false),
            ("Content-Length: 0\r\n", false),
            ("Content-Length: 1\r\n", true),
            ("Transfer-Encoding: chunked\r\n", true),
        ] {
            let head = format!("{line} HTTP/1.1\r\nHost: a:443\r\n{framing}\r\n");
            let input = head.as_bytes();
            assert_eq!(reference::request_head(input, u64::MAX).is_none(), refused);
            assert_eq!(crate::server_error(input), refused.then_some(error));
        }
    }
}
