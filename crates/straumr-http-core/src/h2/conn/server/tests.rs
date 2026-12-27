// The test client returns itself for chaining; most calls drop it.
#![allow(unused_results)]

use super::*;
use crate::h2::frame::{Priority, Settings};

fn sid(n: u32) -> StreamId {
    StreamId::new(n).unwrap()
}

/// A client that writes real frames with the crate's own encoders.
struct Client {
    enc: Encoder,
    wire: Vec<u8>,
}

impl Client {
    fn new() -> Self {
        let mut wire = crate::H2_PREFACE.to_vec();
        frame::settings_frame(&[], 16_384, &mut wire).unwrap();
        Self {
            enc: Encoder::new(4096),
            wire,
        }
    }

    fn bare() -> Self {
        Self {
            enc: Encoder::new(4096),
            wire: Vec::new(),
        }
    }

    fn frame(&mut self, f: &Frame<'_>) -> &mut Self {
        frame::encode(f, 1 << 24, &mut self.wire).unwrap();
        self
    }

    fn block(&mut self, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = vec![];
        self.enc.encode(
            fields.iter().map(|(n, v)| HeaderField::new(n, v)),
            &mut block,
        );
        block
    }

    fn headers(&mut self, stream: u32, fields: &[(&[u8], &[u8])], end_stream: bool) -> &mut Self {
        let block = self.block(fields);
        self.frame(&Frame::Headers {
            stream: sid(stream),
            end_stream,
            end_headers: true,
            priority: None,
            fragment: &block,
            padding: None,
        })
    }

    fn get(&mut self, stream: u32, path: &str) -> &mut Self {
        let fields = request("GET", path);
        let f: Vec<(&[u8], &[u8])> = fields
            .iter()
            .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
            .collect();
        self.headers(stream, &f, true)
    }

    fn post(&mut self, stream: u32, extra: &[(&[u8], &[u8])]) -> &mut Self {
        let fields = request("POST", "/upload");
        let mut f: Vec<(&[u8], &[u8])> = fields
            .iter()
            .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
            .collect();
        f.extend_from_slice(extra);
        self.headers(stream, &f, false)
    }

    fn data(&mut self, stream: u32, data: &[u8], end_stream: bool) -> &mut Self {
        self.frame(&Frame::Data {
            stream: sid(stream),
            end_stream,
            data,
            padding: None,
        })
    }

    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.wire)
    }
}

fn request(method: &str, path: &str) -> Vec<(String, String)> {
    vec![
        (":method".into(), method.into()),
        (":scheme".into(), "https".into()),
        (":authority".into(), "example.com".into()),
        (":path".into(), path.into()),
    ]
}

/// Events, owned, for comparing.
#[derive(Debug, PartialEq, Eq)]
enum Ev {
    Request {
        stream: u32,
        path: String,
        end: bool,
    },
    Oversized {
        stream: u32,
        reason: Rejection,
        end: bool,
    },
    Data {
        stream: u32,
        data: Vec<u8>,
        end: bool,
    },
    Trailers {
        stream: u32,
        fields: usize,
    },
    Reset {
        stream: u32,
        cause: ResetCause,
        unprocessed: bool,
    },
    Rejected {
        stream: u32,
        reason: Rejection,
    },
    Writable(u32),
    GoAway(ErrorCode),
    ResetsSpent,
    Priority(u32, PriorityParams),
    Error(ConnErrorKind),
}

/// Feeds `wire` (in pieces of `chunk` bytes) and collects every event.
fn run_chunked(conn: &mut ServerConn, wire: &[u8], chunk: usize) -> Vec<Ev> {
    let mut evs = vec![];
    let mut rest = wire;
    loop {
        let piece = rest.get(..chunk.min(rest.len())).unwrap();
        let n = conn.feed(piece);
        rest = &rest[n..];
        loop {
            match conn.poll() {
                Ok(Some(e)) => evs.push(own(e)),
                Ok(None) => break,
                Err(e) => {
                    evs.push(Ev::Error(*e.kind()));
                    return evs;
                }
            }
        }
        if rest.is_empty() || conn.is_done() {
            return evs;
        }
    }
}

fn run(conn: &mut ServerConn, wire: &[u8]) -> Vec<Ev> {
    run_chunked(conn, wire, usize::MAX)
}

/// Runs `wire`, and answers what is oversized with a head alone.
fn run_refusing(conn: &mut ServerConn, wire: &[u8]) -> Vec<Ev> {
    let evs = run(conn, wire);
    for ev in &evs {
        if let Ev::Oversized { stream, end, .. } = *ev {
            refuse(conn, stream, end);
        }
    }
    evs
}

fn refuse(conn: &mut ServerConn, stream: u32, end: bool) {
    let status = crate::FinalStatus::REQUEST_HEADER_FIELDS_TOO_LARGE;
    assert_eq!(
        conn.send_headers(sid(stream), status.as_status(), &[], true),
        Ok(ResponsePlan::Ended)
    );
    if !end {
        conn.reset(sid(stream), ErrorCode::NO_ERROR);
    }
}

fn own(e: Event<'_>) -> Ev {
    match e {
        Event::Request {
            stream,
            request: Ok(request),
            end_stream,
            ..
        } => Ev::Request {
            stream: stream.value(),
            path: request.head.view().target().to_string(),
            end: end_stream,
        },
        Event::Request {
            stream,
            request: Err(head),
            end_stream,
            ..
        } => Ev::Oversized {
            stream: stream.value(),
            reason: head.reason(),
            end: end_stream,
        },
        Event::Data {
            stream,
            data,
            end_stream,
        } => Ev::Data {
            stream: stream.value(),
            data: data.to_vec(),
            end: end_stream,
        },
        Event::Trailers { stream, fields } => Ev::Trailers {
            stream: stream.value(),
            fields: fields.len(),
        },
        Event::Reset {
            stream,
            cause,
            unprocessed,
        } => Ev::Reset {
            stream: stream.value(),
            cause,
            unprocessed,
        },
        Event::Rejected { stream, reason } => Ev::Rejected {
            stream: stream.value(),
            reason,
        },
        Event::Writable { stream } => Ev::Writable(stream.value()),
        Event::GoAway { code } => Ev::GoAway(code),
        Event::ResetsSpent => Ev::ResetsSpent,
        Event::Priority { stream, priority } => Ev::Priority(stream.value(), priority),
        Event::Response { .. } | Event::Informational { .. } => {
            panic!("a server reported a response")
        }
    }
}

/// The server's frames, owned.
#[derive(Debug, PartialEq, Eq)]
enum Out {
    Settings {
        ack: bool,
        params: Vec<(u16, u32)>,
    },
    Headers {
        stream: u32,
        end: bool,
        fields: Vec<(String, String)>,
    },
    Data {
        stream: u32,
        len: usize,
        end: bool,
    },
    Rst {
        stream: u32,
        code: ErrorCode,
    },
    Window {
        stream: u32,
        inc: u32,
    },
    Ping {
        ack: bool,
    },
    GoAway {
        last: u32,
        code: ErrorCode,
    },
}

struct Reader {
    dec: Decoder,
}

impl Reader {
    fn new() -> Self {
        Self {
            dec: Decoder::new(4096),
        }
    }

    /// Takes the server's output and parses it.
    fn read(&mut self, conn: &mut ServerConn) -> Vec<Out> {
        let bytes = conn.output().to_vec();
        conn.consume_output(bytes.len());
        let mut rest = &bytes[..];
        let mut out = vec![];
        let mut block = vec![];
        let mut block_info = None;
        while !rest.is_empty() {
            let Decoded::Frame { frame, len } = frame::decode(rest, 1 << 24).unwrap() else {
                panic!("partial output")
            };
            rest = &rest[len..];
            match frame {
                Frame::Settings(s) => out.push(Out::Settings {
                    ack: s.is_ack(),
                    params: s.iter().map(|(i, v)| (i.value(), v)).collect(),
                }),
                Frame::Headers {
                    stream,
                    end_stream,
                    end_headers,
                    fragment,
                    ..
                } => {
                    block.clear();
                    block.extend_from_slice(fragment);
                    block_info = Some((stream, end_stream));
                    if end_headers {
                        out.push(self.headers(&block, stream, end_stream));
                    }
                }
                Frame::Continuation {
                    end_headers,
                    fragment,
                    ..
                } => {
                    block.extend_from_slice(fragment);
                    if end_headers {
                        let (stream, end) = block_info.unwrap();
                        out.push(self.headers(&block, stream, end));
                    }
                }
                Frame::Data {
                    stream,
                    end_stream,
                    data,
                    ..
                } => out.push(Out::Data {
                    stream: stream.value(),
                    len: data.len(),
                    end: end_stream,
                }),
                Frame::RstStream { stream, code } => out.push(Out::Rst {
                    stream: stream.value(),
                    code,
                }),
                Frame::WindowUpdate { stream, increment } => out.push(Out::Window {
                    stream: stream.value(),
                    inc: increment,
                }),
                Frame::Ping { ack, .. } => out.push(Out::Ping { ack }),
                Frame::GoAway {
                    last_stream, code, ..
                } => out.push(Out::GoAway {
                    last: last_stream.value(),
                    code,
                }),
                other => panic!("unexpected {other:?}"),
            }
        }
        out
    }

    fn headers(&mut self, block: &[u8], stream: StreamId, end: bool) -> Out {
        let mut list = HeaderList::new(1 << 20);
        self.dec.decode(block, &mut list).unwrap();
        Out::Headers {
            stream: stream.value(),
            end,
            fields: list
                .iter()
                .map(|f| {
                    (
                        String::from_utf8(f.name.to_vec()).unwrap(),
                        String::from_utf8(f.value.to_vec()).unwrap(),
                    )
                })
                .collect(),
        }
    }
}

/// A connection past the preface, its own preface output read.
fn open(config: Config) -> (ServerConn, Reader) {
    let mut conn = ServerConn::new(config);
    let mut reader = Reader::new();
    let _ = reader.read(&mut conn);
    let evs = run(&mut conn, &Client::new().take());
    assert!(evs.is_empty(), "{evs:?}");
    // The settings acknowledgment.
    assert_eq!(
        reader.read(&mut conn),
        [Out::Settings {
            ack: true,
            params: vec![]
        }]
    );
    (conn, reader)
}

#[test]
fn test_server_preface_is_written_at_once() {
    let mut conn = ServerConn::new(Config::new());
    let out = Reader::new().read(&mut conn);
    assert_eq!(
        out,
        [
            Out::Settings {
                ack: false,
                params: vec![(0x3, 100), (0x6, 39_424), (0x9, 1), (0x4, 256 * 1024)]
            },
            Out::Window {
                stream: 0,
                inc: 1024 * 1024 - 65_535
            },
        ]
    );
    assert!(!conn.settings_acked());
    let mut ack = vec![];
    frame::encode(&Frame::Settings(Settings::ack()), 16_384, &mut ack).unwrap();
    let mut wire = Client::new().take();
    wire.extend_from_slice(&ack);
    let _ = run(&mut conn, &wire);
    assert!(conn.settings_acked());
}

#[test]
fn test_a_request_and_its_response() {
    let (mut conn, mut reader) = open(Config::new());
    let evs = run(&mut conn, &Client::bare().get(1, "/hello?x=1").take());
    assert_eq!(
        evs,
        [Ev::Request {
            stream: 1,
            path: "/hello?x=1".into(),
            end: true
        }]
    );
    let pending = conn.output().len();
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"Connection", b"close")],
            false
        ),
        Err(SendError::Field(Malformed::ConnectionSpecific))
    );
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"TE", b"trailers")],
            false
        ),
        Err(SendError::Field(Malformed::Te))
    );
    assert_eq!(conn.output().len(), pending);
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"Content-Type", b"text/plain")],
            false,
        ),
        Ok(ResponsePlan::Body)
    );
    assert_eq!(conn.send_data(sid(1), b"hello", true), Ok(5));
    assert_eq!(
        reader.read(&mut conn),
        [
            Out::Headers {
                stream: 1,
                end: false,
                fields: vec![
                    (":status".into(), "200".into()),
                    ("content-type".into(), "text/plain".into())
                ]
            },
            Out::Data {
                stream: 1,
                len: 5,
                end: true
            }
        ]
    );
    assert_eq!(conn.open_streams(), 0);
    assert_eq!(
        conn.send_data(sid(1), b"x", false),
        Err(SendError::UnknownStream)
    );
}

#[test]
fn test_fed_one_byte_at_a_time_gives_the_same_events() {
    let mut c = Client::new();
    c.post(1, &[(b"content-length", b"6")])
        .data(1, b"abc", false)
        .data(1, b"def", true)
        .get(3, "/b");
    let wire = c.take();
    let whole = run(
        &mut ServerConn::new(Config::new().auto_release(true)),
        &wire,
    );
    let bytewise = run_chunked(
        &mut ServerConn::new(Config::new().auto_release(true)),
        &wire,
        1,
    );
    assert_eq!(whole, bytewise);
    assert_eq!(whole.len(), 4, "{whole:?}");
}

#[test]
fn test_preface_and_first_frame_rules() {
    let mut conn = ServerConn::new(Config::new());
    assert_eq!(
        run(&mut conn, b"GET / HTTP/1.1\r\n"),
        [Ev::Error(ConnErrorKind::Preface)]
    );
    // Every later call reports the same error.
    assert_eq!(conn.poll().unwrap_err().kind(), &ConnErrorKind::Preface);

    let mut conn = ServerConn::new(Config::new());
    let mut c = Client::bare();
    c.wire.extend_from_slice(crate::H2_PREFACE);
    c.frame(&Frame::Ping {
        ack: false,
        payload: [0; 8],
    });
    assert_eq!(
        run(&mut conn, &c.take()),
        [Ev::Error(ConnErrorKind::Protocol(Violation::SettingsFirst))]
    );
    let out = Reader::new().read(&mut conn);
    assert_eq!(
        out.last(),
        Some(&Out::GoAway {
            last: 0,
            code: ErrorCode::PROTOCOL_ERROR
        })
    );
}

#[test]
fn test_ping_is_answered() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    c.frame(&Frame::Ping {
        ack: false,
        payload: [9; 8],
    });
    assert!(run(&mut conn, &c.take()).is_empty());
    assert_eq!(reader.read(&mut conn), [Out::Ping { ack: true }]);
}

#[test]
fn test_body_flow_control_and_release() {
    let (mut conn, mut reader) = open(
        Config::new()
            .try_stream_window(65_535)
            .unwrap()
            .try_connection_window(65_535)
            .unwrap(),
    );
    let mut c = Client::bare();
    c.post(1, &[]);
    let chunk = vec![7u8; 16_384];
    for _ in 0..3 {
        c.data(1, &chunk, false);
    }
    let evs = run(&mut conn, &c.take());
    assert_eq!(evs.len(), 4);
    // Nothing released yet: no window updates.
    assert!(reader.read(&mut conn).is_empty());
    conn.release(sid(1), 3 * 16_384);
    assert_eq!(
        reader.read(&mut conn),
        [
            Out::Window {
                stream: 1,
                inc: 3 * 16_384
            },
            Out::Window {
                stream: 0,
                inc: 3 * 16_384
            }
        ]
    );
    // Past the window: a flow-control error.
    let mut c = Client::bare();
    for _ in 0..5 {
        c.data(1, &chunk, false);
    }
    let evs = run(&mut conn, &c.take());
    assert_eq!(evs.last(), Some(&Ev::Error(ConnErrorKind::FlowControl)));
}

#[test]
fn test_content_length_must_match_the_body() {
    let (mut conn, mut reader) = open(Config::new().auto_release(true));
    let mut c = Client::bare();
    c.post(1, &[(b"content-length", b"3")])
        .data(1, b"abcd", true);
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs,
        [
            Ev::Request {
                stream: 1,
                path: "/upload".into(),
                end: false
            },
            Ev::Reset {
                stream: 1,
                cause: ResetCause::Local(StreamError::BodyLength),
                unprocessed: false
            }
        ]
    );
    assert!(reader.read(&mut conn).contains(&Out::Rst {
        stream: 1,
        code: ErrorCode::PROTOCOL_ERROR
    }));
    // Short of it at the end, too.
    let mut c = Client::bare();
    c.post(3, &[(b"content-length", b"3")]).data(3, b"ab", true);
    let evs = run(&mut conn, &c.take());
    assert!(evs.contains(&Ev::Reset {
        stream: 3,
        cause: ResetCause::Local(StreamError::BodyLength),
        unprocessed: false
    }));
}

#[test]
fn test_trailers() {
    let (mut conn, _) = open(Config::new().auto_release(true));
    let mut c = Client::bare();
    c.post(1, &[])
        .data(1, b"x", false)
        .headers(1, &[(b"x-sum", b"1")], true);
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs.last(),
        Some(&Ev::Trailers {
            stream: 1,
            fields: 1
        })
    );
    // Trailers without END_STREAM are malformed.
    let mut c = Client::bare();
    c.post(3, &[]).headers(3, &[(b"x-sum", b"1")], false);
    let evs = run(&mut conn, &c.take());
    assert!(evs.contains(&Ev::Reset {
        stream: 3,
        cause: ResetCause::Local(StreamError::Fields(Rejection::Malformed(
            Malformed::TrailersWithoutEnd
        ))),
        unprocessed: false
    }));
}

/// Fields that only the sender had to keep out of trailers are dropped, and
/// the request is complete even if nothing is left. A trailing
/// `content-length` says nothing about the body, whose length the head gave.
#[test]
fn trailers_that_may_not_be_sent_are_dropped() {
    let (mut conn, mut reader) = open(Config::new().auto_release(true));
    let mut c = Client::bare();
    let dropped: &[(&[u8], &[u8])] = &[
        (b"date", b"now"),
        (b"vary", b"accept"),
        (b"host", b"evil"),
        (b"content-length", b"4"),
        (b"te", b"trailers"),
        (b"authorization", b"Basic eA=="),
    ];
    for (stream, extra, left) in [(1, None, 0), (3, Some((&b"x-sum"[..], &b"1"[..])), 1)] {
        let fields: Vec<_> = dropped.iter().copied().chain(extra).collect();
        c.post(stream, &[(b"content-length", b"5")])
            .data(stream, b"hello", false)
            .headers(stream, &fields, true);
        let evs = run(&mut conn, &c.take());
        assert!(
            matches!(
                evs[..],
                [Ev::Request { .. }, Ev::Data { end: false, .. }, Ev::Trailers { stream: s, fields }]
                    if s == stream && fields == left
            ),
            "{evs:?}"
        );
    }
    // The dropped fields are in the table of the decoder all the same.
    assert_eq!(c.block(&[(b"vary", b"accept")]).len(), 1, "an index");
    c.post(5, &[(b"vary", b"accept")]);
    let wire = c.take();
    assert_eq!(conn.feed(&wire), wire.len());
    let Ok(Some(Event::Request { request, .. })) = conn.poll() else {
        panic!("no request");
    };
    assert_eq!(
        request.unwrap().head.view().header_str("vary"),
        Some("accept")
    );
    assert!(
        !reader
            .read(&mut conn)
            .iter()
            .any(|out| matches!(out, Out::Rst { .. }))
    );

    // One byte short of what the head said.
    c.post(7, &[(b"content-length", b"5")])
        .data(7, b"hell", false)
        .headers(7, dropped, true);
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs.last(),
        Some(&Ev::Reset {
            stream: 7,
            cause: ResetCause::Local(StreamError::Fields(Rejection::Malformed(
                Malformed::ContentLength
            ))),
            unprocessed: false
        })
    );
    // What no message may have is refused behind them.
    for (stream, name, value, fault) in [
        (9, &b"te"[..], &b"gzip"[..], Malformed::Te),
        (11, b"connection", b"x", Malformed::ConnectionSpecific),
        (13, b":path", b"/", Malformed::PseudoInTrailers),
    ] {
        c.post(stream, &[])
            .headers(stream, &[(b"date", b"now"), (name, value)], true);
        let evs = run(&mut conn, &c.take());
        assert_eq!(
            evs.last(),
            Some(&Ev::Reset {
                stream,
                cause: ResetCause::Local(StreamError::Fields(Rejection::Malformed(fault))),
                unprocessed: false
            })
        );
    }
}

#[test]
fn test_malformed_request_is_reset_without_reaching_the_application() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    c.headers(1, &[(b":method", b"GET"), (b":path", b"/")], true);
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs,
        [Ev::Rejected {
            stream: 1,
            reason: Rejection::Malformed(Malformed::MissingPseudo)
        }]
    );
    assert_eq!(
        reader.read(&mut conn),
        [Out::Rst {
            stream: 1,
            code: ErrorCode::PROTOCOL_ERROR
        }]
    );
}

#[test]
fn an_oversized_request_is_the_callers_to_answer_and_the_connection_goes_on() {
    let (mut conn, mut reader) = open(Config::new().try_max_header_list_size(200).unwrap());
    let big = vec![b'a'; 300];
    let mut fields: Vec<(Vec<u8>, Vec<u8>)> = request("GET", "/")
        .into_iter()
        .map(|(n, v)| (n.into_bytes(), v.into_bytes()))
        .collect();
    fields.push((b"x-big".to_vec(), big));
    let f: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (&n[..], &v[..])).collect();
    let mut c = Client::bare();
    c.headers(1, &f, true).get(3, "/next");
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs,
        [
            Ev::Oversized {
                stream: 1,
                reason: Rejection::OverLimit(OverLimit::header_list(200)),
                end: true
            },
            Ev::Request {
                stream: 3,
                path: "/next".into(),
                end: true
            }
        ]
    );
    assert!(conn.output().is_empty());
    assert_eq!(conn.open_streams(), 2);
    refuse(&mut conn, 1, true);
    assert_eq!(conn.open_streams(), 1);
    assert_eq!(
        reader.read(&mut conn),
        [Out::Headers {
            stream: 1,
            end: true,
            fields: vec![(":status".into(), "431".into())]
        }]
    );
}

#[test]
fn test_stream_cap_refuses_and_keeps_hpack_in_step() {
    let (mut conn, mut reader) = open(Config::new().try_max_concurrent_streams(1).unwrap());
    let mut c = Client::bare();
    c.get(1, "/a");
    // Stream 3 is over the cap; its block adds "x-new: 1" to the table, and
    // stream 5 (after stream 1 completes) refers to that entry.
    c.headers(
        3,
        &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"a"),
            (b":path", b"/b"),
            (b"x-new", b"1"),
        ],
        true,
    );
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs,
        [
            Ev::Request {
                stream: 1,
                path: "/a".into(),
                end: true
            },
            Ev::Rejected {
                stream: 3,
                reason: Rejection::TooManyStreams
            }
        ]
    );
    assert_eq!(
        reader.read(&mut conn),
        [Out::Rst {
            stream: 3,
            code: ErrorCode::REFUSED_STREAM
        }]
    );
    assert_eq!(
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], true),
        Ok(ResponsePlan::Ended)
    );
    // Only now does the client know that the slot is free.
    assert_eq!(reader.read(&mut conn).len(), 1);
    let mut c2 = Client::bare();
    c2.enc = std::mem::replace(&mut c.enc, Encoder::new(0));
    c2.headers(
        5,
        &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"a"),
            (b":path", b"/c"),
            (b"x-new", b"1"),
        ],
        true,
    );
    let evs = run(&mut conn, &c2.take());
    assert_eq!(
        evs,
        [Ev::Request {
            stream: 5,
            path: "/c".into(),
            end: true
        }]
    );
}

#[test]
fn test_continuation_assembly_and_interruption() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    let block = c.block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a"),
        (b":path", b"/split"),
    ]);
    let (a, b) = block.split_at(3);
    c.frame(&Frame::Headers {
        stream: sid(1),
        end_stream: true,
        end_headers: false,
        priority: None,
        fragment: a,
        padding: None,
    })
    .frame(&Frame::Continuation {
        stream: sid(1),
        end_headers: false,
        fragment: b"",
    })
    .frame(&Frame::Continuation {
        stream: sid(1),
        end_headers: true,
        fragment: b,
    });
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs,
        [Ev::Request {
            stream: 1,
            path: "/split".into(),
            end: true
        }]
    );
    // A PING in the middle of a block.
    let mut c = Client::bare();
    c.frame(&Frame::Headers {
        stream: sid(3),
        end_stream: true,
        end_headers: false,
        priority: None,
        fragment: b"\x82",
        padding: None,
    })
    .frame(&Frame::Ping {
        ack: false,
        payload: [0; 8],
    });
    assert_eq!(
        run(&mut conn, &c.take()),
        [Ev::Error(ConnErrorKind::Protocol(
            Violation::ContinuationExpected
        ))]
    );
}

#[test]
fn test_stream_identifier_rules() {
    type Build = fn(&mut Client);
    let cases: [(Build, ConnErrorKind); 4] = [
        (
            |c| {
                c.get(2, "/");
            },
            ConnErrorKind::Protocol(Violation::BadStreamId {
                stream: StreamId::masked(2),
            }),
        ),
        (
            |c| {
                c.get(5, "/").get(3, "/");
            },
            ConnErrorKind::StreamClosed {
                stream: StreamId::masked(3),
            },
        ),
        (
            |c| {
                c.data(1, b"x", false);
            },
            ConnErrorKind::Protocol(Violation::IdleStream {
                kind: frame::FrameType::DATA,
                stream: StreamId::masked(1),
            }),
        ),
        (
            |c| {
                c.frame(&Frame::RstStream {
                    stream: sid(9),
                    code: ErrorCode::CANCEL,
                });
            },
            ConnErrorKind::Protocol(Violation::IdleStream {
                kind: frame::FrameType::RST_STREAM,
                stream: StreamId::masked(9),
            }),
        ),
    ];
    for (build, want) in cases {
        let (mut conn, _) = open(Config::new());
        let mut c = Client::bare();
        build(&mut c);
        let evs = run(&mut conn, &c.take());
        assert_eq!(evs.last(), Some(&Ev::Error(want)), "{evs:?}");
    }
}

#[test]
fn test_push_promise_from_a_client() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    c.get(1, "/").frame(&Frame::PushPromise {
        stream: sid(1),
        end_headers: true,
        promised: sid(2),
        fragment: b"\x82",
        padding: None,
    });
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs.last(),
        Some(&Ev::Error(ConnErrorKind::Protocol(Violation::PushPromise)))
    );
}

#[test]
fn test_send_window_and_writable() {
    let (mut conn, mut reader) = open(Config::new());
    let _ = run(&mut conn, &Client::bare().get(1, "/big").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    let body = vec![1u8; 100_000];
    // The peer's initial windows are 65,535.
    assert_eq!(conn.send_data(sid(1), &body, true), Ok(65_535));
    assert_eq!(conn.send_data(sid(1), &body[65_535..], true), Ok(0));
    let out = reader.read(&mut conn);
    assert_eq!(
        out.iter().filter(|o| matches!(o, Out::Data { .. })).count(),
        4
    );
    let mut c = Client::bare();
    c.frame(&Frame::WindowUpdate {
        stream: StreamId::ZERO,
        increment: 100_000,
    })
    .frame(&Frame::WindowUpdate {
        stream: sid(1),
        increment: 100_000,
    });
    let evs = run(&mut conn, &c.take());
    assert_eq!(evs, [Ev::Writable(1)]);
    assert_eq!(
        conn.send_data(sid(1), &body[65_535..], true),
        Ok(100_000 - 65_535)
    );
    assert_eq!(conn.open_streams(), 0);
}

#[test]
fn test_peer_initial_window_change_applies_to_open_streams() {
    let (mut conn, _) = open(Config::new());
    let _ = run(&mut conn, &Client::bare().get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    let mut c = Client::bare();
    c.frame(&Frame::Settings(
        Settings::from_payload(&[0, 4, 0, 0, 0, 10]).unwrap(),
    ));
    let _ = run(&mut conn, &c.take());
    // The window shrank to 10.
    assert_eq!(conn.send_data(sid(1), &[0; 100], false), Ok(10));
    // An update that would take an open stream's window over 2^31 - 1.
    let mut c = Client::bare();
    c.frame(&Frame::Settings(
        Settings::from_payload(&[0, 4, 0x7f, 0xff, 0xff, 0xff]).unwrap(),
    ));
    c.frame(&Frame::WindowUpdate {
        stream: sid(1),
        increment: 100,
    });
    let evs = run(&mut conn, &c.take());
    assert!(
        evs.contains(&Ev::Reset {
            stream: 1,
            cause: ResetCause::Local(StreamError::FlowControl),
            unprocessed: false
        }),
        "{evs:?}"
    );
}

#[test]
fn test_head_and_bodiless_statuses_end_with_the_head() {
    let (mut conn, mut reader) = open(Config::new());
    let fields = request("HEAD", "/");
    let f: Vec<(&[u8], &[u8])> = fields
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    let mut c = Client::bare();
    c.headers(1, &f, true).get(3, "/");
    let _ = run(&mut conn, &c.take());
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"10")],
            false,
        ),
        Ok(ResponsePlan::Ended)
    );
    assert_eq!(
        conn.send_headers(
            sid(3),
            crate::status::NOT_MODIFIED,
            &[HeaderField::new(b"content-length", b"25")],
            false,
        ),
        Ok(ResponsePlan::Ended)
    );
    let out = reader.read(&mut conn);
    assert!(
        matches!(
            out.as_slice(),
            [
                Out::Headers {
                    stream: 1,
                    end: true,
                    ..
                },
                Out::Headers {
                    stream: 3,
                    end: true,
                    ..
                }
            ]
        ),
        "{out:?}"
    );
    assert_eq!(conn.open_streams(), 0);
}

#[test]
fn test_send_api_refusals() {
    let (mut conn, _) = open(Config::new());
    let _ = run(&mut conn, &Client::bare().get(1, "/").take());
    assert_eq!(
        conn.send_data(sid(1), b"x", false),
        Err(SendError::OutOfOrder)
    );
    assert_eq!(
        conn.send_headers(sid(1), crate::status::SWITCHING_PROTOCOLS, &[], false),
        Err(SendError::Status)
    );
    assert!(crate::Status::new(600).is_none());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::EARLY_HINTS, &[], true),
        Err(SendError::Status)
    );
    assert!(matches!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"a", b"x\r\ny")],
            false
        ),
        Err(SendError::Field(_))
    ));
    assert!(matches!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"a b", b"x")],
            false
        ),
        Err(SendError::Field(_))
    ));
    // Informational heads, then the final one.
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::EARLY_HINTS,
            &[HeaderField::new(b"link", b"</a.css>; rel=preload")],
            false,
        ),
        Ok(ResponsePlan::Interim)
    );
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"2")],
            false,
        ),
        Ok(ResponsePlan::Body)
    );
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], false),
        Err(SendError::OutOfOrder)
    );
    assert_eq!(conn.send_data(sid(1), b"abc", true), Err(SendError::Body));
    assert_eq!(conn.send_data(sid(1), b"a", true), Err(SendError::Body));
    assert_eq!(conn.send_data(sid(1), b"ab", true), Ok(2));
    assert_eq!(
        conn.send_headers(sid(7), crate::status::OK, &[], false),
        Err(SendError::UnknownStream)
    );
}

#[test]
fn test_graceful_shutdown() {
    let (mut conn, mut reader) = open(Config::new());
    let _ = run(&mut conn, &Client::bare().get(1, "/").take());
    conn.shutdown();
    assert_eq!(
        reader.read(&mut conn),
        [
            Out::GoAway {
                last: StreamId::MAX.value(),
                code: ErrorCode::NO_ERROR
            },
            Out::Ping { ack: false }
        ]
    );
    // Stream 3 arrives before the client saw the GOAWAY: still served.
    let mut c = Client::bare();
    c.get(3, "/late").frame(&Frame::Ping {
        ack: true,
        payload: SHUTDOWN_PING,
    });
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs,
        [Ev::Request {
            stream: 3,
            path: "/late".into(),
            end: true
        }]
    );
    assert_eq!(
        reader.read(&mut conn),
        [Out::GoAway {
            last: 3,
            code: ErrorCode::NO_ERROR
        }]
    );
    // Stream 5, after the final GOAWAY: ignored.
    assert!(run(&mut conn, &c.get(5, "/ignored").take()).is_empty());
    assert!(!conn.is_done());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], true),
        Ok(ResponsePlan::Ended)
    );
    assert_eq!(
        conn.send_headers(sid(3), crate::status::NO_CONTENT, &[], true),
        Ok(ResponsePlan::Ended)
    );
    assert!(conn.is_done());
    // The client may have sent stream 5 elsewhere, and nobody takes it back.
    conn.close(ErrorCode::INTERNAL_ERROR);
    let last = reader.read(&mut conn).pop();
    assert_eq!(
        last,
        Some(Out::GoAway {
            last: 3,
            code: ErrorCode::INTERNAL_ERROR
        })
    );
}

#[test]
fn test_close_with_a_code() {
    let (mut conn, mut reader) = open(Config::new());
    conn.close(ErrorCode::SETTINGS_TIMEOUT);
    assert_eq!(
        reader.read(&mut conn),
        [Out::GoAway {
            last: 0,
            code: ErrorCode::SETTINGS_TIMEOUT
        }]
    );
    assert!(conn.is_done());
    assert_eq!(conn.poll().unwrap_err().code(), ErrorCode::SETTINGS_TIMEOUT);
}

#[test]
fn test_large_response_head_is_split_into_continuations() {
    let (mut conn, mut reader) = open(Config::new().try_encoder_table_size(0).unwrap());
    let _ = run(&mut conn, &Client::bare().get(1, "/").take());
    let big = vec![b'v'; 40_000];
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"x-big", &big)],
            true,
        ),
        Ok(ResponsePlan::Ended)
    );
    let out = reader.read(&mut conn);
    assert_eq!(out.len(), 1);
    let Out::Headers { fields, end, .. } = &out[0] else {
        panic!()
    };
    assert!(*end);
    assert_eq!(fields[1].1.len(), 40_000);
}

#[test]
fn test_padded_data_and_priority_frames() {
    let (mut conn, mut reader) = open(
        Config::new()
            .try_stream_window(65_535)
            .unwrap()
            .try_connection_window(65_535)
            .unwrap(),
    );
    let mut c = Client::bare();
    c.post(1, &[])
        .frame(&Frame::Data {
            stream: sid(1),
            end_stream: false,
            data: b"ab",
            padding: Some(200),
        })
        .frame(&Frame::Priority {
            stream: sid(1),
            priority: Priority {
                exclusive: false,
                depends_on: StreamId::ZERO,
                weight: 3,
            },
        });
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs.last(),
        Some(&Ev::Data {
            stream: 1,
            data: b"ab".to_vec(),
            end: false
        })
    );
    // Padding is not counted against the application.
    conn.release(sid(1), 2);
    let _ = reader.read(&mut conn);
}

// ---- Attacks: each one must end the connection with its budget, or for resets
// what the connection takes, and must get through when the budget is turned off.

/// Rapid reset (CVE-2023-44487): open a stream and reset it at once,
/// forever. Returns what is told of the connection.
fn rapid_reset(config: Config, streams: u32) -> Vec<Ev> {
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    for i in 0..streams {
        let id = 2 * i + 1;
        c.get(id, "/").frame(&Frame::RstStream {
            stream: sid(id),
            code: ErrorCode::CANCEL,
        });
    }
    let mut evs = run(&mut conn, &c.take());
    evs.retain(|e| matches!(e, Ev::Error(_) | Ev::ResetsSpent));
    evs
}

/// Nothing is taken any more, and whoever goes on all the same runs out of
/// credit for frames that do nothing.
const NO_MORE: [Ev; 2] = [Ev::ResetsSpent, Ev::Error(ConnErrorKind::ControlFlood)];

#[test]
fn test_attack_rapid_reset() {
    assert_eq!(rapid_reset(Config::new(), 1000), NO_MORE);
    assert!(rapid_reset(Config::new().reset_budget(u32::MAX, u32::MAX), 1000).is_empty());
}

#[test]
fn test_browser_cancels_stay_under_the_reset_budget() {
    // 1,000 requests answered, and one in five cancelled before its answer.
    let (mut conn, _) = open(Config::new());
    for i in 0..1000u32 {
        let id = 2 * i + 1;
        let mut c = Client::bare();
        c.get(id, "/");
        if i % 5 == 0 {
            c.frame(&Frame::RstStream {
                stream: sid(id),
                code: ErrorCode::CANCEL,
            });
        }
        let evs = run(&mut conn, &c.take());
        assert!(
            !evs.iter().any(|e| matches!(e, Ev::Error(_))),
            "{i}: {evs:?}"
        );
        if i % 5 != 0 {
            assert_eq!(
                conn.send_headers(sid(id), crate::status::NO_CONTENT, &[], true),
                Ok(ResponsePlan::Ended)
            );
        }
        let n = conn.output().len();
        conn.consume_output(n);
    }
}

/// Provoked resets ("MadeYouReset"): frames that make the server reset the
/// stream itself, here a zero WINDOW_UPDATE.
#[test]
fn test_attack_provoked_resets() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        for i in 0..1000u32 {
            let id = 2 * i + 1;
            c.get(id, "/");
            c.wire
                .extend_from_slice(&[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            // The stream identifier is bytes 5 to 8 of the 13-byte frame.
            let at = c.wire.len() - 8;
            c.wire[at..at + 4].copy_from_slice(&id.to_be_bytes());
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_) | Ev::ResetsSpent));
        evs
    };
    assert_eq!(attack(Config::new()), NO_MORE);
    assert!(attack(Config::new().reset_budget(u32::MAX, u32::MAX)).is_empty());
}

#[test]
fn test_attack_continuation_flood() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        c.frame(&Frame::Headers {
            stream: sid(1),
            end_stream: true,
            end_headers: false,
            priority: None,
            fragment: b"",
            padding: None,
        });
        for _ in 0..10_000 {
            c.frame(&Frame::Continuation {
                stream: sid(1),
                end_headers: false,
                fragment: b"",
            });
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        evs
    };
    assert_eq!(
        attack(Config::new()),
        [Ev::Error(ConnErrorKind::ContinuationFlood)]
    );
    assert!(attack(Config::new().max_continuations(u32::MAX)).is_empty());
}

#[test]
fn test_attack_header_block_too_large() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        let junk = vec![0x82u8; 16_000];
        c.frame(&Frame::Headers {
            stream: sid(1),
            end_stream: true,
            end_headers: false,
            priority: None,
            fragment: &junk,
            padding: None,
        });
        for _ in 0..10 {
            c.frame(&Frame::Continuation {
                stream: sid(1),
                end_headers: false,
                fragment: &junk,
            });
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        evs
    };
    assert_eq!(
        attack(Config::new()),
        [Ev::Error(ConnErrorKind::HeaderBlockTooLarge)]
    );
    assert!(attack(Config::new().try_max_header_block(u32::MAX).unwrap()).is_empty());
}

#[test]
fn test_attack_hpack_bomb_is_oversized() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    // A 4,000-byte entry, then index 62 a thousand times in one block.
    let mut block = vec![0x40, 0x01, b'x', 0x7f, 0xf9, 0x1d];
    block.resize(block.len() + 3960, b'v');
    block.extend_from_slice(&[0xbe; 1000]);
    c.frame(&Frame::Headers {
        stream: sid(1),
        end_stream: true,
        end_headers: true,
        priority: None,
        fragment: &block,
        padding: None,
    });
    let evs = run_refusing(&mut conn, &c.take());
    assert_eq!(
        evs,
        [Ev::Oversized {
            stream: 1,
            reason: Rejection::OverLimit(OverLimit::header_list(
                conn.config.get_max_header_list_size()
            )),
            end: true
        }]
    );
    let out = reader.read(&mut conn);
    assert!(matches!(&out[0], Out::Headers { fields, .. } if fields[0].1 == "431"));
}

fn control_flood(config: Config, frame: &Frame<'_>, count: usize) -> Vec<Ev> {
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    for _ in 0..count {
        c.frame(frame);
    }
    // The flood is fed in pieces with the output read between them, so the
    // unread-answer budget is not what stops it.
    let wire = c.take();
    let mut evs = vec![];
    for piece in wire.chunks(4096) {
        evs.extend(run(&mut conn, piece));
        let n = conn.output().len();
        conn.consume_output(n);
        if evs.iter().any(|e| matches!(e, Ev::Error(_))) {
            break;
        }
    }
    evs.retain(|e| matches!(e, Ev::Error(_)));
    evs
}

#[test]
fn test_attack_ping_flood() {
    let ping = Frame::Ping {
        ack: false,
        payload: [0; 8],
    };
    assert_eq!(
        control_flood(Config::new(), &ping, 20_000),
        [Ev::Error(ConnErrorKind::ControlFlood)]
    );
    assert!(
        control_flood(
            Config::new().control_budget(u32::MAX, u32::MAX),
            &ping,
            20_000
        )
        .is_empty()
    );
}

#[test]
fn test_attack_settings_flood() {
    let settings = Frame::Settings(Settings::from_payload(&[0, 3, 0, 0, 0, 100]).unwrap());
    assert_eq!(
        control_flood(Config::new(), &settings, 20_000),
        [Ev::Error(ConnErrorKind::ControlFlood)]
    );
    assert!(
        control_flood(
            Config::new().control_budget(u32::MAX, u32::MAX),
            &settings,
            20_000
        )
        .is_empty()
    );
}

#[test]
fn test_attack_empty_data_flood() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        c.post(1, &[]);
        for _ in 0..20_000 {
            c.data(1, b"", false);
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        evs
    };
    assert_eq!(
        attack(Config::new()),
        [Ev::Error(ConnErrorKind::ControlFlood)]
    );
    assert!(attack(Config::new().control_budget(u32::MAX, u32::MAX)).is_empty());
}

#[test]
fn test_attack_ping_without_reading() {
    let attack = |config: Config| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        for _ in 0..5000 {
            c.frame(&Frame::Ping {
                ack: false,
                payload: [0; 8],
            });
        }
        // Nothing is read from the output.
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        (evs, conn.output().len())
    };
    // With the control budget on, it stops the flood first; off, the
    // unread answers are what stop it.
    assert_eq!(
        attack(Config::new()).0,
        [Ev::Error(ConnErrorKind::ControlFlood)]
    );
    let no_control = Config::new().control_budget(u32::MAX, u32::MAX);
    let (evs, out) = attack(no_control);
    assert_eq!(evs, [Ev::Error(ConnErrorKind::OutputBacklog)]);
    assert!(out < 1100 * 17 + 100, "{out}");
    let (evs, out) = attack(no_control.try_max_unread_answers(u32::MAX).unwrap());
    assert!(evs.is_empty());
    assert!(out >= 5000 * 17);
}

#[test]
fn test_attack_stream_exhaustion_is_refused_not_queued() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    for i in 0..150u32 {
        c.get(2 * i + 1, "/");
    }
    let evs = run(&mut conn, &c.take());
    let requests = evs
        .iter()
        .filter(|e| matches!(e, Ev::Request { .. }))
        .count();
    let refused = evs
        .iter()
        .filter(|e| {
            matches!(
                e,
                Ev::Rejected {
                    reason: Rejection::TooManyStreams,
                    ..
                }
            )
        })
        .count();
    assert_eq!((requests, refused), (100, 50));
    assert_eq!(conn.open_streams(), 100);
}

#[test]
fn test_abuse_errors_are_marked() {
    let e = ConnError::new(ConnErrorKind::ControlFlood);
    assert!(e.is_abuse());
    assert_eq!(e.code(), ErrorCode::ENHANCE_YOUR_CALM);
    assert!(!ConnError::new(ConnErrorKind::FlowControl).is_abuse());
}

// ---- Priorities (RFC 9218).

fn priorities(conn: &mut ServerConn, wire: &[u8]) -> Vec<(u32, PriorityParams, bool)> {
    let _ = conn.feed(wire);
    let mut got = vec![];
    while let Some(e) = conn.poll().unwrap() {
        match e {
            Event::Request {
                stream, priority, ..
            } => got.push((stream.value(), priority, true)),
            Event::Priority { stream, priority } => got.push((stream.value(), priority, false)),
            _ => {}
        }
    }
    got
}

fn pp(urgency: u8, incremental: bool) -> PriorityParams {
    PriorityParams {
        urgency,
        incremental,
    }
}

/// Not all of its fields are there, and one that is missing could change what the
/// others say. An update that came before is whole.
#[test]
fn an_oversized_request_has_the_priority_that_is_known() {
    let big = [b'a'; 300];
    for updated in [false, true] {
        let (mut conn, _) = open(Config::new().try_max_header_list_size(300).unwrap());
        let mut c = Client::bare();
        if updated {
            c.frame(&Frame::PriorityUpdate {
                prioritized: sid(1),
                field: b"u=5",
            });
        }
        get_with(&mut c, 1, &[(b"priority", b"u=1"), (b"x-big", &big)]);
        let want = if updated {
            pp(5, false)
        } else {
            PriorityParams::default()
        };
        assert_eq!(priorities(&mut conn, &c.take()), [(1, want, true)]);
        assert_eq!(conn.priority(sid(1)), Some(want));
    }
}

fn get_with(c: &mut Client, stream: u32, extra: &[(&[u8], &[u8])]) {
    let mut f: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a"),
        (b":path", b"/"),
    ];
    f.extend_from_slice(extra);
    c.headers(stream, &f, true);
}

#[test]
fn test_priority_field_and_defaults() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    get_with(&mut c, 1, &[(b"priority", b"u=1, i")]);
    get_with(&mut c, 3, &[]);
    // Two fields are one dictionary.
    get_with(&mut c, 5, &[(b"priority", b"u=6"), (b"priority", b"i")]);
    // Not a dictionary: the defaults.
    get_with(&mut c, 7, &[(b"priority", b"u=1,")]);
    assert_eq!(
        priorities(&mut conn, &c.take()),
        [
            (1, pp(1, true), true),
            (3, pp(3, false), true),
            (5, pp(6, true), true),
            (7, pp(3, false), true)
        ]
    );
    assert_eq!(conn.priority(sid(1)), Some(pp(1, true)));
    assert_eq!(conn.priority(sid(99)), None);
}

#[test]
fn test_priority_update_for_open_and_idle_streams() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    get_with(&mut c, 1, &[(b"priority", b"u=5")]);
    c.frame(&Frame::PriorityUpdate {
        prioritized: sid(1),
        field: b"u=0",
    });
    // Before stream 3 opens: it wins over the field.
    c.frame(&Frame::PriorityUpdate {
        prioritized: sid(3),
        field: b"u=2, i",
    });
    get_with(&mut c, 3, &[(b"priority", b"u=7")]);
    // Not a dictionary: ignored, no event.
    c.frame(&Frame::PriorityUpdate {
        prioritized: sid(1),
        field: b"u=",
    });
    assert_eq!(
        priorities(&mut conn, &c.take()),
        [
            (1, pp(5, false), true),
            (1, pp(0, false), false),
            (3, pp(2, true), true)
        ]
    );
    assert_eq!(conn.priority(sid(1)), Some(pp(0, false)));
}

#[test]
fn test_priority_update_for_a_push_stream_is_an_error() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    c.frame(&Frame::PriorityUpdate {
        prioritized: sid(2),
        field: b"u=1",
    });
    assert_eq!(
        run(&mut conn, &c.take()),
        [Ev::Error(ConnErrorKind::Protocol(Violation::BadStreamId {
            stream: sid(2)
        }))]
    );
}

#[test]
fn test_pending_priority_updates_are_bounded() {
    let (mut conn, _) = open(Config::new().try_max_concurrent_streams(2).unwrap());
    let mut c = Client::bare();
    for id in [101u32, 103, 105] {
        c.frame(&Frame::PriorityUpdate {
            prioritized: sid(id),
            field: b"u=0",
        });
    }
    let _ = run(&mut conn, &c.take());
    assert_eq!(conn.pending_priority.len(), 2);
    // Opening stream 103 drops the update for 101, which can never open.
    let mut c = Client::bare();
    get_with(&mut c, 103, &[]);
    assert_eq!(
        priorities(&mut conn, &c.take()),
        [(103, pp(0, false), true)]
    );
    assert!(conn.pending_priority.is_empty());
}

const WS: [(&[u8], &[u8]); 5] = [
    (b":method", b"CONNECT"),
    (b":protocol", b"websocket"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
    (b":path", b"/chat?room=1"),
];

fn without(name: &[u8]) -> Vec<(&'static [u8], &'static [u8])> {
    WS.iter().copied().filter(|(n, _)| *n != name).collect()
}

#[test]
fn test_extended_connect_is_off_by_default() {
    let mut conn = ServerConn::new(Config::new());
    let out = Reader::new().read(&mut conn);
    let Out::Settings { params, .. } = &out[0] else {
        panic!("{out:?}")
    };
    assert!(params.iter().all(|(id, _)| *id != 0x8), "{params:?}");
    let (mut conn, mut reader) = open(Config::new());
    let evs = run(&mut conn, &Client::bare().headers(1, &WS, false).take());
    assert_eq!(
        evs,
        [Ev::Rejected {
            stream: 1,
            reason: Rejection::Malformed(Malformed::UnknownPseudo)
        }]
    );
    assert_eq!(
        reader.read(&mut conn),
        [Out::Rst {
            stream: 1,
            code: ErrorCode::PROTOCOL_ERROR
        }]
    );
}

#[test]
fn connect_data_requires_a_successful_response() {
    let plain: [(&[u8], &[u8]); 2] = [(b":method", b"CONNECT"), (b":authority", b"a.example:443")];
    for fields in [&plain[..], &WS[..]] {
        for status in [
            None,
            Some(crate::status::EARLY_HINTS),
            Some(crate::status::FORBIDDEN),
        ] {
            let (mut conn, _) = open(Config::new().connect_protocol(true));
            let mut c = Client::bare();
            let events = run(&mut conn, &c.headers(1, fields, false).take());
            assert!(matches!(events.as_slice(), [Ev::Request { .. }]));
            if let Some(status) = status {
                assert!(conn.send_headers(sid(1), status, &[], false).is_ok());
            }
            assert_eq!(
                run(&mut conn, &c.data(1, b"pending", true).take()),
                [Ev::Reset {
                    stream: 1,
                    cause: ResetCause::Local(StreamError::BodyLength),
                    unprocessed: false,
                }]
            );
        }
    }
}

#[test]
fn a_tunnel_can_end_in_just_the_sending_direction() {
    let (mut conn, mut reader) = open(Config::new());
    let plain: [(&[u8], &[u8]); 2] = [(b":method", b"CONNECT"), (b":authority", b"a.example:443")];
    let _ = run(&mut conn, &Client::bare().headers(1, &plain, false).take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], true),
        Ok(ResponsePlan::Ended)
    );
    assert!(matches!(
        reader.read(&mut conn).as_slice(),
        [Out::Headers { end: true, .. }]
    ));
    assert_eq!(conn.send_data(sid(1), b"x", true), Err(SendError::Ended));
    assert_eq!(
        run(&mut conn, &Client::bare().data(1, b"in", true).take()),
        [Ev::Data {
            stream: 1,
            data: b"in".to_vec(),
            end: true
        }]
    );
    assert_eq!(conn.open_streams(), 0);
}

#[test]
fn test_extended_connect_opens_a_tunnel() {
    let config = Config::new().connect_protocol(true);
    let mut conn = ServerConn::new(config);
    let out = Reader::new().read(&mut conn);
    let Out::Settings { params, .. } = &out[0] else {
        panic!("{out:?}")
    };
    assert!(params.contains(&(0x8, 1)), "{params:?}");

    let (mut conn, mut reader) = open(config);
    let mut c = Client::bare();
    c.headers(1, &WS, false);
    let mut evs = vec![];
    conn.feed(&c.take());
    while let Some(e) = conn.poll().unwrap() {
        if let Event::Request {
            stream,
            request: Ok(ReceivedRequest { head, scheme, .. }),
            end_stream,
            ..
        } = &e
        {
            let h = head.view();
            assert_eq!(h.method_str(), "GET");
            assert_eq!(h.path(), "/chat");
            assert_eq!(h.framing(), crate::BodyFraming::None);
            assert_eq!(h.query(), Some("room=1"));
            assert_eq!(h.host(), Some("example.com"));
            assert_eq!(*scheme, Some(Scheme::Https));
            assert!(!end_stream);
            assert_eq!(stream.value(), 1);
        }
        evs.push(own(e));
    }
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(conn.protocol(sid(1)), Some(&b"websocket"[..]));

    // The synthesized GET must not hide CONNECT response semantics.
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"0")],
            false
        ),
        Err(SendError::Field(Malformed::ContentLength))
    );
    // The 2xx head, then DATA both ways until each side ends.
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], false),
        Ok(ResponsePlan::Tunnel)
    );
    assert_eq!(conn.send_data(sid(1), b"from server", false), Ok(11));
    let evs = run(
        &mut conn,
        &Client::bare().data(1, b"from client", false).take(),
    );
    assert_eq!(
        evs,
        [Ev::Data {
            stream: 1,
            data: b"from client".to_vec(),
            end: false
        }]
    );
    conn.release(sid(1), 11);
    let evs = run(&mut conn, &Client::bare().data(1, b"", true).take());
    assert_eq!(
        evs,
        [Ev::Data {
            stream: 1,
            data: vec![],
            end: true
        }]
    );
    assert_eq!(conn.send_data(sid(1), b"bye", true), Ok(3));
    let out = reader.read(&mut conn);
    assert_eq!(
        out[0],
        Out::Headers {
            stream: 1,
            end: false,
            fields: vec![(":status".into(), "200".into())]
        }
    );
    assert!(out.contains(&Out::Data {
        stream: 1,
        len: 11,
        end: false
    }));
    assert!(out.contains(&Out::Data {
        stream: 1,
        len: 3,
        end: true
    }));
    assert_eq!(conn.open_streams(), 0);
    assert_eq!(conn.protocol(sid(1)), None);
}

#[test]
fn test_extended_connect_rules() {
    let config = Config::new().connect_protocol(true);
    let not_connect: Vec<(&[u8], &[u8])> = WS
        .iter()
        .map(|&(n, v)| {
            if n == b":method" {
                (n, &b"GET"[..])
            } else {
                (n, v)
            }
        })
        .collect();
    let not_token: Vec<(&[u8], &[u8])> = WS
        .iter()
        .map(|&(n, v)| {
            if n == b":protocol" {
                (n, &b"web socket"[..])
            } else {
                (n, v)
            }
        })
        .collect();
    let empty: Vec<(&[u8], &[u8])> = WS
        .iter()
        .map(|&(n, v)| {
            if n == b":protocol" {
                (n, &b""[..])
            } else {
                (n, v)
            }
        })
        .collect();
    let star: Vec<(&[u8], &[u8])> = WS
        .iter()
        .map(|&(n, v)| {
            if n == b":path" {
                (n, &b"*"[..])
            } else {
                (n, v)
            }
        })
        .collect();
    let mut host_only = without(b":authority");
    host_only.push((b"host", b"example.com"));
    type Fields<'a> = &'a [(&'a [u8], &'a [u8])];
    let mut with_content = WS.to_vec();
    with_content.push((b"content-length", b"1"));
    let cases: [(Fields<'_>, Malformed); 9] = [
        (&with_content, Malformed::ContentLength),
        (&without(b":authority"), Malformed::MissingPseudo),
        (&host_only, Malformed::MissingPseudo),
        (&without(b":path"), Malformed::MissingPseudo),
        (&without(b":scheme"), Malformed::MissingPseudo),
        (&not_connect, Malformed::Protocol),
        (&not_token, Malformed::Protocol),
        (&empty, Malformed::Protocol),
        (&star, Malformed::Path),
    ];
    for (fields, want) in cases {
        let (mut conn, _) = open(config);
        let evs = run(&mut conn, &Client::bare().headers(1, fields, false).take());
        assert_eq!(
            evs,
            [Ev::Rejected {
                stream: 1,
                reason: Rejection::Malformed(want)
            }],
            "{fields:?}"
        );
    }
    // A plain CONNECT is unchanged with the setting on.
    let (mut conn, _) = open(config);
    let plain: [(&[u8], &[u8]); 2] = [(b":method", b"CONNECT"), (b":authority", b"a.example:443")];
    let evs = run(&mut conn, &Client::bare().headers(1, &plain, false).take());
    assert_eq!(
        evs,
        [Ev::Request {
            stream: 1,
            path: "a.example:443".into(),
            end: false
        }]
    );
    assert_eq!(conn.protocol(sid(1)), None);
}

/// A client that gives window back for every DATA frame, on many streams
/// at once, sends some of those updates after the streams closed. They
/// answer this side's DATA frames, and are weighed against them.
#[test]
fn test_late_window_updates_after_a_close_are_not_a_flood() {
    let late = |config: Config, updates: usize| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        for i in 0..20u32 {
            c.get(1 + 2 * i, "/");
        }
        let evs = run(&mut conn, &c.take());
        assert_eq!(evs.len(), 20);
        for i in 0..20u32 {
            let s = sid(1 + 2 * i);
            assert_eq!(
                conn.send_headers(s, crate::status::OK, &[], false),
                Ok(ResponsePlan::Body)
            );
            for n in 0..4 {
                assert_eq!(conn.send_data(s, &[b'x'; 100], n == 3), Ok(100));
            }
        }
        assert_eq!(conn.open_streams(), 0);
        let mut c = Client::bare();
        for i in 0..updates {
            let stream = 1 + 2 * u32::try_from(i % 20).unwrap();
            c.frame(&Frame::WindowUpdate {
                stream: sid(stream),
                increment: 100,
            });
        }
        let mut evs = run(&mut conn, &c.take());
        evs.retain(|e| matches!(e, Ev::Error(_)));
        evs
    };
    // One update for each DATA frame: within a strict budget.
    assert!(late(Config::new().control_budget(10, 1), 80).is_empty());
    // A flood of them still ends the connection.
    assert_eq!(
        late(Config::new(), 20_000),
        [Ev::Error(ConnErrorKind::ControlFlood)]
    );
}

/// What the answer to an oversized request adds to the table is there for the
/// next response, and what the request adds for the next request.
#[test]
fn an_answered_431_keeps_the_tables_in_step() {
    for end in [true, false] {
        let (mut conn, mut reader) = open(Config::new().try_max_header_list_size(250).unwrap());
        let mut c = Client::bare();
        let mut wire = vec![];
        let size = SettingId::HEADER_TABLE_SIZE;
        frame::settings_frame(&[(size, 0), (size, 100)], 16_384, &mut wire).unwrap();
        assert!(run(&mut conn, &wire).is_empty());
        let _ = reader.read(&mut conn);
        // From here the first block must begin with an update.
        reader.dec.set_max_size(100);
        // Both updates and the status added, then its entry by index.
        let blocks: [&[u8]; 2] = [b"\x20\x3f\x45\x48\x03431", b"\xbe"];
        for (stream, block) in [1, 3].into_iter().zip(blocks) {
            let big = [b'a'; 300];
            let late: (&[u8], &[u8]) = (b"x-late", b"1");
            let fields = [(&b":method"[..], &b"GET"[..]), (b"x-big", &big), late];
            let evs = run_refusing(&mut conn, &c.headers(stream, &fields, end).take());
            assert_eq!(
                evs,
                [Ev::Oversized {
                    stream,
                    reason: Rejection::OverLimit(OverLimit::header_list(250)),
                    end
                }]
            );
            let Decoded::Frame {
                frame: Frame::Headers { fragment, .. },
                ..
            } = frame::decode(conn.output(), 16_384).unwrap()
            else {
                panic!("no response head")
            };
            assert_eq!(fragment, block);
            let mut want = vec![Out::Headers {
                stream,
                end: true,
                fields: vec![(":status".into(), "431".into())],
            }];
            if !end {
                want.push(Out::Rst {
                    stream,
                    code: ErrorCode::NO_ERROR,
                });
            }
            assert_eq!(reader.read(&mut conn), want);
            assert_eq!(reader.dec.table_size(), conn.encoder.table_size());
            assert_eq!(conn.encoder.table_size(), 42);
        }
        assert_eq!(c.block(&[(b"x-late", b"1")]).len(), 1, "an index");
        c.post(5, &[(b"x-late", b"1")]);
        let wire = c.take();
        assert_eq!(conn.feed(&wire), wire.len());
        let Ok(Some(Event::Request { request, .. })) = conn.poll() else {
            panic!("no request")
        };
        assert_eq!(request.unwrap().fields.get("x-late"), Some(&b"1"[..]));
        assert!(conn.poll().unwrap().is_none());
        assert_eq!(
            conn.send_headers(
                sid(5),
                crate::status::OK,
                &[HeaderField::new(b"x-a", b"1")],
                true,
            ),
            Ok(ResponsePlan::Ended)
        );
        assert_eq!(
            reader.read(&mut conn),
            [Out::Headers {
                stream: 5,
                end: true,
                fields: vec![(":status".into(), "200".into()), ("x-a".into(), "1".into())]
            }]
        );
        assert_eq!(reader.dec.table_size(), conn.encoder.table_size());
    }
}

/// The request event lends the section as it arrived: the order, the marks
/// (on pseudo-fields too), and the fields the HTTP/1.1 rendering merges.
#[test]
fn test_request_event_lends_the_received_section() {
    let sent = [
        HeaderField::new(b":method", b"POST"),
        HeaderField::sensitive(b":path", b"/"),
        HeaderField::new(b":scheme", b"https"),
        HeaderField::sensitive(b":authority", b"example.com"),
        HeaderField::sensitive(b"cookie", b"a=1"),
        HeaderField::new(b"host", b"Example.com"),
        HeaderField::sensitive(b"x-private", b"1"),
        HeaderField::sensitive(b"cookie", b"b=2"),
        HeaderField::new(b"x-private", b"2"),
    ];
    let mut client = Client::new();
    let mut block = vec![];
    client.enc.encode(sent, &mut block);
    client.frame(&Frame::Headers {
        stream: sid(1),
        end_stream: false,
        end_headers: true,
        priority: None,
        fragment: &block,
        padding: None,
    });
    let mut conn = ServerConn::new(Config::new());
    let wire = client.take();
    assert_eq!(conn.feed(&wire), wire.len());
    let Ok(Some(Event::Request { request, .. })) = conn.poll() else {
        panic!("no request")
    };
    let ReceivedRequest { head, fields, .. } = request.unwrap();
    assert_eq!(fields.iter().collect::<Vec<_>>(), sent);
    let rendered: Vec<(&str, &[u8])> = head.view().headers().collect();
    assert_eq!(
        rendered,
        [
            ("host", &b"example.com"[..]),
            ("x-private", b"1"),
            ("x-private", b"2"),
            ("cookie", b"a=1; b=2"),
            ("transfer-encoding", b"chunked"),
        ]
    );
}

/// Each request event lends its own section, whatever arrived with it: here
/// an oversized request, one split over `CONTINUATION`, its body, and another.
#[test]
fn test_each_request_event_lends_its_own_section() {
    let mut client = Client::new();
    let mut fields = request("GET", "/big");
    fields.push(("x-pad".into(), "p".repeat(600)));
    let big: Vec<(&[u8], &[u8])> = fields
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    client.headers(1, &big, true);
    let post = request("POST", "/split");
    let mut split: Vec<(&[u8], &[u8])> = post
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    split.push((b"x-id", b"3"));
    let block = client.block(&split);
    let (first, rest) = block.split_at(block.len() / 2);
    client
        .frame(&Frame::Headers {
            stream: sid(3),
            end_stream: false,
            end_headers: false,
            priority: None,
            fragment: first,
            padding: None,
        })
        .frame(&Frame::Continuation {
            stream: sid(3),
            end_headers: true,
            fragment: rest,
        })
        .data(3, b"hi", true)
        .get(5, "/last");
    let wire = client.take();
    let mut conn = ServerConn::new(Config::new().try_max_header_list_size(500).unwrap());
    assert_eq!(conn.feed(&wire), wire.len());
    let mut seen = vec![];
    while let Some(event) = conn.poll().unwrap() {
        seen.push(match event {
            Event::Request {
                stream, request, ..
            } => match request {
                Ok(ReceivedRequest { fields, .. }) => format!(
                    "{} {} {}",
                    stream.value(),
                    String::from_utf8_lossy(fields.get(":path").unwrap()),
                    fields.len()
                ),
                Err(_) => format!("{} oversized", stream.value()),
            },
            Event::Data { stream, .. } => format!("{} data", stream.value()),
            other => panic!("{other:?}"),
        });
    }
    assert_eq!(seen, ["1 oversized", "3 /split 5", "3 data", "5 /last 4"]);
}

#[test]
fn shutdown_during_partial_preface_keeps_reading_it() {
    let mut conn = ServerConn::new(Config::new());
    let wire = Client::new().get(1, "/").take();
    assert!(run(&mut conn, &wire[..7]).is_empty());
    conn.shutdown();
    assert!(matches!(
        run(&mut conn, &wire[7..]).as_slice(),
        [Ev::Request { stream: 1, .. }]
    ));
}

#[test]
fn drain_discards_whole_exchanges_above_the_cutoff() {
    let (mut conn, mut reader) = open(Config::new().try_connection_window(65535).unwrap());
    let mut c = Client::bare();
    run(&mut conn, &c.get(1, "/").take());
    conn.shutdown();
    c.frame(&Frame::Ping {
        ack: true,
        payload: SHUTDOWN_PING,
    });
    c.post(3, &[])
        .data(3, &[1; 16384], false)
        .data(3, &[2; 16384], false)
        .headers(3, &[(b"x-trailer", b"value")], true);
    assert!(run(&mut conn, &c.take()).is_empty());
    assert!(reader.read(&mut conn).contains(&Out::Window {
        stream: 0,
        inc: 32768
    }));
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], true),
        Ok(ResponsePlan::Ended)
    );
    assert!(conn.is_done());
}

#[test]
fn draining_output_wakes_a_partial_write() {
    let (mut conn, mut reader) = open(Config::new().try_max_output(12).unwrap());
    run(&mut conn, &Client::bare().get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    reader.read(&mut conn);
    assert_eq!(conn.send_data(sid(1), b"abcdef", true), Ok(3));
    assert_eq!(conn.output().len(), 12);
    conn.consume_output(9);
    assert!(conn.poll().unwrap().is_none());
    conn.consume_output(1);
    assert!(matches!(conn.poll().unwrap(), Some(Event::Writable { stream }) if stream == sid(1)));
    assert!(conn.poll().unwrap().is_none());
    conn.consume_output(2);
    assert_eq!(conn.send_data(sid(1), b"def", true), Ok(3));
    assert_eq!(conn.open_streams(), 0);
}

#[test]
fn an_increased_header_table_limit_takes_effect_on_ack() {
    for ack in [false, true] {
        let (mut conn, _) = open(Config::new().try_header_table_size(8192).unwrap());
        let mut c = Client::bare();
        if ack {
            c.frame(&Frame::Settings(Settings::ack()));
        }
        c.enc = Encoder::new(8192);
        c.enc.set_peer_max_size(8192);
        let events = run(&mut conn, &c.get(1, "/").take());
        if ack {
            assert!(matches!(events.as_slice(), [Ev::Request { .. }]));
        } else {
            assert!(matches!(
                events.as_slice(),
                [Ev::Error(ConnErrorKind::Hpack(
                    crate::h2::HpackError::SizeUpdateTooLarge {
                        size: 8192,
                        max: 4096
                    }
                ))]
            ));
        }
    }
}

/// The output takes one byte at a time, and each stream has always more.
#[test]
fn a_stream_that_is_always_ready_leaves_the_others_their_turn() {
    let (mut conn, mut reader) = open(Config::new().try_max_output(10).unwrap());
    let mut c = Client::bare();
    run(&mut conn, &c.get(1, "/a").get(3, "/b").get(5, "/c").take());
    for id in [1, 3, 5] {
        assert_eq!(
            conn.send_headers(sid(id), crate::status::OK, &[], false),
            Ok(ResponsePlan::Body)
        );
        assert_eq!(conn.send_data(sid(id), b"xy", false), Ok(0));
    }
    let mut turns = vec![];
    for _ in 0..6 {
        reader.read(&mut conn);
        let Some(Event::Writable { stream }) = conn.poll().unwrap() else {
            panic!("no stream can write")
        };
        assert_eq!(conn.send_data(stream, b"xy", false), Ok(1));
        turns.push(stream.value());
    }
    assert_eq!(turns, [1, 3, 5, 1, 3, 5]);
}

/// Nobody opens an even stream here, so none is ever closed either, whatever
/// the client opened after it.
#[test]
fn a_frame_on_an_even_stream_is_on_an_idle_one() {
    let idle = |kind| {
        ConnErrorKind::Protocol(Violation::IdleStream {
            kind,
            stream: sid(2),
        })
    };
    let cases = [
        (
            Frame::Data {
                stream: sid(2),
                end_stream: false,
                data: b"x",
                padding: None,
            },
            idle(frame::FrameType::DATA),
        ),
        (
            Frame::RstStream {
                stream: sid(2),
                code: ErrorCode::CANCEL,
            },
            idle(frame::FrameType::RST_STREAM),
        ),
        (
            Frame::WindowUpdate {
                stream: sid(2),
                increment: 1,
            },
            idle(frame::FrameType::WINDOW_UPDATE),
        ),
    ];
    for (frame, want) in cases {
        let (mut conn, _) = open(Config::new());
        let wire = Client::bare().get(3, "/").frame(&frame).take();
        assert_eq!(run(&mut conn, &wire).last(), Some(&Ev::Error(want)));
    }
    let (mut conn, _) = open(Config::new());
    let wire = Client::bare().get(3, "/").get(2, "/").take();
    let even = Violation::BadStreamId { stream: sid(2) };
    assert_eq!(
        run(&mut conn, &wire).last(),
        Some(&Ev::Error(ConnErrorKind::Protocol(even)))
    );
}

/// `RST_STREAM` must not go out for a stream that was never opened, and a
/// client that gets one ends the connection.
#[test]
fn a_bad_priority_on_an_idle_stream_ends_the_connection() {
    for (payload, want) in [
        (
            &[0u8, 0, 0, 7, 0][..],
            FrameError::SelfDependency { stream: sid(7) },
        ),
        (
            &[0u8, 0, 0, 0][..],
            FrameError::BadLength {
                kind: frame::FrameType::PRIORITY,
                len: 4,
            },
        ),
    ] {
        let mut wire = vec![0, 0, u8::try_from(payload.len()).unwrap(), 2, 0, 0, 0, 0, 7];
        wire.extend_from_slice(payload);
        let (mut conn, mut reader) = open(Config::new());
        assert_eq!(
            run(&mut conn, &wire),
            [Ev::Error(ConnErrorKind::Frame(want))]
        );
        let code = want.code();
        assert_eq!(reader.read(&mut conn), [Out::GoAway { last: 0, code }]);

        // On an open stream it is an error of that stream alone.
        let (mut conn, mut reader) = open(Config::new());
        let evs = run(&mut conn, &Client::bare().get(7, "/").take());
        assert_eq!(evs.len(), 1);
        assert_eq!(
            run(&mut conn, &wire),
            [Ev::Reset {
                stream: 7,
                cause: ResetCause::Local(StreamError::Frame(want)),
                unprocessed: false
            }]
        );
        assert_eq!(reader.read(&mut conn), [Out::Rst { stream: 7, code }]);
    }
}

#[test]
fn data_on_its_way_when_its_stream_is_reset_is_no_flood() {
    let (mut conn, _) = open(Config::new().try_stream_window(65_535).unwrap());
    let mut c = Client::bare();
    run(&mut conn, &c.post(1, &[]).take());
    conn.reset(sid(1), ErrorCode::CANCEL);
    // More frames than there is credit for, and then the rest of the window.
    let wire = c.data(1, b"x", false).take().repeat(2000);
    assert!(run(&mut conn, &wire).is_empty());
    for _ in 0..3 {
        c.data(1, &[0; 16_384], false);
    }
    let left = vec![0u8; 65_535 - 2000 - 3 * 16_384];
    assert!(run(&mut conn, &c.data(1, &left, false).take()).is_empty());
    // Past it the client is at fault.
    let wire = c.data(1, b"x", false).take().repeat(1001);
    assert_eq!(
        run(&mut conn, &wire),
        [Ev::Error(ConnErrorKind::ControlFlood)]
    );
}

/// The output never runs empty here, as during a long download.
#[test]
fn an_answer_that_was_read_no_longer_counts() {
    let config = Config::new()
        .control_budget(u32::MAX, u32::MAX)
        .try_max_unread_answers(2)
        .unwrap();
    let (mut conn, _) = open(config);
    let ping = Client::bare()
        .frame(&Frame::Ping {
            ack: false,
            payload: [0; 8],
        })
        .take();
    assert!(run(&mut conn, &ping.repeat(2)).is_empty());
    for _ in 0..10 {
        conn.consume_output(ping.len());
        assert!(run(&mut conn, &ping).is_empty());
        assert_eq!(conn.output().len(), 2 * ping.len());
    }
    // Not quite read.
    conn.consume_output(ping.len() - 1);
    assert_eq!(
        run(&mut conn, &ping),
        [Ev::Error(ConnErrorKind::OutputBacklog)]
    );
}

/// A client that sends requests and reads no response, which each end their
/// stream at once. It can wait for that end or give each stream up itself.
#[test]
fn test_attack_requests_without_reading() {
    let attack = |give_up: bool| {
        let (mut conn, _) = open(Config::new());
        let mut c = Client::bare();
        for i in 0..20_000u32 {
            let id = 2 * i + 1;
            let evs = run(&mut conn, &c.get(id, "/").take());
            if let Some(Ev::Error(e)) = evs.last() {
                return (*e, conn.output().len());
            }
            if conn.open_streams() == 1 {
                assert_eq!(
                    conn.send_headers(sid(id), crate::status::NO_CONTENT, &[], true),
                    Ok(ResponsePlan::Ended)
                );
            }
            if give_up {
                c.frame(&Frame::RstStream {
                    stream: sid(id),
                    code: ErrorCode::CANCEL,
                });
            }
        }
        panic!("the output grew to {}", conn.output().len())
    };
    let (error, out) = attack(false);
    assert_eq!(error, ConnErrorKind::ControlFlood);
    assert!(out < 20_000, "{out}");
    let (error, out) = attack(true);
    assert_eq!(error, ConnErrorKind::OutputBacklog);
    assert!(out < 20_000, "{out}");
}

/// The client counts a stream until it reads its end or resets it, and so
/// does the server.
#[test]
fn a_slot_is_free_once_the_client_can_know_it() {
    let (mut conn, mut reader) = open(Config::new().try_max_concurrent_streams(1).unwrap());
    let mut c = Client::bare();
    let refused = |stream| {
        [Ev::Rejected {
            stream,
            reason: Rejection::TooManyStreams,
        }]
    };
    let request = |stream| {
        [Ev::Request {
            stream,
            path: "/".into(),
            end: true,
        }]
    };
    let answer = |conn: &mut ServerConn, id| {
        assert_eq!(
            conn.send_headers(sid(id), crate::status::NO_CONTENT, &[], true),
            Ok(ResponsePlan::Ended)
        );
        assert_eq!(conn.open_streams(), 0);
    };
    assert_eq!(run(&mut conn, &c.get(1, "/").take()), request(1));
    answer(&mut conn, 1);
    assert_eq!(run(&mut conn, &c.get(3, "/").take()), refused(3));
    reader.read(&mut conn);
    assert_eq!(run(&mut conn, &c.get(5, "/").take()), request(5));
    answer(&mut conn, 5);
    c.frame(&Frame::RstStream {
        stream: sid(5),
        code: ErrorCode::CANCEL,
    });
    assert_eq!(run(&mut conn, &c.get(7, "/").take()), request(7));
    // Also where this side gave the stream up.
    conn.reset(sid(7), ErrorCode::CANCEL);
    assert_eq!(run(&mut conn, &c.get(9, "/").take()), refused(9));
    reader.read(&mut conn);
    assert_eq!(run(&mut conn, &c.get(11, "/").take()), request(11));
}

/// A whole answer to an oversized request earns the client nothing: that is
/// charged as a reset, and is no response completed.
#[test]
fn test_attack_oversized_requests() {
    let (mut conn, _) = open(Config::new().try_max_header_list_size(50).unwrap());
    let mut c = Client::bare();
    let mut evs = vec![];
    for i in 0..1000u32 {
        evs.extend(run_refusing(&mut conn, &c.get(2 * i + 1, "/").take()));
        conn.consume_output(conn.output().len());
        if matches!(evs.last(), Some(Ev::ResetsSpent)) {
            break;
        }
    }
    // The last one had its answer as well.
    assert_eq!(evs.pop(), Some(Ev::ResetsSpent));
    assert_eq!(evs.len(), 201);
    assert!(conn.is_done());
}

/// The connection has them back, the stream does not.
#[test]
fn bytes_that_are_let_go_of_leave_the_window_of_their_stream_alone() {
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .try_connection_window(65_535)
        .unwrap();
    let (mut conn, mut reader) = open(config);
    let mut c = Client::bare();
    c.post(1, &[]);
    run(&mut conn, &c.take());
    let block = [0; 16_384];
    for _ in 0..2 {
        run(&mut conn, &c.data(1, &block, false).take());
    }
    assert!(reader.read(&mut conn).is_empty());
    conn.discard(sid(1), usize::MAX);
    let window = |stream, inc| Out::Window { stream, inc };
    assert_eq!(reader.read(&mut conn), [window(0, 32_768)]);
    // They count once.
    conn.discard(sid(1), 1);
    conn.release(sid(1), 1);
    conn.reset(sid(1), ErrorCode::NO_ERROR);
    assert_eq!(reader.read(&mut conn).len(), 1);
}

/// What nobody reads for now leaves the connection's window alone, and is paid
/// back once, whenever it is read.
#[test]
fn a_parked_body_counts_against_its_own_window_alone() {
    let window = |stream, inc| Out::Window { stream, inc };
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .try_connection_window(65_535)
        .unwrap();
    let block = [0; 16_384];
    let (mut conn, mut reader) = open(config);
    let mut c = Client::bare();
    run(&mut conn, &c.post(1, &[]).post(3, &[]).take());
    run(
        &mut conn,
        &c.data(1, &block, false).data(1, &block, false).take(),
    );
    assert!(reader.read(&mut conn).is_empty());
    // What there is goes back, once, and what still comes.
    conn.set_parked(sid(1), true);
    assert_eq!(reader.read(&mut conn), [window(0, 32_768)]);
    conn.set_parked(sid(1), true);
    run(
        &mut conn,
        &c.data(1, &block, false).data(1, &block[1..], false).take(),
    );
    assert_eq!(reader.read(&mut conn), [window(0, 32_767)]);
    // The other stream has the whole window, and nobody else holds any of it.
    for _ in 0..3 {
        run(&mut conn, &c.data(3, &block, false).take());
    }
    run(&mut conn, &c.data(3, &block[1..], false).take());
    assert_eq!((conn.recv_window, conn.unreleased), (0, 0));
    conn.release(sid(3), usize::MAX);
    let _ = reader.read(&mut conn);
    // Read later, it opens the window of its stream and no other.
    conn.set_parked(sid(1), false);
    conn.release(sid(1), 40_000);
    assert_eq!(reader.read(&mut conn), [window(1, 40_000)]);
    // One read over what was parked and what came since.
    run(&mut conn, &c.data(1, &block, true).take());
    let before = conn.unreleased;
    conn.release(sid(1), 25_535 + 16_384);
    assert_eq!(conn.unreleased, before + 16_384);
    conn.release(sid(1), usize::MAX);
    conn.discard(sid(1), usize::MAX);
    assert_eq!(conn.unreleased, before + 16_384);

    // It is gone, and only what was not parked is given back for that.
    for reset_by_peer in [false, true] {
        let (mut conn, mut reader) = open(config);
        let mut c = Client::bare();
        run(&mut conn, &c.post(1, &[]).data(1, &block, false).take());
        conn.set_parked(sid(1), true);
        conn.set_parked(sid(1), false);
        run(&mut conn, &c.data(1, &[0; 100], false).take());
        assert_eq!(conn.unreleased, 16_384);
        if reset_by_peer {
            run(&mut conn, &rst(1));
        } else {
            conn.reset(sid(1), ErrorCode::CANCEL);
            run(&mut conn, &c.data(1, &[0; 50], true).take());
        }
        let late = if reset_by_peer { 0 } else { 50 };
        assert_eq!(conn.unreleased, 16_484 + late);
        conn.set_parked(sid(1), true);
        conn.release(sid(1), 1);
        assert_eq!(conn.unreleased, 16_484 + late);
        let _ = reader.read(&mut conn);
    }
}

/// The error is that of HTTP/1.1, also if the list is too large to be kept.
#[test]
fn a_request_over_a_limit_of_http1_has_the_error_that_it_has_there() {
    let limits = Limits::new()
        .try_with_max_start_line(64)
        .and_then(|l| l.try_with_max_header_bytes(400))
        .and_then(|l| l.try_with_max_headers(4))
        .and_then(|l| l.try_with_max_field_line(200))
        .unwrap();
    let config = Config::new().request_limits(limits);
    let long = |n| format!("/{}", "p".repeat(n));
    let (large, huge) = ([b'v'; 300], [b'v'; 4000]);
    let of = fields::refusal;
    for (config, path, fields, want, status) in [
        (config, long(100), vec![], of(limits.over_start_line()), 414),
        // Both are too much, and there is no room for the path.
        (
            config,
            long(4000),
            vec![(&b"a"[..], &huge[..])],
            of(limits.over_start_line()),
            414,
        ),
        (
            config,
            long(100),
            vec![(b"a", &huge)],
            of(limits.over_start_line()),
            414,
        ),
        (
            config,
            long(1),
            vec![(b"a", &large)],
            of(limits.over_field_line()),
            431,
        ),
        (
            config,
            long(1),
            vec![(b"a", &b""[..]); 4],
            of(limits.over_headers()),
            431,
        ),
        (
            config,
            long(1),
            vec![(b"a", &huge)],
            Rejection::OverLimit(OverLimit::header_list(config.get_max_header_list_size())),
            431,
        ),
        // A short path that a lower limit of HTTP/2 has no room for.
        (
            config.try_max_header_list_size(140).unwrap(),
            long(1),
            vec![],
            Rejection::OverLimit(OverLimit::header_list(140)),
            431,
        ),
    ] {
        let (mut conn, _) = open(config);
        let mut all: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"example.com"),
            (b":path", path.as_bytes()),
        ];
        all.extend(fields);
        let wire = Client::bare().headers(1, &all, true).get(3, "/").take();
        assert_eq!(conn.feed(&wire), wire.len());
        let head = oversized(&mut conn);
        assert_eq!(head.reason(), want);
        assert_eq!(head.error().status().as_u16(), status);
        assert_eq!(head.method(), Some(&Method::GET));
        // The connection goes on, also where that one is too large as well.
        assert!(matches!(
            conn.poll(),
            Ok(Some(Event::Request { stream, .. })) if stream == sid(3)
        ));
    }
}

/// The target of a `CONNECT` is its authority, and that of an extended one its path,
/// which has a `GET` before it in HTTP/1.1. It counts as such also if there was no
/// room for it, or none for the `:protocol` that tells the two apart.
#[test]
fn the_target_of_an_oversized_connect_is_known() {
    const LINE: usize = 64;
    let limits = Limits::new().try_with_max_start_line(LINE).unwrap();
    let line = (fields::refusal(limits.over_start_line()), 414);
    let list = |n| (Rejection::OverLimit(OverLimit::header_list(n)), 431);
    let plain = LINE - "CONNECT  HTTP/1.1\r\n".len();
    let extended = LINE - "GET  HTTP/1.1\r\n".len();
    // The size of the list, the length of the authority, that of the path of an
    // extended one.
    for (size, authority, path, (want, status)) in [
        (50, plain, None, list(50)),
        (50, plain + 1, None, line),
        (100, 4000, None, line),
        // The protocol is lost with the path.
        (100, 1, Some(extended), list(100)),
        (100, 1, Some(extended + 1), line),
        // The authority is stored, and is not the target.
        (200, 100, Some(1), list(200)),
        // Nor is it if it was lost.
        (50, 100, Some(1), list(50)),
        (50, 100, Some(extended + 1), line),
    ] {
        for extended_allowed in [true, false] {
            let config = Config::new()
                .request_limits(limits)
                .connect_protocol(extended_allowed)
                .try_max_header_list_size(size)
                .unwrap();
            let (mut conn, _) = open(config);
            let authority = match path {
                // It has to have a port.
                None => format!("{}:443", "h".repeat(authority - 4)),
                Some(_) => "h".repeat(authority),
            };
            let target = path.map(|n| format!("/{}", "p".repeat(n - 1)));
            let mut all: Vec<(&[u8], &[u8])> = vec![
                (b":method", b"CONNECT"),
                (b":authority", authority.as_bytes()),
            ];
            if let Some(target) = &target {
                all.extend([
                    (&b":scheme"[..], &b"https"[..]),
                    (b":path", target.as_bytes()),
                    (b":protocol", b"websocket"),
                ]);
            }
            let wire = Client::bare().headers(1, &all, false).take();
            assert_eq!(conn.feed(&wire), wire.len());
            let head = oversized(&mut conn);
            let case = (size, authority.len(), path);
            assert_eq!(head.reason(), want, "{case:?}");
            assert_eq!(head.error().status().as_u16(), status, "{case:?}");
            assert_eq!(head.method(), Some(&Method::CONNECT));
        }
    }
}

/// The limits are exactly what each request takes in HTTP/1.1, and the size of the
/// list is left to follow from them. It has room, and with a byte or a field less it
/// is the limit of HTTP/1.1 that refuses.
#[test]
fn a_request_that_fits_the_limits_of_http1_fits_the_list() {
    type Set = fn(Limits, usize) -> Result<Limits, crate::InvalidLimit>;
    let port = format!("x:{}443", "0".repeat(30));
    // Of each: the others and their value, the cookies and theirs, a `host` beside the
    // authority, a protocol.
    for (others, value, cookies, crumb, host, protocol) in [
        (98, "v", 100, "a=b", None, None),
        (98, "", 100, "", None, None),
        (98, "v", 100, "a", Some("x"), None),
        (98, "", 100, "", Some("x"), Some("websocket")),
        (1, "", 3, "", Some(port.as_str()), Some("connect-udp")),
        (0, "", 1, "", Some("x"), None),
        (500, "", 0, "", None, None),
        (0, "", 0, "", Some("x"), None),
    ] {
        let method = if protocol.is_some() { "CONNECT" } else { "GET" };
        let mut all: Vec<(&[u8], &[u8])> = vec![(b":method", method.as_bytes())];
        all.extend(protocol.map(|p| (&b":protocol"[..], p.as_bytes())));
        all.extend([
            (&b":scheme"[..], &b"https"[..]),
            (b":authority", b"x"),
            (b":path", b"/"),
        ]);
        all.extend(host.map(|h| (&b"host"[..], h.as_bytes())));
        all.extend(vec![(&b"a"[..], value.as_bytes()); others]);
        all.extend(vec![(&b"cookie"[..], crumb.as_bytes()); cookies]);

        let line = "GET / HTTP/1.1\r\n".len();
        let mut lines = vec!["host: x\r\n".len()];
        lines.extend(vec![format!("a: {value}\r\n").len(); others]);
        if cookies > 0 {
            let joined = vec![crumb; cookies].join("; ");
            lines.push(format!("cookie: {joined}\r\n").len());
        }
        let section = lines.iter().sum::<usize>() + 2;
        // The longest `host` that may be there counts as a line too.
        let sent = host.map_or(0, |h| format!("host: {h}\r\n").len());
        let longest = lines.iter().copied().max().unwrap().max(sent);
        let limits = Limits::new()
            .try_with_max_start_line(line)
            .and_then(|l| l.try_with_max_header_bytes(section))
            .and_then(|l| l.try_with_max_headers(lines.len().max(cookies)))
            .and_then(|l| l.try_with_max_field_line(longest))
            .unwrap();
        let ask = |limits: Limits| {
            let config = Config::new().request_limits(limits).connect_protocol(true);
            let (mut conn, _) = open(config);
            run(&mut conn, &Client::bare().headers(1, &all, true).take())
        };
        let case = (others, cookies, crumb, host, protocol);
        let taken = ask(limits);
        assert!(
            matches!(taken[..], [Ev::Request { stream: 1, .. }]),
            "{case:?}: {taken:?}"
        );
        let head: Set = |l, n| l.try_with_max_head_bytes(n);
        let bytes: Set = |l, n| l.try_with_max_header_bytes(n);
        for (set, n, over) in [
            (head, line + section - 1, crate::LimitKind::HeadBytes),
            (bytes, section - 1, crate::LimitKind::HeaderBytes),
        ] {
            let refused = ask(set(limits, n).unwrap());
            let [Ev::Oversized { reason, .. }] = refused[..] else {
                panic!("{case:?}: {refused:?}");
            };
            let Rejection::OverLimit(reason) = reason else {
                panic!("{case:?}: {reason:?}");
            };
            assert_eq!(reason.limit(), over, "{case:?}");
        }
    }
}

/// The next event, which has to be of an oversized request.
fn oversized(conn: &mut ServerConn) -> OversizedHead {
    match conn.poll() {
        Ok(Some(Event::Request {
            request: Err(head), ..
        })) => head,
        other => panic!("{other:?}"),
    }
}

/// What was asked is known if it can be, wherever in the head it is, since an
/// answer to `HEAD` has no content.
#[test]
fn an_oversized_request_has_its_method() {
    let big = [b'/'; 400];
    let long = [b'M'; 40];
    let known = |name: &[u8]| Some(Method::from_bytes(name).unwrap());
    let malformed = Rejection::Malformed(Malformed::Http(PeerError::InvalidMethod));
    for (method, want) in [
        (Some(&b"GET"[..]), Ok(known(b"GET"))),
        (Some(b"HEAD"), Ok(known(b"HEAD"))),
        (Some(b"CONNECT"), Ok(known(b"CONNECT"))),
        (Some(b"PROPFIND"), Ok(known(b"PROPFIND"))),
        (None, Ok(None)),
        (Some(b"G T"), Err(malformed)),
        (Some(b""), Err(malformed)),
    ] {
        for first in [true, false] {
            let (mut conn, mut reader) = open(Config::new().try_max_header_list_size(100).unwrap());
            let mut fields: Vec<(&[u8], &[u8])> = vec![(b":path", &big)];
            if let Some(method) = method {
                fields.insert(usize::from(!first), (b":method", method));
            }
            let wire = Client::bare().headers(1, &fields, false).take();
            assert_eq!(conn.feed(&wire), wire.len());
            match &want {
                Ok(want) => assert_eq!(oversized(&mut conn).method(), want.as_ref()),
                Err(reason) => {
                    let Ok(Some(Event::Rejected { reason: why, .. })) = conn.poll() else {
                        panic!("{method:?}")
                    };
                    assert_eq!(why, *reason);
                    assert_eq!(
                        reader.read(&mut conn),
                        [Out::Rst {
                            stream: 1,
                            code: ErrorCode::PROTOCOL_ERROR
                        }]
                    );
                    assert_eq!(conn.open_streams(), 0);
                }
            }
        }
    }
    // The first counts, also if it is not kept.
    let (mut conn, _) = open(Config::new().try_max_header_list_size(100).unwrap());
    let fields: [(&[u8], &[u8]); 3] = [(b":path", &big), (b":method", &long), (b":method", b"GET")];
    let wire = Client::bare().headers(1, &fields, true).take();
    assert_eq!(conn.feed(&wire), wire.len());
    assert_eq!(oversized(&mut conn).method(), None);
}

/// Nobody has said what it would open, or what for.
#[test]
fn an_oversized_request_is_granted_nothing() {
    let big = [b'a'; 300];
    for method in [&b"GET"[..], b"CONNECT", b""] {
        let mut fields: Vec<(&[u8], &[u8])> = vec![(b"x-big", &big)];
        if !method.is_empty() {
            fields.insert(0, (b":method", method));
        }
        let config = Config::new().try_max_header_list_size(200).unwrap();
        let (mut conn, mut reader) = open(config.connect_protocol(true));
        let wire = Client::bare().headers(1, &fields, false).take();
        assert_eq!(run(&mut conn, &wire).len(), 1);
        for status in [100, 103, 200, 204, 302, 399] {
            let status = crate::Status::new(status).unwrap();
            for end in [true, false] {
                let sent = conn.send_headers(sid(1), status, &[], end);
                assert_eq!(sent, Err(SendError::Status), "{status:?}");
            }
        }
        assert!(conn.output().is_empty());
        let too_large = crate::Status::new(431).unwrap();
        let sent = conn.send_headers(sid(1), too_large, &[], false);
        assert_eq!(sent, Ok(ResponsePlan::Body));
        assert_eq!(conn.send_data(sid(1), b"no", true), Ok(2));
        assert_eq!(reader.read(&mut conn).len(), 2);
    }
}

/// It has its place like any other: until it is answered, and until the client can
/// know of that.
#[test]
fn an_oversized_request_holds_its_slot() {
    for end in [true, false] {
        let config = Config::new()
            .try_max_header_list_size(250)
            .unwrap()
            .try_max_concurrent_streams(1)
            .unwrap();
        let (mut conn, mut reader) = open(config);
        let mut c = Client::bare();
        let big = [b'a'; 300];
        let refused = |stream| {
            [Ev::Rejected {
                stream,
                reason: Rejection::TooManyStreams,
            }]
        };
        c.headers(1, &[(b":method", b"GET"), (b"x-big", &big)], end);
        assert_eq!(run(&mut conn, &c.take()).len(), 1);
        assert_eq!(run(&mut conn, &c.get(3, "/").take()), refused(3));
        refuse(&mut conn, 1, end);
        assert_eq!(conn.open_streams(), 0);
        assert_eq!(run(&mut conn, &c.get(5, "/").take()), refused(5));
        let _ = reader.read(&mut conn);
        assert!(matches!(
            run(&mut conn, &c.get(7, "/").take())[..],
            [Ev::Request { stream: 7, .. }]
        ));
    }
}

/// `DATA` needs no control frame to grow the output: each half window gets an
/// update, whether the client reads it or not.
#[test]
fn test_attack_data_without_reading() {
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .try_connection_window(65_535)
        .unwrap()
        .auto_release(true)
        .try_max_unread_answers(10)
        .unwrap();
    let upload = |reads: bool| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        run(&mut conn, &c.post(1, &[]).take());
        let wire = c.data(1, &[0; 16_384], false).take();
        for _ in 0..100 {
            if let Some(Ev::Error(e)) = run(&mut conn, &wire).last() {
                return Err((*e, conn.output().len()));
            }
            if reads {
                conn.consume_output(conn.output().len());
            }
        }
        Ok(())
    };
    assert_eq!(upload(true), Ok(()));
    let (error, out) = upload(false).unwrap_err();
    assert_eq!(error, ConnErrorKind::OutputBacklog);
    // At most 12 updates of 13 bytes, and the GOAWAY.
    assert!(out <= 12 * 13 + 17, "{out}");
}

/// The client has not read the final `GOAWAY` yet, and its upload can be in
/// more frames than there is credit for.
#[test]
fn data_on_its_way_beyond_the_final_goaway_is_no_flood() {
    let (mut conn, _) = open(Config::new().try_connection_window(65_535).unwrap());
    let mut c = Client::bare();
    run(&mut conn, &c.get(1, "/").take());
    conn.shutdown();
    c.frame(&Frame::Ping {
        ack: true,
        payload: SHUTDOWN_PING,
    });
    run(&mut conn, &c.post(3, &[]).take());
    let wire = c.data(3, b"x", false).take().repeat(2000);
    assert!(run(&mut conn, &wire).is_empty());
    for _ in 0..3 {
        c.data(3, &[0; 16_384], false);
    }
    let left = vec![0u8; 65_535 - 2000 - 3 * 16_384];
    assert!(run(&mut conn, &c.data(3, &left, false).take()).is_empty());
    assert_eq!(conn.excluded_window, 0);
    // Past that window it has read the GOAWAY, or is at fault.
    let wire = c.data(3, b"x", false).take().repeat(1001);
    assert_eq!(
        run(&mut conn, &wire),
        [Ev::Error(ConnErrorKind::ControlFlood)]
    );
}

/// Three uploads that nobody reads hold most of the connection window. The
/// fourth is read, and needs what it gives back.
#[test]
fn freed_credit_is_announced_while_other_streams_hold_the_window() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    let block = [0; 16_384];
    for id in [1, 3, 5] {
        c.post(id, &[]);
        for _ in 0..16 {
            c.data(id, &block, false);
        }
    }
    run(&mut conn, &c.take());
    assert!(reader.read(&mut conn).is_empty());
    run(&mut conn, &c.post(7, &[]).take());
    for _ in 0..8 {
        run(&mut conn, &c.data(7, &block, false).take());
        conn.release(sid(7), block.len());
    }
    assert!(reader.read(&mut conn).contains(&Out::Window {
        stream: 0,
        inc: 131_072
    }));
}

/// Also if it was released before the client ran out.
#[test]
fn freed_credit_is_announced_to_a_stream_that_has_none_left() {
    let update = |inc| [Out::Window { stream: 1, inc }];
    for early in [false, true] {
        let (mut conn, mut reader) = open(Config::new().try_stream_window(65_535).unwrap());
        let mut c = Client::bare();
        run(&mut conn, &c.post(1, &[]).take());
        for size in [16_384, 16_384, 16_384, 16_383] {
            assert!(reader.read(&mut conn).is_empty());
            run(&mut conn, &c.data(1, &vec![0; size], false).take());
            if early && conn.streams[&1].unreleased == 0 && size == 16_384 {
                conn.release(sid(1), 10_000);
            }
        }
        if early {
            // The last frame itself brings it.
            assert_eq!(reader.read(&mut conn), update(10_000));
        } else {
            assert!(reader.read(&mut conn).is_empty());
            conn.release(sid(1), 0);
            assert!(reader.read(&mut conn).is_empty());
            conn.release(sid(1), 20_000);
            assert_eq!(reader.read(&mut conn), update(20_000));
        }
    }
}

/// There is nothing to reset, and the stream does not count as one that was.
#[test]
fn a_stream_error_on_a_closed_stream_resets_nothing() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    run(&mut conn, &c.get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], true),
        Ok(ResponsePlan::Ended)
    );
    reader.read(&mut conn);
    let zero_update = [0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    assert!(run(&mut conn, &zero_update).is_empty());
    assert!(conn.output().is_empty());
    assert_eq!(
        run(&mut conn, &c.data(1, b"x", false).take()),
        [Ev::Error(ConnErrorKind::StreamClosed { stream: sid(1) })]
    );
}

#[test]
fn a_closed_connection_has_no_send_window() {
    let (mut conn, _) = open(Config::new());
    assert_eq!(conn.connection_send_window(), 65_535);
    conn.close(ErrorCode::NO_ERROR);
    assert_eq!(conn.connection_send_window(), 0);
}

/// Wherever the input stops, nothing of it is lost.
#[test]
fn a_quiet_connection_lets_go_of_its_buffers() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    let wire = c.get(1, "/a").get(3, "/b").take();
    let mut events = Vec::new();
    for byte in &wire {
        events.extend(run(&mut conn, std::slice::from_ref(byte)));
        conn.shrink_idle_above(0);
    }
    assert_eq!(events.len(), 2);
    assert_eq!(
        [
            conn.input.capacity(),
            conn.synth.capacity(),
            conn.slots.capacity(),
            conn.list.len(),
        ],
        [0; 4],
        "nothing is left in them"
    );
    let sent = conn.send_headers(sid(1), crate::status::OK, &[], true);
    assert_eq!(sent, Ok(ResponsePlan::Ended));
    conn.shrink_idle_above(0);
    assert_eq!(reader.read(&mut conn).len(), 1);
    assert!(conn.out.capacity() > 0);
    conn.shrink_idle_above(usize::MAX);
    assert!(conn.out.capacity() > 0);
    conn.shrink_idle_above(0);
    assert_eq!(conn.out.capacity(), 0);
}

#[test]
fn the_send_windows_are_told() {
    let (mut conn, _) = open(Config::new());
    run(&mut conn, &Client::bare().get(1, "/").take());
    let windows = |conn: &ServerConn| {
        let stream = conn.stream_send_window(sid(1));
        (stream, conn.connection_send_window())
    };
    assert_eq!(windows(&conn), (65_535, 65_535));
    let sent = conn.send_headers(sid(1), crate::status::OK, &[], false);
    assert_eq!(sent, Ok(ResponsePlan::Body));
    assert_eq!(conn.send_data(sid(1), &[0; 100], true), Ok(100));
    assert_eq!(windows(&conn), (0, 65_435));
}

/// The number of the block that has begun, if one has.
fn block(conn: &ServerConn) -> Option<u64> {
    match conn.receiving()? {
        Receiving::Fields { block, .. } => Some(block),
        Receiving::Data { .. } => None,
    }
}

/// Wherever it stops, but for the bytes ahead of the type.
#[test]
fn a_field_block_that_has_begun_is_told() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    let wire = c.get(1, "/").take();
    for at in 0..wire.len() {
        run(&mut conn, &wire[at..=at]);
        assert_eq!(block(&conn).is_some(), (3..wire.len() - 1).contains(&at));
    }
    c.wire = wire;
    // The flags are at 4: without END_HEADERS the rest is still to come.
    let mut open_ended = Client::bare();
    let mut wire = open_ended.get(3, "/").take();
    wire[4] &= !4;
    run(&mut conn, &wire);
    assert_eq!(block(&conn), Some(1));
    run(
        &mut conn,
        &open_ended
            .frame(&Frame::Continuation {
                stream: sid(3),
                end_headers: true,
                fragment: &[],
            })
            .take(),
    );
    assert_eq!(block(&conn), None);
    let mut ping = Client::bare();
    let ping = ping.frame(&Frame::Ping {
        ack: false,
        payload: [0; 8],
    });
    run(&mut conn, &ping.take()[..10]);
    assert_eq!(block(&conn), None);
}

/// Trailers for a stream that was reset cause no event, and can end in the same
/// read in which the next request begins.
#[test]
fn a_field_block_without_an_event_is_told_from_the_next() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    run(&mut conn, &c.post(1, &[]).take());
    conn.reset(sid(1), ErrorCode::CANCEL);
    let late = c.headers(1, &[(b"x-sum", b"1")], true).take();
    let next = c.get(3, "/").take();
    let (begun, rest) = late.split_at(late.len() - 1);
    assert!(run(&mut conn, begun).is_empty());
    assert_eq!(block(&conn), Some(1));
    assert!(run(&mut conn, &[rest, &next[..12]].concat()).is_empty());
    assert_eq!(block(&conn), Some(2));
    assert_eq!(run(&mut conn, &next[12..]).len(), 1);
    assert_eq!(block(&conn), None);
}

/// A server that has nothing left to serve can still ask if the client has read
/// everything, until the connection is closed.
#[test]
fn a_server_that_is_done_can_probe() {
    let (mut conn, _) = open(Config::new());
    let answer = |conn: &mut ServerConn| {
        let sent = conn.output().to_vec();
        conn.consume_output(sent.len());
        // A PING is the last frame.
        let payload: [u8; 8] = sent[sent.len() - 8..].try_into().unwrap();
        run(
            conn,
            &Client::bare()
                .frame(&Frame::Ping { ack: true, payload })
                .take(),
        );
    };
    conn.shutdown();
    assert!(!conn.awaiting_ping());
    answer(&mut conn);
    assert!(conn.is_done());
    conn.consume_output(usize::MAX);
    assert_eq!(conn.ping(), Probe::Queued);
    assert_eq!(conn.ping(), Probe::Outstanding);
    assert!(conn.awaiting_ping() && conn.is_done());
    answer(&mut conn);
    assert!(!conn.awaiting_ping());
    conn.close(ErrorCode::NO_ERROR);
    assert_eq!(conn.ping(), Probe::Finished);
}

#[test]
fn writable_accounts_for_other_streams_between_polls() {
    let (mut conn, mut reader) = open(Config::new().try_max_output(10).unwrap());
    run(&mut conn, &Client::bare().get(1, "/a").get(3, "/b").take());
    for id in [1, 3] {
        assert_eq!(
            conn.send_headers(sid(id), crate::status::OK, &[], false),
            Ok(ResponsePlan::Body)
        );
        assert_eq!(conn.send_data(sid(id), b"x", true), Ok(0));
    }
    reader.read(&mut conn);
    assert_eq!(run(&mut conn, &[]), [Ev::Writable(1), Ev::Writable(3)]);
    assert_eq!(conn.send_data(sid(1), b"xy", false), Ok(1));
    assert_eq!(conn.send_data(sid(3), b"x", true), Ok(0));
    reader.read(&mut conn);
    assert!(matches!(conn.poll().unwrap(), Some(Event::Writable { stream }) if stream == sid(1)));
    assert_eq!(conn.send_data(sid(1), b"y", true), Ok(1));
    assert!(conn.poll().unwrap().is_none());
    reader.read(&mut conn);
    assert_eq!(run(&mut conn, &[]), [Ev::Writable(3)]);
}

#[test]
fn reset_responses_count_only_until_their_own_last_byte_is_written() {
    for end in [true, false] {
        let (mut conn, _) = open(Config::new().try_max_unread_answers(2).unwrap());
        let mut c = Client::bare();
        run(&mut conn, &c.get(1, "/").take());
        assert_eq!(
            conn.send_headers(sid(1), crate::status::OK, &[], false),
            Ok(ResponsePlan::Body)
        );
        conn.consume_output(conn.output().len());
        assert_eq!(conn.send_data(sid(1), b"body", end), Ok(4));
        let response = conn.output().len();
        let ping = c
            .frame(&Frame::Ping {
                ack: false,
                payload: [3; 8],
            })
            .take();
        assert!(run(&mut conn, &ping).is_empty());
        c.frame(&Frame::RstStream {
            stream: sid(1),
            code: ErrorCode::CANCEL,
        });
        run(&mut conn, &c.take());
        conn.consume_output(response - 1);
        assert_eq!(conn.unread_answers.len(), 2);
        conn.consume_output(1);
        assert!(run(&mut conn, &ping).is_empty());
    }
}

#[test]
fn a_reset_counts_unread_informational_responses() {
    let (mut conn, _) = open(Config::new().try_max_unread_answers(1).unwrap());
    let mut c = Client::bare();
    run(&mut conn, &c.get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::EARLY_HINTS, &[], false),
        Ok(ResponsePlan::Interim)
    );
    c.frame(&Frame::RstStream {
        stream: sid(1),
        code: ErrorCode::CANCEL,
    });
    run(&mut conn, &c.take());
    assert_eq!(conn.unread_answers.len(), 1);
}

#[test]
fn a_request_pays_for_a_control_frame() {
    let (mut conn, _) = open(Config::new().control_budget(1, 1));
    let mut c = Client::bare();
    let ping = c
        .frame(&Frame::Ping {
            ack: false,
            payload: [1; 8],
        })
        .take();
    assert!(run(&mut conn, &ping).is_empty());
    run(&mut conn, &c.get(1, "/").take());
    assert!(run(&mut conn, &ping).is_empty());
    assert_eq!(
        run(&mut conn, &ping),
        [Ev::Error(ConnErrorKind::ControlFlood)]
    );
}

#[test]
fn an_early_response_closes_only_the_send_window() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    run(&mut conn, &c.post(1, &[]).take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], true),
        Ok(ResponsePlan::Ended)
    );
    assert_eq!(conn.open_streams(), 1);
    assert_eq!(conn.stream_send_window(sid(1)), 0);
    c.frame(&Frame::WindowUpdate {
        stream: sid(1),
        increment: 1,
    });
    assert!(run(&mut conn, &c.take()).is_empty());
    assert_eq!(conn.stream_send_window(sid(1)), 0);
    assert_eq!(
        run(&mut conn, &c.data(1, b"x", true).take()),
        [Ev::Data {
            stream: 1,
            data: b"x".to_vec(),
            end: true,
        }]
    );
}

#[test]
fn oversized_trailers_keep_the_limit_in_the_reset() {
    let (mut conn, mut reader) = open(Config::new().try_max_header_list_size(256).unwrap());
    let mut c = Client::bare();
    c.post(1, &[])
        .headers(1, &[(b"x-big", &[b'a'; 300])], true)
        .get(3, "/next");
    let events = run(&mut conn, &c.take());
    let [
        Ev::Request { stream: 1, .. },
        Ev::Reset {
            stream: 1,
            cause,
            unprocessed: false,
        },
        Ev::Request { stream: 3, .. },
    ] = &events[..]
    else {
        panic!("{events:?}");
    };
    let source = std::error::Error::source(cause).unwrap();
    assert_eq!(
        source.source().unwrap().downcast_ref::<Rejection>(),
        Some(&Rejection::OverLimit(OverLimit::header_list(256)))
    );
    assert!(reader.read(&mut conn).contains(&Out::Rst {
        stream: 1,
        code: ErrorCode::PROTOCOL_ERROR
    }));
}

#[test]
fn a_refused_section_has_the_code_that_its_rejection_documents() {
    for (reason, code) in [
        (
            Rejection::OverLimit(OverLimit::header_list(1)),
            ErrorCode::PROTOCOL_ERROR,
        ),
        (Rejection::TooManyStreams, ErrorCode::REFUSED_STREAM),
        (
            Rejection::OverLimit(OverLimit::interim(1)),
            ErrorCode::CANCEL,
        ),
    ] {
        assert_eq!(StreamError::Fields(reason).code(), code);
    }
}

// ---- The budgets, each at its last frame that passes and the first that does
// not.

/// How often `wire` can be fed before the connection ends, with all output read,
/// and why it does.
fn passes(conn: &mut ServerConn, wire: &[u8]) -> (u32, ConnErrorKind) {
    for n in 0..100_000 {
        if let Some(Ev::Error(e)) = run(conn, wire).last() {
            return (n, *e);
        }
        conn.consume_output(usize::MAX);
    }
    panic!("nothing bounds it")
}

fn update(stream: u32, increment: u32) -> Vec<u8> {
    let stream = StreamId::masked(stream);
    Client::bare()
        .frame(&Frame::WindowUpdate { stream, increment })
        .take()
}

fn rst(stream: u32) -> Vec<u8> {
    Client::bare()
        .frame(&Frame::RstStream {
            stream: sid(stream),
            code: ErrorCode::CANCEL,
        })
        .take()
}

fn ping() -> Vec<u8> {
    Client::bare()
        .frame(&Frame::Ping {
            ack: false,
            payload: [0; 8],
        })
        .take()
}

/// `WINDOW_UPDATE` with an increment of zero, an error of its stream.
fn zero_update(stream: u8) -> Vec<u8> {
    vec![0, 0, 4, 8, 0, 0, 0, 0, stream, 0, 0, 0, 0]
}

#[test]
fn every_control_frame_costs_the_same() {
    let mut settings = vec![];
    frame::settings_frame(&[], 16_384, &mut settings).unwrap();
    let mut c = Client::bare();
    let frames = [
        ping(),
        settings,
        // An acknowledgment of no PING sent.
        c.frame(&Frame::Ping {
            ack: true,
            payload: [0; 8],
        })
        .take(),
        c.frame(&Frame::Priority {
            stream: sid(1),
            priority: Priority {
                exclusive: false,
                depends_on: StreamId::ZERO,
                weight: 3,
            },
        })
        .take(),
        c.frame(&Frame::PriorityUpdate {
            prioritized: sid(1),
            field: b"u=0",
        })
        .take(),
        // An unknown type.
        vec![0, 0, 0, 0xfa, 0, 0, 0, 0, 0],
        c.data(1, b"", false).take(),
        // No DATA was sent that they could answer.
        update(0, 1),
        update(1, 1),
        // On streams that are over.
        rst(3),
        zero_update(3),
    ];
    for (i, frame) in frames.iter().enumerate() {
        let (mut conn, _) = open(Config::new().control_budget(5, 1));
        let mut c = Client::bare();
        let wire = c.post(1, &[]).get(3, "/").take();
        assert_eq!(run(&mut conn, &wire).len(), 2);
        let sent = conn.send_headers(sid(3), crate::status::NO_CONTENT, &[], true);
        assert_eq!(sent, Ok(ResponsePlan::Ended));
        conn.consume_output(usize::MAX);
        assert_eq!(
            passes(&mut conn, frame),
            (5, ConnErrorKind::ControlFlood),
            "{i}"
        );
    }
    let (mut conn, _) = open(Config::new());
    assert_eq!(
        passes(&mut conn, &ping()),
        (1000, ConnErrorKind::ControlFlood)
    );
}

/// One is due from every peer.
#[test]
fn the_first_goaway_is_free() {
    let (mut conn, _) = open(Config::new().control_budget(2, 0));
    let goaway = Frame::GoAway {
        last_stream: StreamId::ZERO,
        code: ErrorCode::NO_ERROR,
        debug: b"",
    };
    run(&mut conn, &Client::bare().get(1, "/").take());
    let wire = Client::bare().frame(&goaway).take();
    assert_eq!(passes(&mut conn, &wire), (3, ConnErrorKind::ControlFlood));
}

/// An acknowledgment of what this side sent answers it, also that of the `PING`
/// of a shutdown.
#[test]
fn acknowledgments_that_are_due_are_free() {
    let (mut conn, _) = open(Config::new().control_budget(0, 0));
    let mut c = Client::bare();
    run(&mut conn, &c.get(1, "/").take());
    run(
        &mut conn,
        &c.frame(&Frame::Settings(Settings::ack())).take(),
    );
    conn.shutdown();
    let ack = c
        .frame(&Frame::Ping {
            ack: true,
            payload: SHUTDOWN_PING,
        })
        .take();
    assert_eq!(passes(&mut conn, &ack), (1, ConnErrorKind::ControlFlood));
}

/// Only a request that reaches the application is work, and so is a body.
#[test]
fn work_pays_for_control_frames() {
    let big = [b'a'; 300];
    let c = Client::bare;
    let cases = [
        (c().get(1, "/").take(), 2),
        (c().post(1, &[]).take(), 2),
        (c().post(1, &[]).data(1, b"x", false).take(), 4),
        (c().post(1, &[]).data(1, b"", true).take(), 2),
        (c().headers(1, &[(b":method", b"GET")], true).take(), 0),
        (c().headers(1, &[(b"x", &big)], true).take(), 0),
        (c().headers(1, &[(b"x", &big)], false).take(), 0),
    ];
    for (i, (wire, paid)) in cases.iter().enumerate() {
        let config = Config::new()
            .try_max_header_list_size(200)
            .unwrap()
            .control_budget(5, 2);
        let (mut conn, _) = open(config);
        assert!(run(&mut conn, &ping().repeat(5)).is_empty());
        assert!(!run(&mut conn, wire).is_empty());
        let end = (*paid, ConnErrorKind::ControlFlood);
        assert_eq!(passes(&mut conn, &ping()), end, "{i}");
    }
}

/// The defaults leave room for two full sets of requests that are cancelled one
/// after the other, however many a set is.
#[test]
fn resets_in_a_row_are_allowed_up_to_the_burst() {
    for (config, burst) in [
        (Config::new(), 200),
        (Config::new().try_max_concurrent_streams(300).unwrap(), 600),
        (Config::new().reset_budget(7, 4), 7),
    ] {
        assert!(rapid_reset(config, burst).is_empty());
        assert_eq!(rapid_reset(config, burst + 1), [Ev::ResetsSpent]);
    }
}

/// A long good history buys no more than one burst.
#[test]
fn completed_responses_pay_for_resets_up_to_the_burst() {
    for (good, resets) in [(1, 2), (2, 4), (3, 5), (50, 5)] {
        let (mut conn, _) = open(Config::new().reset_budget(5, 2));
        let mut c = Client::bare();
        let mut id = 1;
        let mut cancelled = |conn: &mut ServerConn, id: &mut u32| {
            let mut wire = c.get(*id, "/").take();
            wire.extend(rst(*id));
            *id += 2;
            !run(conn, &wire).contains(&Ev::ResetsSpent)
        };
        assert!((0..5).all(|_| cancelled(&mut conn, &mut id)));
        for _ in 0..good {
            conn.ledger.completed();
        }
        assert!((0..resets).all(|_| cancelled(&mut conn, &mut id)));
        assert!(!cancelled(&mut conn, &mut id), "{good}");
    }
}

/// All that goes out for a frame that is not paid for is the `GOAWAY`.
#[test]
fn a_control_frame_without_credit_has_no_effect() {
    let mut settings = vec![];
    frame::settings_frame(
        &[(SettingId::MAX_FRAME_SIZE, 20_000)],
        16_384,
        &mut settings,
    )
    .unwrap();
    for wire in [ping(), settings] {
        let (mut conn, mut reader) = open(Config::new().control_budget(0, 0));
        let mut c = Client::bare();
        run(&mut conn, &c.post(1, &[]).data(1, &[0; 10], false).take());
        let end = [Ev::Error(ConnErrorKind::ControlFlood)];
        assert_eq!(run(&mut conn, &wire), end);
        let code = ErrorCode::ENHANCE_YOUR_CALM;
        assert_eq!(reader.read(&mut conn), [Out::GoAway { last: 1, code }]);
        assert_eq!(conn.peer.max_frame_size, 16_384);
    }
}

fn no_content(conn: &mut ServerConn, stream: u32) {
    assert_eq!(
        conn.send_headers(sid(stream), crate::status::NO_CONTENT, &[], true),
        Ok(ResponsePlan::Ended)
    );
}

const fn last_is(last: u32) -> Out {
    let code = ErrorCode::NO_ERROR;
    Out::GoAway { last, code }
}

/// Whatever the reset is for that finds no credit, it has the effect that it always
/// has. The connection takes no more streams from there on, and says so once. The
/// requests that it has go on, and it is done after the last of them.
#[test]
fn without_reset_credit_the_open_requests_go_on() {
    let big = [b'a'; 400];
    let oversized = |end| {
        let reason = Rejection::OverLimit(OverLimit::header_list(300));
        let stream = 7;
        Ev::Oversized {
            stream,
            reason,
            end,
        }
    };
    let reset = |cause| Ev::Reset {
        stream: 5,
        cause,
        unprocessed: false,
    };
    let zero = StreamError::Frame(FrameError::ZeroIncrement);
    let malformed = Ev::Rejected {
        stream: 7,
        reason: Rejection::Malformed(Malformed::MissingPseudo),
    };
    let local = |error: StreamError| (reset(ResetCause::Local(error)), Some(error.code()));
    let (zeroed, flooded) = (local(zero), local(StreamError::FlowControl));
    let peer = reset(ResetCause::Peer(ErrorCode::CANCEL));
    let protocol = Some(ErrorCode::PROTOCOL_ERROR);
    for (wire, first, effect, code) in [
        (Ok(rst(5)), true, peer, None),
        (Ok(zero_update(5)), true, zeroed.0, zeroed.1),
        (Ok(update(5, MAX_WINDOW)), true, flooded.0, flooded.1),
        (Err((&b"1"[..], true)), true, malformed, protocol),
        // It is there for the application, which answers it below.
        (Err((&big[..], true)), false, oversized(true), None),
        (Err((&big[..], false)), false, oversized(false), None),
    ] {
        let config = Config::new()
            .try_max_header_list_size(300)
            .unwrap()
            .reset_budget(0, 4)
            .control_budget(3, 0);
        let (mut conn, mut reader) = open(config);
        let mut c = Client::bare();
        let open = c.post(1, &[]).get(3, "/").get(5, "/").take();
        assert_eq!(run(&mut conn, &open).len(), 3);

        // Or else a request with this field alone.
        let last = if wire.is_err() { 7 } else { 5 };
        let wire = wire.unwrap_or_else(|(x, end)| c.headers(7, &[(b"x", x)], end).take());
        let mut expected = vec![effect];
        expected.insert(usize::from(!first), Ev::ResetsSpent);
        assert_eq!(run(&mut conn, &wire), expected);
        let mut out = vec![last_is(last)];
        out.extend(code.map(|code| Out::Rst { stream: last, code }));
        assert_eq!(reader.read(&mut conn), out);

        // What comes for later streams is ignored, and costs what it does after any
        // shutdown: here all the credit there is, and none for a body.
        c.get(9, "/").post(11, &[]).data(11, b"x", true);
        c.frame(&Frame::RstStream {
            stream: sid(9),
            code: ErrorCode::CANCEL,
        });
        assert!(run(&mut conn, &c.take()).is_empty());
        // The others can be reset as before.
        assert_eq!(run(&mut conn, &rst(3)).len(), 1);
        for stream in [5, 7] {
            if conn.streams.contains_key(&stream) {
                assert!(!conn.is_done());
                let oversized = stream == 7;
                if oversized {
                    refuse(&mut conn, stream, wire[4] & flags::END_STREAM != 0);
                } else {
                    no_content(&mut conn, stream);
                }
            }
        }
        // A shutdown has nothing to add.
        conn.shutdown();
        let goaway = |out: &Out| matches!(out, Out::GoAway { .. });
        assert!(!reader.read(&mut conn).iter().any(goaway));
        let body = Ev::Data {
            stream: 1,
            data: b"body".to_vec(),
            end: true,
        };
        assert_eq!(run(&mut conn, &c.data(1, b"body", true).take()), [body]);
        assert!(!conn.is_done());
        no_content(&mut conn, 1);
        assert!(conn.is_done() && conn.poll().unwrap().is_none());
        assert!(!reader.read(&mut conn).iter().any(goaway));
        assert_eq!(conn.ping(), Probe::Queued);
    }
}

/// The word that streams end is out once, whichever comes first: the end of the
/// credit, or the ACK of the shutdown's `PING`, which stays free.
#[test]
fn a_shutdown_and_the_end_of_reset_credit_agree_on_the_last_stream() {
    let ack = Client::bare()
        .frame(&Frame::Ping {
            ack: true,
            payload: SHUTDOWN_PING,
        })
        .take();
    let config = Config::new().reset_budget(0, 4).control_budget(0, 0);
    let begin = || {
        let (mut conn, mut reader) = open(config);
        let mut c = Client::bare();
        run(&mut conn, &c.get(1, "/").get(3, "/").take());
        conn.shutdown();
        assert_eq!(reader.read(&mut conn).len(), 2);
        (conn, reader)
    };
    let (mut conn, mut reader) = begin();
    assert!(run(&mut conn, &rst(1)).contains(&Ev::ResetsSpent));
    assert_eq!(reader.read(&mut conn), [last_is(3)]);
    // DATA for a stream that was left out, under way since before.
    // Enough of it that the connection gives credit back, but not to those.
    let late = Client::bare().data(5, &[0; 16_384], false).take();
    assert!(run(&mut conn, &late.repeat(32)).is_empty());
    assert!(matches!(
        reader.read(&mut conn)[..],
        [Out::Window { stream: 0, .. }]
    ));
    let window = conn.excluded_window;
    assert!(conn.recv_window > window);
    // It is over with the last stream, whatever is still unanswered.
    no_content(&mut conn, 3);
    assert!(conn.is_done());
    assert_eq!(conn.ping(), Probe::Queued);
    assert_eq!(reader.read(&mut conn).len(), 2);
    let end = conn.output_end();
    let probe = Client::bare()
        .frame(&Frame::Ping {
            ack: true,
            payload: 1u64.to_be_bytes(),
        })
        .take();
    for ack in [&probe, &ack] {
        assert!(run(&mut conn, ack).is_empty());
        assert_eq!(conn.acknowledged(), end);
        assert!(conn.is_done());
        assert!(reader.read(&mut conn).is_empty());
        assert_eq!(conn.excluded_window, window);
    }

    let (mut conn, mut reader) = begin();
    assert!(run(&mut conn, &ack).is_empty());
    assert_eq!(reader.read(&mut conn), [last_is(3)]);
    let evs = run(&mut conn, &rst(1));
    assert!(matches!(evs[..], [Ev::Reset { .. }]), "{evs:?}");
    assert!(reader.read(&mut conn).is_empty());
}

/// Each ACK says that all before its own `PING` was read, and no more than that,
/// in whatever order they come.
#[test]
fn an_ack_confirms_the_output_before_its_ping() {
    for probe_first in [false, true] {
        let (mut conn, _) = open(Config::new().control_budget(0, 0));
        run(&mut conn, &Client::bare().get(1, "/").take());
        assert_eq!(conn.acknowledged(), 0);
        conn.shutdown();
        let shutdown = conn.output_end();
        no_content(&mut conn, 1);
        assert_eq!(conn.ping(), Probe::Queued);
        let probe = conn.output_end();
        assert_eq!(conn.ping(), Probe::Outstanding);
        assert_eq!(conn.output_end(), probe);
        conn.consume_output(usize::MAX);
        assert_eq!((conn.output_end(), conn.acknowledged()), (probe, 0));
        let ack = |payload| {
            Client::bare()
                .frame(&Frame::Ping { ack: true, payload })
                .take()
        };
        let mut acks = [(SHUTDOWN_PING, shutdown), (1u64.to_be_bytes(), probe)];
        if probe_first {
            acks.reverse();
        }
        let mut read = 0;
        for (payload, at) in acks {
            assert!(run(&mut conn, &ack(payload)).is_empty());
            read = read.max(at);
            assert_eq!(conn.acknowledged(), read);
        }
        assert!(conn.is_done());
        assert!(conn.output_end() > probe, "the last GOAWAY is behind it");
    }
}

/// What ends the connection goes before what only keeps it from going on.
#[test]
fn an_error_of_the_connection_is_all_that_is_told() {
    let config = Config::new()
        .reset_budget(0, 4)
        .try_max_unread_answers(1)
        .unwrap();
    let mut conn = ServerConn::new(config);
    let mut c = Client::new();
    // The acknowledgment of the settings is the one answer.
    assert_eq!(run(&mut conn, &c.get(1, "/").take()).len(), 1);
    let end = [Ev::Error(ConnErrorKind::OutputBacklog)];
    assert_eq!(run(&mut conn, &zero_update(1)), end);
    assert_eq!(run(&mut conn, b""), end);
}

/// One reset for each request, whatever becomes of it.
#[test]
fn an_oversized_request_costs_one_reset() {
    let too_large = crate::Status::new(431).unwrap();
    type Ending = fn(&mut ServerConn, u32, crate::Status) -> Vec<Ev>;
    // Each with what stands for its output while that is unread: a slot, or an
    // answer.
    let ways: [(bool, (usize, usize), Ending); 8] = [
        (true, (1, 0), |conn, id, _| {
            refuse(conn, id, true);
            vec![]
        }),
        (false, (1, 0), |conn, id, _| {
            refuse(conn, id, false);
            vec![]
        }),
        (true, (1, 0), |conn, id, _| {
            conn.reset(sid(id), ErrorCode::REFUSED_STREAM);
            vec![]
        }),
        // The client gives it up: before the answer, in it, and behind it.
        (false, (0, 0), |conn, id, _| run(conn, &rst(id))),
        (true, (0, 1), |conn, id, status| {
            let sent = conn.send_headers(sid(id), status, &[], false);
            assert_eq!(sent, Ok(ResponsePlan::Body));
            run(conn, &rst(id))
        }),
        (false, (0, 1), |conn, id, _| {
            refuse(conn, id, true);
            run(conn, &rst(id))
        }),
        // What follows is at fault, before the answer and in it.
        (false, (0, 1), |conn, id, _| {
            run(conn, &zero_update(u8::try_from(id).unwrap()))
        }),
        (false, (0, 1), |conn, id, status| {
            let sent = conn.send_headers(sid(id), status, &[], false);
            assert_eq!(sent, Ok(ResponsePlan::Body));
            run(conn, &Client::bare().headers(id, &[], false).take())
        }),
    ];
    for (i, (end, held, over)) in ways.into_iter().enumerate() {
        let (mut conn, _) = open(
            Config::new()
                .try_max_header_list_size(50)
                .unwrap()
                .reset_budget(3, 4),
        );
        let mut c = Client::bare();
        let mut n = 0;
        loop {
            let path = request("GET", "/");
            let fields: Vec<(&[u8], &[u8])> = path
                .iter()
                .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
                .collect();
            let id = 2 * n + 1;
            let wire = c.headers(id, &fields, end).take();
            if run(&mut conn, &wire).contains(&Ev::ResetsSpent) {
                break;
            }
            let evs = over(&mut conn, id, too_large);
            let ended = |ev: &Ev| matches!(ev, Ev::Error(_) | Ev::ResetsSpent);
            assert!(!evs.iter().any(ended), "{i}: {evs:?}");
            assert_eq!(conn.open_streams(), 0, "{i}");
            let unread = |conn: &ServerConn| (conn.closing.len(), conn.unread_answers.len());
            assert_eq!(unread(&conn), held, "{i}");
            conn.consume_output(usize::MAX);
            assert_eq!(unread(&conn), (0, 0), "{i}");
            n += 1;
        }
        assert_eq!(n, 3, "{i}");
    }
}

/// A client that reads a body in small steps gives each back to the stream and
/// to the connection, long after the last of it was sent. Go's does so every
/// 4 KiB, in a stream window of 4 MiB.
#[test]
fn updates_for_a_body_can_all_come_after_it() {
    const BODY: u32 = 4 << 20;
    let mut wire = Client::new();
    wire.wire.clear();
    wire.wire.extend_from_slice(crate::H2_PREFACE);
    frame::settings_frame(
        &[(SettingId::INITIAL_WINDOW_SIZE, BODY)],
        16_384,
        &mut wire.wire,
    )
    .unwrap();
    wire.wire.extend(update(0, 1 << 30));
    let mut conn = ServerConn::new(Config::new().try_max_output(8 << 20).unwrap());
    let evs = run(&mut conn, &wire.get(1, "/big").take());
    assert_eq!(evs.len(), 1);
    let sent = conn.send_headers(sid(1), crate::status::OK, &[], false);
    assert_eq!(sent, Ok(ResponsePlan::Body));
    let body = vec![0; BODY as usize];
    assert_eq!(conn.send_data(sid(1), &body, true), Ok(body.len()));
    assert_eq!(conn.open_streams(), 0);
    conn.consume_output(usize::MAX);
    let step = [update(0, 4096), update(1, 4096)].concat();
    for _ in 0..BODY / 4096 {
        assert!(run(&mut conn, &step).is_empty());
    }
}

/// Two for each KiB begun, and then they are control frames like others. It does
/// not matter which stream they name, as long as it is not idle: one that
/// closed unused looks like any other.
#[test]
fn updates_beyond_the_body_sent_are_control_frames() {
    for stream in [0, 1, 5] {
        let (mut conn, _) = open(Config::new().control_budget(3, 0));
        let mut c = Client::bare();
        run(&mut conn, &c.get(5, "/").take());
        let sent = conn.send_headers(sid(5), crate::status::OK, &[], false);
        assert_eq!(sent, Ok(ResponsePlan::Body));
        assert_eq!(conn.send_data(sid(5), &[0; 1025], true), Ok(1025));
        conn.consume_output(usize::MAX);
        let end = (4 + 3, ConnErrorKind::ControlFlood);
        assert_eq!(passes(&mut conn, &update(stream, 1)), end);
    }
}

/// Both levels draw on the same credit, whichever comes first.
#[test]
fn updates_of_both_windows_share_their_credit() {
    for order in [[1, 1, 0], [0, 0, 1], [0, 1, 1]] {
        let (mut conn, _) = open(Config::new().control_budget(0, 0));
        run(&mut conn, &Client::bare().get(1, "/").take());
        let sent = conn.send_headers(sid(1), crate::status::OK, &[], false);
        assert_eq!(sent, Ok(ResponsePlan::Body));
        assert_eq!(conn.send_data(sid(1), &[0; 1024], true), Ok(1024));
        let [first, second, third] = order.map(|stream| update(stream, 1));
        assert!(run(&mut conn, &[first, second].concat()).is_empty());
        let end = [Ev::Error(ConnErrorKind::ControlFlood)];
        assert_eq!(run(&mut conn, &third), end, "{order:?}");
    }
}

/// Trailers that were refused still ended the stream.
#[test]
fn nothing_follows_refused_trailers_for_free() {
    let bad = |c: &mut Client| c.headers(1, &[(b":status", b"1")], true).take();
    let after = [
        Client::bare().data(1, b"x", false).take(),
        Client::bare().headers(1, &[(b"x", b"1")], true).take(),
    ];
    for frame in after {
        let (mut conn, _) = open(Config::new().control_budget(0, 0));
        let mut c = Client::bare();
        run(&mut conn, &c.post(1, &[]).take());
        let evs = run(&mut conn, &bad(&mut c));
        assert!(matches!(evs.as_slice(), [Ev::Reset { .. }]), "{evs:?}");
        let end = [Ev::Error(ConnErrorKind::ControlFlood)];
        assert_eq!(run(&mut conn, &frame), end);
    }
}

/// A `GOAWAY` that is refused does not replace the one before it.
#[test]
fn a_refused_goaway_is_not_the_latest() {
    let goaway = |last, code| {
        Client::bare()
            .frame(&Frame::GoAway {
                last_stream: StreamId::masked(last),
                code,
                debug: b"",
            })
            .take()
    };
    for (last, error) in [
        (3, ConnErrorKind::ControlFlood),
        (7, ConnErrorKind::Protocol(Violation::GoAwayRaised)),
    ] {
        let (mut conn, _) = open(Config::new().control_budget(0, 0));
        run(&mut conn, &goaway(5, ErrorCode::NO_ERROR));
        run(&mut conn, &Client::bare().get(1, "/").take());
        let refused = goaway(last, ErrorCode::INTERNAL_ERROR);
        assert_eq!(run(&mut conn, &refused), [Ev::Error(error)]);
        let latest = conn.peer_goaway().unwrap();
        assert_eq!(latest.last_stream, sid(5));
        assert_eq!(latest.code, ErrorCode::NO_ERROR);
    }
}

/// What a client can have sent before it read that its stream was given up.
#[test]
fn what_is_still_to_come_of_a_stream_is_free_once() {
    let trailers = || Client::bare().headers(1, &[(b"x", b"1")], true).take();
    let data = |bytes: &[u8], end| Client::bare().data(1, bytes, end).take();
    let cases: [(&str, bool, Vec<Vec<u8>>); 9] = [
        ("body", true, vec![data(b"x", true), rst(1), rst(1)]),
        ("trailers", true, vec![trailers(), rst(1), rst(1)]),
        (
            "trailers twice",
            true,
            vec![data(b"x", false), trailers(), trailers()],
        ),
        ("an empty end", true, vec![data(b"", true), data(b"", true)]),
        ("empty data", true, vec![data(b"", false)]),
        (
            "data past the end",
            true,
            vec![data(b"x", true), data(b"x", false)],
        ),
        ("ended, with data", false, vec![data(b"x", false)]),
        ("ended, with trailers", false, vec![trailers()]),
        ("ended, with resets", false, vec![rst(1), rst(1)]),
    ];
    for refused in [false, true] {
        let mut config = Config::new().control_budget(0, 0);
        if refused {
            // No setter takes this. It refuses the first request.
            config.max_concurrent_streams = 0;
        }
        for (name, open_body, frames) in &cases {
            let (mut conn, _) = open(config);
            let mut c = Client::bare();
            let request = if *open_body {
                c.post(1, &[]).take()
            } else {
                c.get(1, "/").take()
            };
            assert_eq!(run(&mut conn, &request).len(), 1);
            conn.reset(sid(1), ErrorCode::CANCEL);
            conn.consume_output(usize::MAX);
            let (last, free) = frames.split_last().unwrap();
            for frame in free {
                assert!(run(&mut conn, frame).is_empty(), "{name}, {refused}");
            }
            let end = [Ev::Error(ConnErrorKind::ControlFlood)];
            assert_eq!(run(&mut conn, last), end, "{name}, {refused}");
        }
    }
}

/// The client may cancel while the end of the response is on its way, and it
/// costs nothing but the place in the output that the response has.
#[test]
fn a_reset_after_the_response_is_free_once() {
    for (end, unread) in [(true, true), (false, true), (false, false)] {
        let config = Config::new().control_budget(0, 0).reset_budget(0, 0);
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        let request = if end { c.get(1, "/") } else { c.post(1, &[]) };
        run(&mut conn, &request.take());
        let sent = conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], true);
        assert_eq!(sent, Ok(ResponsePlan::Ended));
        if !unread {
            conn.consume_output(usize::MAX);
        }
        run(&mut conn, &rst(1));
        assert_eq!(conn.unread_answers.len(), usize::from(unread));
        let end = [Ev::Error(ConnErrorKind::ControlFlood)];
        assert_eq!(run(&mut conn, &rst(1)), end);
    }
}

#[test]
fn unread_answers_are_allowed_up_to_their_limit() {
    let free = Config::new().control_budget(u32::MAX, 0);
    for (config, limit) in [
        (free, 1000),
        (free.try_max_concurrent_streams(200).unwrap(), 2000),
        (free.try_max_unread_answers(3).unwrap(), 3),
        (free.try_max_unread_answers(1).unwrap(), 1),
    ] {
        let (mut conn, _) = open(config);
        assert!(run(&mut conn, &ping().repeat(limit)).is_empty());
        let end = [Ev::Error(ConnErrorKind::OutputBacklog)];
        assert_eq!(run(&mut conn, &ping()), end);
    }
}

/// One response holds the only place, and one more counts as an answer. There is
/// no way to a third while neither has been read.
#[test]
fn abandoned_responses_are_bounded_while_unread() {
    let config = Config::new()
        .try_max_concurrent_streams(1)
        .unwrap()
        .try_max_unread_answers(1)
        .unwrap();
    let begin = |conn: &mut ServerConn, wire: &[u8], id| {
        assert!(matches!(run(conn, wire).as_slice(), [Ev::Request { .. }]));
        let sent = conn.send_headers(sid(id), crate::status::EARLY_HINTS, &[], false);
        assert_eq!(sent, Ok(ResponsePlan::Interim));
        conn.reset(sid(id), ErrorCode::CANCEL);
    };
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    begin(&mut conn, &c.get(1, "/").take(), 1);
    assert!(run(&mut conn, &rst(1)).is_empty());
    begin(&mut conn, &c.get(3, "/").take(), 3);
    assert_eq!(
        run(&mut conn, &rst(3)),
        [Ev::Error(ConnErrorKind::OutputBacklog)]
    );

    // Nor does giving it up here free its place.
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    begin(&mut conn, &c.get(1, "/").take(), 1);
    assert_eq!(
        run(&mut conn, &c.get(3, "/").take()),
        [Ev::Rejected {
            stream: 3,
            reason: Rejection::TooManyStreams
        }]
    );
}

/// The application can release at any time, so its updates are found too many at
/// the next frame that matters.
#[test]
fn released_credit_counts_at_the_next_data() {
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .try_connection_window(65_535)
        .unwrap()
        .try_max_unread_answers(1)
        .unwrap();
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    c.post(1, &[]);
    for _ in 0..3 {
        c.data(1, &[0; 16_384], false);
    }
    assert_eq!(run(&mut conn, &c.take()).len(), 4);
    conn.release(sid(1), 3 * 16_384);
    assert_eq!(conn.unread_answers.len(), 2);
    assert!(run(&mut conn, &[]).is_empty());
    assert_eq!(
        run(&mut conn, &c.data(1, b"x", false).take()),
        [Ev::Error(ConnErrorKind::OutputBacklog)]
    );
}

#[test]
fn a_field_block_may_be_as_large_as_its_limits() {
    let block = Client::bare().block(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a"),
        (b":path", b"/"),
    ]);
    let size = u32::try_from(block.len()).unwrap();
    // The names and values, and 32 for each field.
    let list = 7 + 3 + 7 + 5 + 10 + 1 + 5 + 1 + 4 * 32;
    let request = |config: Config, empty: usize| {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        c.frame(&Frame::Headers {
            stream: sid(1),
            end_stream: true,
            end_headers: false,
            priority: None,
            fragment: &block[..2],
            padding: None,
        });
        for n in 0..=empty {
            c.frame(&Frame::Continuation {
                stream: sid(1),
                end_headers: n == empty,
                fragment: if n == empty { &block[2..] } else { b"" },
            });
        }
        run(&mut conn, &c.take()).pop()
    };
    let error = |kind| Some(Ev::Error(kind));
    let fits = |config, empty| matches!(request(config, empty), Some(Ev::Request { .. }));
    assert!(fits(Config::new(), 35));
    assert_eq!(
        request(Config::new(), 36),
        error(ConnErrorKind::ContinuationFlood)
    );
    assert!(fits(Config::new().try_max_header_block(size).unwrap(), 0));
    assert_eq!(
        request(Config::new().try_max_header_block(size - 1).unwrap(), 0),
        error(ConnErrorKind::HeaderBlockTooLarge)
    );
    assert!(fits(
        Config::new().try_max_header_list_size(list).unwrap(),
        0
    ));
    assert_eq!(
        request(Config::new().try_max_header_list_size(list - 1).unwrap(), 0),
        Some(Ev::Oversized {
            stream: 1,
            reason: Rejection::OverLimit(OverLimit::header_list(list - 1)),
            end: true
        })
    );
}

#[test]
fn a_single_released_byte_keeps_either_window_moving() {
    for (config, stream) in [
        (Config::new().try_connection_window(65_535).unwrap(), 0),
        (Config::new().try_stream_window(65_535).unwrap(), 1),
    ] {
        for early in [false, true] {
            let (mut conn, mut reader) = open(config);
            let mut c = Client::bare();
            c.post(1, &[]);
            for _ in 0..3 {
                c.data(1, &[0; 16_384], false);
            }
            run(&mut conn, &c.take());
            if early {
                conn.release(sid(1), 1);
            }
            assert!(reader.read(&mut conn).is_empty());
            run(&mut conn, &c.data(1, &[0; 16_383], false).take());
            if !early {
                conn.release(sid(1), 1);
            }
            let update = [Out::Window { stream, inc: 1 }];
            assert_eq!(reader.read(&mut conn), update);
            run(&mut conn, &c.data(1, b"x", false).take());
            conn.release(sid(1), 1);
            assert_eq!(reader.read(&mut conn), update);
        }
    }
}

#[test]
fn response_ends_retire_in_wire_order_even_when_requests_finish_in_reverse() {
    for already_sent in [false, true] {
        let (mut conn, _) = open(Config::new());
        let mut c = Client::bare();
        run(&mut conn, &c.post(1, &[]).get(3, "/").take());
        let end = |conn: &mut ServerConn, id| {
            assert_eq!(
                conn.send_headers(sid(id), crate::status::NO_CONTENT, &[], true),
                Ok(ResponsePlan::Ended)
            );
        };
        end(&mut conn, 1);
        let first = conn.output().len();
        end(&mut conn, 3);
        conn.consume_output(first - usize::from(!already_sent));
        run(&mut conn, &c.data(1, b"", true).take());
        assert_eq!(conn.closing.contains(1), !already_sent);
        if !already_sent {
            conn.consume_output(1);
        }
        assert!(!conn.closing.contains(1));
        assert!(conn.closing.contains(3));
        conn.consume_output(usize::MAX);
        assert_eq!(conn.closing.len(), 0);
    }
}

#[test]
fn a_peer_reset_retires_both_claims_on_a_local_reset() {
    for sent in [false, true] {
        let (mut conn, _) = open(Config::new().control_budget(0, 0));
        run(&mut conn, &Client::bare().post(1, &[]).take());
        conn.reset(sid(1), ErrorCode::CANCEL);
        let boundary = conn.output().len();
        conn.consume_output(boundary - usize::from(!sent));
        assert!(conn.recently_reset(1));
        assert_eq!(conn.closing.contains(1), !sent);
        assert!(run(&mut conn, &rst(1)).is_empty());
        assert!(!conn.recently_reset(1));
        assert_eq!(conn.closing.len(), 0);
        assert_eq!(conn.unread_answers.len(), usize::from(!sent));
        conn.consume_output(1);
        assert!(conn.unread_answers.is_empty());

        let end = [Ev::Error(ConnErrorKind::ControlFlood)];
        assert_eq!(run(&mut conn, &rst(1)), end);
    }
}
