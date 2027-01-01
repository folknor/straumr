use super::*;
use crate::h2::frame::{Priority, Settings};
use crate::h2::tests::{deliver, feed_all, initial_decoder, initial_encoder, sid};

mod attacks;
mod budgets;
mod exchanges;
mod extended_connect;
mod flow;
mod oversized_requests;
mod priorities;
mod retired;
mod shutdown;

/// A client that writes real frames with the crate's own encoders.
struct Client {
    enc: Encoder,
    wire: Vec<u8>,
}

impl Client {
    fn new() -> Self {
        let mut client = Self::bare();
        client.wire.extend_from_slice(crate::H2_PREFACE);
        frame::settings_frame(&[], frame::DEFAULT_MAX_FRAME_SIZE, &mut client.wire).unwrap();
        client
    }

    fn bare() -> Self {
        Self {
            enc: initial_encoder(),
            wire: Vec::new(),
        }
    }

    fn frame(&mut self, f: &Frame<'_>) -> &mut Self {
        frame::encode(f, frame::MAX_FRAME_SIZE_LIMIT, &mut self.wire).unwrap();
        self
    }

    fn block(&mut self, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = vec![];
        self.enc
            .encode(
                &fields
                    .iter()
                    .map(|(n, v)| HeaderField::new(n, v))
                    .collect::<Vec<_>>(),
                &mut block,
            )
            .unwrap();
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
    Excess(u32, crate::BodyLimit, bool),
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
        outcome: ResetOutcome,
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
    let result = deliver(conn, wire, chunk, |conn| {
        while let Some(event) = conn.poll()? {
            evs.push(own(event));
        }
        Ok(())
    });
    if let Err(error) = result {
        evs.push(Ev::Error(*error.kind()));
    }
    evs
}

fn run(conn: &mut ServerConn, wire: &[u8]) -> Vec<Ev> {
    run_chunked(conn, wire, usize::MAX)
}

/// Setup may discard the events, but a connection error ends the test.
fn run_ok(conn: &mut ServerConn, wire: &[u8]) {
    if let Some(Ev::Error(error)) = run(conn, wire).last() {
        panic!("unexpected connection error: {error:?}, {conn:?}");
    }
}

/// Runs `wire`, and answers what is oversized with a head alone.
fn run_refusing(conn: &mut ServerConn, wire: &[u8]) -> Vec<Ev> {
    let evs = run(conn, wire);
    for ev in &evs {
        if let Ev::Oversized {
            stream,
            reason,
            end,
        } = *ev
        {
            let Rejection::OverLimit(over) = reason else {
                panic!("unexpected oversized reason: {reason:?}")
            };
            refuse(conn, stream, end, over.status().into());
        }
    }
    evs
}

fn refuse(conn: &mut ServerConn, stream: u32, end: bool, status: crate::FinalStatus) {
    assert_eq!(
        conn.send_headers(sid(stream), status.as_status(), &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    if !end {
        assert_eq!(conn.end_exchange(sid(stream)), Ok(()));
        assert!(!conn.streams.contains_key(&sid(stream)));
    }
}

fn own(e: Event<'_>) -> Ev {
    match e {
        Event::Request {
            reply_to,
            request: Ok(request),
            end_stream,
            ..
        } => Ev::Request {
            stream: reply_to.stream().value(),
            path: request.head().view().target().to_string(),
            end: end_stream,
        },
        Event::Request {
            reply_to,
            request: Err(head),
            end_stream,
            ..
        } => Ev::Oversized {
            stream: reply_to.stream().value(),
            reason: head.reason(),
            end: end_stream,
        },
        Event::BodyTooLarge {
            stream,
            limit,
            end_stream,
        } => Ev::Excess(stream.value(), limit, end_stream),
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
        Event::Reset { stream, outcome } => Ev::Reset {
            stream: stream.value(),
            outcome,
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
            dec: initial_decoder(),
        }
    }

    /// Takes the server's output and parses it.
    fn read(&mut self, conn: &mut ServerConn) -> Vec<Out> {
        let bytes = conn.output().to_vec();
        conn.consume_output(bytes.len()).unwrap();
        let mut rest = &bytes[..];
        let mut out = vec![];
        let mut block = vec![];
        let mut block_info = None;
        while !rest.is_empty() {
            let Decoded::Frame { frame, len } =
                frame::decode(rest, frame::MAX_FRAME_SIZE_LIMIT).unwrap()
            else {
                panic!("partial output")
            };
            rest = &rest[len..];
            match frame {
                Frame::Settings(s) => out.push(Out::Settings {
                    ack: s.is_ack(),
                    params: s
                        .iter()
                        .map(Parameter::wire)
                        .map(|(i, v)| (i.value(), v))
                        .collect(),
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
                    inc: increment.value(),
                }),
                Frame::Ping { ack, .. } => out.push(Out::Ping { ack }),
                Frame::GoAway {
                    last_stream, code, ..
                } => out.push(Out::GoAway {
                    last: last_stream.map_or(0, StreamId::value),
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
                .complete()
                .unwrap()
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

/// Rapid reset (CVE-2023-44487): open a stream and reset it at once,
/// forever. Returns what is told of the connection.
fn rapid_reset(config: Config, streams: u32) -> Vec<Ev> {
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    for i in 0..streams {
        let id = 2 * i + 1;
        let _ = c.get(id, "/").frame(&Frame::RstStream {
            stream: sid(id),
            code: ErrorCode::CANCEL,
        });
    }
    let mut evs = run(&mut conn, &c.take());
    evs.retain(|e| matches!(e, Ev::Error(_) | Ev::ResetsSpent));
    evs
}

fn rst(stream: u32) -> Vec<u8> {
    Client::bare()
        .frame(&Frame::RstStream {
            stream: sid(stream),
            code: ErrorCode::CANCEL,
        })
        .take()
}

#[test]
fn settings_ack_requires_the_last_byte_of_its_own_frame() {
    for missing in [0, 1] {
        let mut conn = ServerConn::new(Config::new());
        let bytes = conn.output();
        let end = 9 + usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
        conn.consume_output(end - missing).unwrap();
        let mut c = Client::new();
        let events = run(
            &mut conn,
            &c.frame(&Frame::Settings(Settings::ack())).take(),
        );
        if missing == 0 {
            assert!(events.is_empty());
            assert!(conn.settings_acked());
        } else {
            assert_eq!(
                events,
                [Ev::Error(ConnErrorKind::Protocol(
                    Violation::UnsolicitedSettingsAck
                ))]
            );
            assert!(!conn.settings_acked());
        }
    }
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
    frame::encode(
        &Frame::Settings(Settings::ack()),
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut ack,
    )
    .unwrap();
    let mut wire = Client::new().take();
    wire.extend_from_slice(&ack);
    run_ok(&mut conn, &wire);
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
            AfterHeaders::More
        ),
        Err(SendError::Field(
            crate::FieldSection::Response.field(0),
            Malformed::ConnectionSpecific
        ))
    );
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"TE", b"trailers")],
            AfterHeaders::More
        ),
        Err(SendError::Field(
            crate::FieldSection::Response.field(0),
            Malformed::Te
        ))
    );
    assert_eq!(conn.output().len(), pending);
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"Content-Type", b"text/plain")],
            AfterHeaders::More
        ),
        Ok(ResponsePlan::Body)
    );
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"hello"))
            .map(SendProgress::accepted),
        Ok(5)
    );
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
        conn.send_data(sid(1), DataOffer::More(b"x"))
            .map(SendProgress::accepted),
        Err(SendError::UnknownStream)
    );
}

#[test]
fn test_fed_one_byte_at_a_time_gives_the_same_events() {
    let mut c = Client::new();
    let _ = c
        .post(1, &[(b"content-length", b"6")])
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
    let _ = c.frame(&Frame::Ping {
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
    let _ = c.frame(&Frame::Ping {
        ack: false,
        payload: [9; 8],
    });
    assert!(run(&mut conn, &c.take()).is_empty());
    assert_eq!(reader.read(&mut conn), [Out::Ping { ack: true }]);
}

#[test]
fn test_content_length_must_match_the_body() {
    let (mut conn, mut reader) = open(Config::new().auto_release(true));
    let mut c = Client::bare();
    let _ = c
        .post(1, &[(b"content-length", b"3")])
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
                outcome: ResetOutcome::Other(ResetCause::Local(StreamError::LengthExceeded)),
            }
        ]
    );
    assert!(reader.read(&mut conn).contains(&Out::Rst {
        stream: 1,
        code: ErrorCode::PROTOCOL_ERROR
    }));
    // Short of it at the end, too.
    let mut c = Client::bare();
    let _ = c.post(3, &[(b"content-length", b"3")]).data(3, b"ab", true);
    let evs = run(&mut conn, &c.take());
    assert!(evs.contains(&Ev::Reset {
        stream: 3,
        outcome: ResetOutcome::Other(ResetCause::Local(StreamError::PrematureEnd)),
    }));
}

#[test]
fn test_trailers() {
    let (mut conn, _) = open(Config::new().auto_release(true));
    let mut c = Client::bare();
    let _ = c
        .post(1, &[])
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
    let _ = c.post(3, &[]).headers(3, &[(b"x-sum", b"1")], false);
    let evs = run(&mut conn, &c.take());
    assert!(evs.contains(&Ev::Reset {
        stream: 3,
        outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Fields(
            Rejection::Malformed(Malformed::TrailersWithoutEnd)
        ))),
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
        let _ = c
            .post(stream, &[(b"content-length", b"5")])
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
    let _ = c.post(5, &[(b"vary", b"accept")]);
    let wire = c.take();
    assert_eq!(conn.feed(&wire), wire.len());
    let Ok(Some(Event::Request { request, .. })) = conn.poll() else {
        panic!("no request");
    };
    assert_eq!(
        request.unwrap().head().view().header_str("vary").unwrap(),
        Some("accept")
    );
    assert!(
        !reader
            .read(&mut conn)
            .iter()
            .any(|out| matches!(out, Out::Rst { .. }))
    );

    // One byte short of what the head said.
    let _ = c
        .post(7, &[(b"content-length", b"5")])
        .data(7, b"hell", false)
        .headers(7, dropped, true);
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs.last(),
        Some(&Ev::Reset {
            stream: 7,
            outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Fields(
                Rejection::Malformed(Malformed::ContentLength)
            ))),
        })
    );
    // What no message may have is refused behind them.
    for (stream, name, value, fault) in [
        (9, &b"te"[..], &b"gzip"[..], Malformed::Te),
        (11, b"connection", b"x", Malformed::ConnectionSpecific),
        (13, b":path", b"/", Malformed::PseudoInTrailers),
    ] {
        let _ = c
            .post(stream, &[])
            .headers(stream, &[(b"date", b"now"), (name, value)], true);
        let evs = run(&mut conn, &c.take());
        assert_eq!(
            evs.last(),
            Some(&Ev::Reset {
                stream,
                outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Fields(
                    Rejection::Malformed(fault)
                ))),
            })
        );
    }
}

#[test]
fn test_malformed_request_is_reset_without_reaching_the_application() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    let _ = c.headers(1, &[(b":method", b"GET"), (b":path", b"/")], true);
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
fn test_stream_cap_refuses_and_keeps_hpack_in_step() {
    let (mut conn, mut reader) = open(Config::new().try_max_concurrent_streams(1).unwrap());
    let mut c = Client::bare();
    let _ = c.get(1, "/a");
    // Stream 3 is over the cap; its block adds "x-new: 1" to the table, and
    // stream 5 (after stream 1 completes) refers to that entry.
    let _ = c.headers(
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
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    // Only now does the client know that the slot is free.
    assert_eq!(reader.read(&mut conn).len(), 1);
    let mut c2 = Client::bare();
    c2.enc = std::mem::replace(&mut c.enc, Encoder::new(crate::h2::hpack::TableSize::ZERO));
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
    let _ = c
        .frame(&Frame::Headers {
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
    let _ = c
        .frame(&Frame::Headers {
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
fn test_push_promise_from_a_client() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    let _ = c.get(1, "/").frame(&Frame::PushPromise {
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
fn test_head_and_bodiless_statuses_end_with_the_head() {
    let (mut conn, mut reader) = open(Config::new());
    let fields = request("HEAD", "/");
    let f: Vec<(&[u8], &[u8])> = fields
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    let mut c = Client::bare();
    let _ = c.headers(1, &f, true).get(3, "/");
    run_ok(&mut conn, &c.take());
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"10")],
            AfterHeaders::More
        ),
        Ok(ResponsePlan::Ended)
    );
    assert_eq!(
        conn.send_headers(
            sid(3),
            crate::status::NOT_MODIFIED,
            &[HeaderField::new(b"content-length", b"25")],
            AfterHeaders::More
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
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    assert_eq!(
        conn.send_data(sid(1), DataOffer::More(b"x"))
            .map(SendProgress::accepted),
        Err(SendError::ResponseDue)
    );
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::SWITCHING_PROTOCOLS,
            &[],
            AfterHeaders::More
        ),
        Err(SendError::Upgrade)
    );
    assert!(crate::Status::new(600).is_none());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::EARLY_HINTS, &[], AfterHeaders::End),
        Err(SendError::InterimEnd)
    );
    assert!(matches!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"a", b"x\r\ny")],
            AfterHeaders::More
        ),
        Err(SendError::Field(..))
    ));
    assert!(matches!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"a b", b"x")],
            AfterHeaders::More
        ),
        Err(SendError::Field(..))
    ));
    // Informational heads, then the final one.
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::EARLY_HINTS,
            &[HeaderField::new(b"link", b"</a.css>; rel=preload")],
            AfterHeaders::More
        ),
        Ok(ResponsePlan::Interim)
    );
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"2")],
            AfterHeaders::More
        ),
        Ok(ResponsePlan::Body)
    );
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More),
        Err(SendError::AlreadyAnswered)
    );
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"abc"))
            .map(SendProgress::accepted),
        Err(SendError::LengthExceeded)
    );
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"a"))
            .map(SendProgress::accepted),
        Err(SendError::PrematureEnd)
    );
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"ab"))
            .map(SendProgress::accepted),
        Ok(2)
    );
    assert_eq!(
        conn.send_headers(sid(7), crate::status::OK, &[], AfterHeaders::More),
        Err(SendError::UnknownStream)
    );
}

#[test]
fn stalled_head_output_is_bounded_and_refusals_leave_updates_pending() {
    let (mut conn, mut reader) = open(Config::new().try_encoder_table_size(0).unwrap());
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    let limit = crate::h2::tuning::OUTGOING_SECTION;
    let big = vec![b'v'; limit];
    let send = |conn: &mut ServerConn, n: usize| {
        conn.send_headers(
            sid(1),
            crate::status::EARLY_HINTS,
            &[HeaderField::new(b"x", &big[..n])],
            AfterHeaders::More,
        )
    };
    assert_eq!(
        send(&mut conn, limit),
        Err(SendError::SectionTooLarge { limit })
    );
    assert!(conn.output().is_empty());
    for _ in 0..16 {
        if send(&mut conn, 32 * 1024) == Err(SendError::OutputFull) {
            break;
        }
    }
    let before = conn.output().to_vec();
    assert_eq!(send(&mut conn, 1), Err(SendError::OutputFull));
    assert_eq!(conn.output(), before);
    assert_eq!(before[9], 0x20);
    assert!(!reader.read(&mut conn).is_empty());
    assert_eq!(run(&mut conn, &[]), [Ev::Writable(1)]);
    assert_eq!(send(&mut conn, 1), Ok(ResponsePlan::Interim));
}

#[test]
fn test_large_response_head_is_split_into_continuations() {
    let (mut conn, mut reader) = open(Config::new().try_encoder_table_size(0).unwrap());
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    let big = vec![b'v'; 40_000];
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"x-big", &big)],
            AfterHeaders::End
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
    let _ = c
        .post(1, &[])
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
                depends_on: None,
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

/// The request event lends the section as it arrived: the order, the marks
/// (on pseudo-fields too). The head has the regular fields in the same order.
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
    client.enc.encode(&sent, &mut block).unwrap();
    let _ = client.frame(&Frame::Headers {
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
    let received = request.unwrap();
    let fields = received.fields;
    {
        let request = received.forward_http1().unwrap();
        assert_eq!(request.header_value("cookie"), Some(&b"a=1; b=2"[..]));
        let mut out = Vec::new();
        let token = crate::h1::ClientConn::new()
            .send_request(&request, &mut out)
            .unwrap();
        assert!(token.is_some());
        assert!(out.ends_with(b"transfer-encoding: chunked\r\n\r\n"));
    }
    let head = received.into_head();
    assert_eq!(fields.iter().collect::<Vec<_>>(), sent);
    let regular: Vec<(&str, &[u8])> = head.view().headers().collect();
    assert_eq!(
        regular,
        [
            ("cookie", &b"a=1"[..]),
            ("host", b"Example.com"),
            ("x-private", b"1"),
            ("cookie", b"b=2"),
            ("x-private", b"2"),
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
    let _ = client.headers(1, &big, true);
    let post = request("POST", "/split");
    let mut split: Vec<(&[u8], &[u8])> = post
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    split.push((b"x-id", b"3"));
    let block = client.block(&split);
    let (first, rest) = block.split_at(block.len() / 2);
    let _ = client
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
                reply_to, request, ..
            } => match request {
                Ok(ReceivedRequest { fields, .. }) => format!(
                    "{} {} {}",
                    reply_to.stream().value(),
                    String::from_utf8_lossy(fields.get(":path").unwrap()),
                    fields.len()
                ),
                Err(_) => format!("{} oversized", reply_to.stream().value()),
            },
            Event::Data { stream, .. } => format!("{} data", stream.value()),
            other => panic!("{other:?}"),
        });
    }
    assert_eq!(seen, ["1 oversized", "3 /split 5", "3 data", "5 /last 4"]);
}

#[test]
fn sections_share_the_output_mark_but_need_no_data_credit() {
    let (mut conn, _) = open(Config::new().try_max_output(10).unwrap());
    run_ok(&mut conn, &Client::bare().get(1, "/a").get(3, "/b").take());
    conn.send_window = SendWindow::new(WindowSize::new(0).unwrap());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    let head = |conn: &mut ServerConn| {
        conn.send_headers(sid(3), crate::status::OK, &[], AfterHeaders::End)
    };
    assert_eq!(head(&mut conn), Err(SendError::OutputFull));
    assert_eq!(conn.send_trailers(sid(1), &[]), Err(SendError::OutputFull));
    conn.consume_output(conn.output().len() - 10).unwrap();
    assert!(conn.poll().unwrap().is_none());
    conn.consume_output(1).unwrap();
    assert!(matches!(conn.poll().unwrap(), Some(Event::Writable { stream }) if stream == sid(1)));
    conn.send_trailers(sid(1), &[]).unwrap();
    // The trailers filled it again before the second waiter was polled.
    assert!(conn.poll().unwrap().is_none());
    conn.consume_output(conn.output().len()).unwrap();
    assert_eq!(run(&mut conn, &[]), [Ev::Writable(3)]);
    assert_eq!(head(&mut conn), Ok(ResponsePlan::Ended));
}

#[test]
fn sections_can_start_above_the_default_output_mark() {
    let (mut conn, _) = open(Config::new().try_max_output(1 << 20).unwrap());
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    let value = vec![b'~'; 100_000];
    for _ in 0..3 {
        assert_eq!(
            conn.send_headers(
                sid(1),
                crate::status::EARLY_HINTS,
                &[HeaderField::new(b"x", &value)],
                AfterHeaders::More
            ),
            Ok(ResponsePlan::Interim)
        );
    }
    assert!(conn.output().len() > crate::h2::tuning::OUTPUT as usize);
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
}

#[test]
fn an_increased_header_table_limit_takes_effect_on_ack() {
    for ack in [false, true] {
        let (mut conn, _) = open(Config::new().try_header_table_size(8192).unwrap());
        let mut c = Client::bare();
        if ack {
            let _ = c.frame(&Frame::Settings(Settings::ack()));
        }
        c.enc =
            Encoder::new(crate::h2::hpack::TableSize::new(8192).expect("valid HPACK table size"));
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
    run_ok(&mut conn, &c.get(1, "/a").get(3, "/b").get(5, "/c").take());
    for id in [1, 3, 5] {
        let _ = reader.read(&mut conn);
        assert_eq!(
            conn.send_headers(sid(id), crate::status::OK, &[], AfterHeaders::More),
            Ok(ResponsePlan::Body)
        );
        assert_eq!(
            conn.send_data(sid(id), DataOffer::More(b"xy"))
                .map(SendProgress::accepted),
            Ok(0)
        );
    }
    let mut turns = vec![];
    for _ in 0..6 {
        let _ = reader.read(&mut conn);
        let Some(Event::Writable { stream }) = conn.poll().unwrap() else {
            panic!("no stream can write")
        };
        assert_eq!(
            conn.send_data(stream, DataOffer::More(b"xy"))
                .map(SendProgress::accepted),
            Ok(1)
        );
        turns.push(stream.value());
    }
    assert_eq!(turns, [1, 3, 5, 1, 3, 5]);
}

/// The output never runs empty here, as during a long download.
#[test]
fn an_answer_that_was_read_no_longer_counts() {
    let config = Config::new()
        .control_budget(ControlBudget {
            burst: u32::MAX,
            per_work: u32::MAX,
        })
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
        conn.consume_output(ping.len()).unwrap();
        assert!(run(&mut conn, &ping).is_empty());
        assert_eq!(conn.output().len(), 2 * ping.len());
    }
    // Not quite read.
    conn.consume_output(ping.len() - 1).unwrap();
    assert_eq!(
        run(&mut conn, &ping),
        [Ev::Error(ConnErrorKind::Budget(
            ConnectionBudget::UnreadAnswers {
                queued: 3,
                limit: 2
            }
        ))]
    );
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
        [conn.input.capacity(), conn.list.len(),],
        [0; 2],
        "nothing is left in them"
    );
    // An ordinary request leaves nothing that is worth giving back, whatever the limit is
    // for the section of a large one.
    run_ok(&mut conn, &c.get(5, "/c").take());
    let kept = |conn: &ServerConn| conn.list.allocations();
    let before = kept(&conn);
    conn.shrink_idle_above(4096);
    assert_eq!(kept(&conn), before);
    assert_ne!(before, [0; 2]);
    let sent = conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::End);
    assert_eq!(sent, Ok(ResponsePlan::Ended));
    conn.shrink_idle_above(0);
    assert_eq!(reader.read(&mut conn).len(), 1);
    assert!(conn.out.capacity() > 0);
    conn.shrink_idle_above(usize::MAX);
    assert!(conn.out.capacity() > 0);
    conn.shrink_idle_above(0);
    assert_eq!(conn.out.capacity(), 0);
    assert_eq!(conn.list.allocations(), [0; 2]);
    for _ in 0..128 {
        conn.events.push_back(Step::ResetsSpent);
    }
    conn.side
        .pending_priority
        .insert(ClientId::checked(sid(7)), PriorityParams::default());
    conn.shrink_idle_above(0);
    assert_eq!(conn.events.len(), 128);
    assert!(conn.side.pending_priority.remove(&sid(7)).is_some());
    conn.events.clear();
    conn.shrink_idle_above(usize::MAX);
    assert!(conn.events.capacity() >= 128);
    conn.shrink_idle_above(0);
    assert_eq!(conn.events.capacity(), 0);
}

/// The number of the block that has begun, if one has.
fn block(conn: &ServerConn) -> Option<u64> {
    match conn.receiving()? {
        Receiving::Fields { block, .. } => Some(block.0),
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
        run_ok(&mut conn, &wire[at..=at]);
        assert_eq!(block(&conn).is_some(), (3..wire.len() - 1).contains(&at));
    }
    c.wire = wire;
    // The flags are at 4: without END_HEADERS the rest is still to come.
    let mut open_ended = Client::bare();
    let mut wire = open_ended.get(3, "/").take();
    wire[4] &= !4;
    run_ok(&mut conn, &wire);
    assert_eq!(block(&conn), Some(1));
    run_ok(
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
    run_ok(&mut conn, &ping.take()[..10]);
    assert_eq!(block(&conn), None);
}

/// Trailers for a stream that was reset cause no event, and can end in the same
/// read in which the next request begins.
#[test]
fn a_field_block_without_an_event_is_told_from_the_next() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.post(1, &[]).take());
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

#[test]
fn reset_responses_count_only_until_their_own_last_byte_is_written() {
    for end in [true, false] {
        let (mut conn, _) = open(Config::new().try_max_unread_answers(2).unwrap());
        let mut c = Client::bare();
        run_ok(&mut conn, &c.get(1, "/").take());
        assert_eq!(
            conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More),
            Ok(ResponsePlan::Body)
        );
        conn.consume_output(conn.output().len()).unwrap();
        assert_eq!(
            conn.send_data(
                sid(1),
                if end {
                    DataOffer::End(b"body")
                } else {
                    DataOffer::More(b"body")
                }
            )
            .map(SendProgress::accepted),
            Ok(4)
        );
        let response = conn.output().len();
        let ping = c
            .frame(&Frame::Ping {
                ack: false,
                payload: [3; 8],
            })
            .take();
        assert!(run(&mut conn, &ping).is_empty());
        let _ = c.frame(&Frame::RstStream {
            stream: sid(1),
            code: ErrorCode::CANCEL,
        });
        run_ok(&mut conn, &c.take());
        conn.consume_output(response - 1).unwrap();
        assert_eq!(conn.out.unread_answers.len(), 2);
        conn.consume_output(1).unwrap();
        assert!(run(&mut conn, &ping).is_empty());
    }
}

#[test]
fn a_reset_counts_unread_informational_responses() {
    let (mut conn, _) = open(Config::new().try_max_unread_answers(1).unwrap());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::EARLY_HINTS, &[], AfterHeaders::More),
        Ok(ResponsePlan::Interim)
    );
    let _ = c.frame(&Frame::RstStream {
        stream: sid(1),
        code: ErrorCode::CANCEL,
    });
    run_ok(&mut conn, &c.take());
    assert_eq!(conn.out.unread_answers.len(), 1);
}

#[test]
fn a_request_pays_for_a_control_frame() {
    let (mut conn, _) = open(Config::new().control_budget(ControlBudget {
        burst: 1,
        per_work: 1,
    }));
    let mut c = Client::bare();
    let ping = c
        .frame(&Frame::Ping {
            ack: false,
            payload: [1; 8],
        })
        .take();
    assert!(run(&mut conn, &ping).is_empty());
    run_ok(&mut conn, &c.get(1, "/").take());
    assert!(run(&mut conn, &ping).is_empty());
    assert_eq!(
        run(&mut conn, &ping),
        [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ControlBudget {
                burst: 1,
                per_work: 1
            }
        )))]
    );
}

#[test]
fn oversized_trailers_keep_the_limit_in_the_reset() {
    let (mut conn, mut reader) = open(Config::new().try_max_header_list_size(256).unwrap());
    let mut c = Client::bare();
    let _ = c
        .post(1, &[])
        .headers(1, &[(b"x-big", &[b'a'; 300])], true)
        .get(3, "/next");
    let events = run(&mut conn, &c.take());
    let [
        Ev::Request { stream: 1, .. },
        Ev::Reset {
            stream: 1,
            outcome: ResetOutcome::Other(cause),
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
        code: ErrorCode::CANCEL
    }));
}

#[test]
fn a_refused_section_has_the_code_that_its_rejection_documents() {
    for (reason, code) in [
        (
            Rejection::OverLimit(OverLimit::header_list(1)),
            ErrorCode::CANCEL,
        ),
        (
            Rejection::OverLimit(OverLimit::interim_lists(10)),
            ErrorCode::CANCEL,
        ),
        (
            Rejection::Malformed(Malformed::Status),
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

#[test]
fn the_engine_refuses_declared_and_accumulated_excess_without_losing_framing() {
    let limit = crate::BodyLimit(3);
    let (mut conn, _) =
        open(ServerConfig::new().message_limits(Limits::new().with_max_body(limit)));
    let mut c = Client::bare();
    let events = run(
        &mut conn,
        &c.post(1, &[(b"content-length", b"4")])
            .data(1, b"x", true)
            .take(),
    );
    assert!(
        matches!(&events[..],[
        Ev::Oversized{stream:1,reason:Rejection::OverLimit(over),..},
        Ev::Reset{stream:1,outcome:ResetOutcome::Other(ResetCause::Local(StreamError::PrematureEnd))}
    ] if over.limit()==crate::LimitKind::Body),
        "{events:?}"
    );
    let events = run(
        &mut conn,
        &c.post(3, &[])
            .data(3, b"abc", false)
            .data(3, b"d", true)
            .get(5, "/")
            .take(),
    );
    assert!(
        matches!(&events[..],[
        Ev::Request{stream:3,..},Ev::Data{stream:3,data,..},Ev::Excess(3,crate::BodyLimit(3),true),Ev::Request{stream:5,..}
    ] if data==b"abc"),
        "{events:?}"
    );
    assert_eq!(
        conn.send_headers(
            sid(3),
            crate::Status::new(413).unwrap(),
            &[],
            AfterHeaders::End
        ),
        Ok(ResponsePlan::Ended)
    );
}

/// Its beginning was handed out, so an end that looks like any other would pass
/// it off as the whole.
#[test]
fn a_body_over_the_limit_is_never_said_to_be_complete() {
    let limit = crate::BodyLimit(3);
    let config = ServerConfig::new().message_limits(Limits::new().with_max_body(limit));
    for trailers in [false, true] {
        let (mut conn, _) = open(config);
        let mut c = Client::bare();
        // One byte would still fit after the excess, had it not been left out.
        c.post(1, &[])
            .data(1, b"ab", false)
            .data(1, b"cd", false)
            .data(1, b"e", false);
        if trailers {
            c.headers(1, &[(b"x-sum", b"1")], true);
        } else {
            c.data(1, b"", true);
        }
        let events = run(&mut conn, &c.take());
        assert!(
            matches!(&events[..], [
                Ev::Request { stream: 1, .. },
                Ev::Data { stream: 1, data, end: false },
                Ev::Excess(1, _, false),
                Ev::Excess(1, _, false),
                Ev::Excess(1, _, true),
            ] if data == b"ab"),
            "{events:?}"
        );
        assert_eq!(
            conn.send_headers(
                sid(1),
                crate::status::CONTENT_TOO_LARGE,
                &[],
                AfterHeaders::End
            ),
            Ok(ResponsePlan::Ended)
        );
        assert_eq!(conn.open_streams(), 0);
    }
}

#[test]
fn only_the_reset_finishing_an_early_reply_needs_a_flush() {
    use straumr_base::time::Timeout;
    for (code, owed) in [(ErrorCode::NO_ERROR, true), (ErrorCode::CANCEL, false)] {
        let (mut conn, _) = open(ServerConfig::new());
        run_ok(&mut conn, &Client::bare().post(1, &[]).take());
        conn.set_reply_timeout(sid(1), Timeout::Off);
        let after = if owed {
            AfterHeaders::End
        } else {
            AfterHeaders::More
        };
        let plan = conn
            .send_headers(sid(1), crate::status::OK, &[], after)
            .unwrap();
        assert_eq!(
            plan,
            if owed {
                ResponsePlan::Ended
            } else {
                ResponsePlan::Body
            }
        );
        conn.consume_output(conn.output().len()).unwrap();
        assert!(conn.reply_pending() && conn.flush_pending());
        assert_eq!(conn.reply_timeouts().collect::<Vec<_>>(), [Timeout::Off]);
        conn.flushed();
        assert!(!conn.reply_pending() && conn.reply_timeouts().next().is_none());
        conn.reset(sid(1), code);
        conn.consume_output(conn.output().len()).unwrap();
        assert!(conn.flush_pending());
        assert_eq!(conn.reply_pending(), owed);
        // It is a part of the reply, so what holds for that holds for it.
        let limits: Vec<_> = conn.reply_timeouts().collect();
        assert_eq!(limits, if owed { vec![Timeout::Off] } else { vec![] });
        conn.flushed();
        assert!(!conn.reply_pending() && !conn.flush_pending());
    }
}
