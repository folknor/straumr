//! The client side, mostly against the server side in memory: each side's
//! output is the other's input.

// Test helpers return values most calls drop.
#![allow(unused_results)]
use std::time::Instant;

use super::*;
use crate::grammar::TunnelAuthority;
use crate::h2::tests::{deliver, feed_all, initial_encoder, sid};

mod adaptive_window;
mod budgets;
mod connect;
mod forwarding;

/// What the client saw, owned.
#[derive(Debug, PartialEq, Eq)]
enum C {
    Response {
        stream: u32,
        status: u16,
        end: bool,
    },
    Informational {
        stream: u32,
        status: u16,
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
    GoAway(ErrorCode),
    ResetsSpent,
    Writable(u32),
    Error(ConnErrorKind),
}

/// What the server saw, owned.
#[derive(Debug, PartialEq, Eq)]
enum S {
    Request {
        stream: u32,
        target: String,
        end: bool,
    },
    Data {
        stream: u32,
        data: Vec<u8>,
        end: bool,
    },
    Trailers {
        stream: u32,
    },
    Reset {
        stream: u32,
    },
    Other,
}

fn drain_client(c: &mut ClientConn) -> Vec<C> {
    drain_client_at(c, None)
}
fn drain_client_at(c: &mut ClientConn, now: Option<Instant>) -> Vec<C> {
    let mut out = vec![];
    loop {
        let event = match now {
            Some(now) => c.poll_at(straumr_base::time::TimeBase::System.reading(now)),
            None => c.poll(),
        };
        match event {
            Ok(Some(e)) => out.push(match e {
                Event::Response {
                    stream,
                    status,
                    end_stream,
                    head,
                    fields,
                } => {
                    assert_eq!(head.status(), status.status);
                    assert!(
                        head.headers()
                            .map(|(name, value)| (name.as_bytes(), value))
                            .eq(fields.regular().map(|f| (f.name, f.value)))
                    );
                    if end_stream {
                        assert_eq!(head.body_size(), crate::BodySize::Empty);
                    }
                    C::Response {
                        stream: stream.value(),
                        status: head.status().as_u16(),
                        end: end_stream,
                    }
                }
                Event::Informational { stream, status, .. } => C::Informational {
                    stream: stream.value(),
                    status: status.status.as_u16(),
                },
                Event::Data {
                    stream,
                    data,
                    end_stream,
                } => {
                    let d = data.to_vec();
                    c.release(stream, d.len());
                    C::Data {
                        stream: stream.value(),
                        data: d,
                        end: end_stream,
                    }
                }
                Event::Trailers { stream, fields } => C::Trailers {
                    stream: stream.value(),
                    fields: fields.len(),
                },
                Event::Reset { stream, outcome } => C::Reset {
                    stream: stream.value(),
                    outcome,
                },
                Event::GoAway { code } => C::GoAway(code),
                Event::ResetsSpent => C::ResetsSpent,
                Event::Writable { stream } => C::Writable(stream.value()),
                other => panic!("a client reported {other:?}"),
            }),
            Ok(None) => return out,
            Err(e) => {
                out.push(C::Error(*e.kind()));
                return out;
            }
        }
    }
}

fn drain_server(s: &mut ServerConn) -> Vec<S> {
    let mut out = vec![];
    while let Some(e) = s.poll().unwrap() {
        out.push(match e {
            Event::Request {
                reply_to,
                request,
                end_stream,
                ..
            } => S::Request {
                stream: reply_to.stream().value(),
                target: request.unwrap().head().view().target().to_string(),
                end: end_stream,
            },
            Event::Data {
                stream,
                data,
                end_stream,
            } => {
                let d = data.to_vec();
                s.release(stream, d.len());
                S::Data {
                    stream: stream.value(),
                    data: d,
                    end: end_stream,
                }
            }
            Event::Trailers { stream, .. } => S::Trailers {
                stream: stream.value(),
            },
            Event::Reset { stream, .. } => S::Reset {
                stream: stream.value(),
            },
            _ => S::Other,
        });
    }
    out
}

/// Moves bytes both ways until neither side has anything to say.
fn pump(c: &mut ClientConn, s: &mut ServerConn) -> (Vec<C>, Vec<S>) {
    pump_with_budget(c, s, 64)
}

fn pump_with_budget(c: &mut ClientConn, s: &mut ServerConn, passes: usize) -> (Vec<C>, Vec<S>) {
    let (mut ce, mut se) = (vec![], vec![]);
    for _ in 0..passes {
        let up = c.output().len();
        deliver(s, c.output(), usize::MAX, |s| {
            se.extend(drain_server(s));
            Ok(())
        })
        .unwrap();
        c.consume_output(up).unwrap();
        let down = s.output().len();
        deliver(c, s.output(), usize::MAX, |c| {
            ce.extend(drain_client(c));
            assert!(!matches!(ce.last(), Some(C::Error(_))), "{ce:?}");
            Ok(())
        })
        .unwrap();
        s.consume_output(down).unwrap();
        // Consuming output can make a stream writable. Poll both sides
        // once more after the last transfer before declaring them idle.
        if up == 0 && down == 0 && c.output().is_empty() && s.output().is_empty() {
            return (ce, se);
        }
    }
    panic!(
        "pump exhausted its pass budget ({passes}), {} client bytes pending, {} server bytes pending, {c:?} {s:?}",
        c.output().len(),
        s.output().len()
    )
}

#[test]
#[should_panic(expected = "pump exhausted its pass budget (1)")]
fn the_preface_needs_another_pass_for_the_clients_ack() {
    let mut c = ClientConn::new(Config::new());
    let mut s = ServerConn::new(Config::new());
    let _ = pump_with_budget(&mut c, &mut s, 1);
}

#[test]
fn pump_delivers_a_body_larger_than_the_input_buffer() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c.send_request(&get("/"), AfterHeaders::End).unwrap();
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    let body = vec![7; 2 * (frame::HEADER_LEN + c.config.max_frame_size.value() as usize) + 1];
    assert_eq!(
        s.send_data(stream, DataOffer::End(&body))
            .map(SendProgress::accepted),
        Ok(body.len())
    );
    let (events, _) = pump(&mut c, &mut s);
    let mut received = Vec::new();
    for event in events {
        if let C::Data { data, end, .. } = event {
            received.extend(data);
            assert_eq!(end, received.len() == body.len());
        }
    }
    assert_eq!(received, body);
    assert!(c.output().is_empty() && s.output().is_empty());
}

fn pair(server: Config) -> (ClientConn, ServerConn) {
    let mut c = ClientConn::new(Config::new());
    let mut s = ServerConn::new(server);
    let (ce, se) = pump(&mut c, &mut s);
    assert!(ce.is_empty() && se.is_empty(), "{ce:?} {se:?}");
    assert!(c.settings_acked() && s.settings_acked());
    (c, s)
}

fn get(path: &str) -> RequestParts<'_> {
    with_method(crate::Method::GET, path)
}
fn with_method(method: crate::Method, path: &str) -> RequestParts<'_> {
    RequestParts {
        target: crate::h2::conn::RequestTarget::origin(
            method,
            Scheme::Https,
            crate::Authority::parse("example.com").unwrap(),
            crate::OriginForm::parse(path).unwrap(),
        )
        .unwrap(),
        fields: &[],
        marks: RequestMarks::default(),
    }
}

fn client(config: ClientConfig) -> ClientConn {
    let mut c = ClientConn::new(config);
    let mut wire = vec![];
    frame::settings_frame(&[], frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
    feed_all(&mut c, &wire);
    assert!(drain_client(&mut c).is_empty());
    c.consume_output(c.output().len()).unwrap();
    c
}

#[test]
fn a_refused_request_wakes_without_reserving_a_stream() {
    let mut c = ClientConn::new(Config::new().try_max_output(10).unwrap());
    assert_eq!(
        c.send_request(&get("/"), AfterHeaders::End),
        Err(SendError::OutputFull)
    );
    assert_eq!(c.open_streams(), 0);
    c.consume_output(c.output().len()).unwrap();
    assert_eq!(drain_client(&mut c), [C::Writable(1)]);
    assert_eq!(c.open_streams(), 0);
    assert_eq!(c.send_request(&get("/"), AfterHeaders::End), Ok(sid(1)));
    assert_eq!(
        c.send_request(&get("/b"), AfterHeaders::End),
        Err(SendError::OutputFull)
    );
    c.consume_output(c.output().len()).unwrap();
    // Retrying before polling consumes the wake-up.
    assert_eq!(c.send_request(&get("/b"), AfterHeaders::End), Ok(sid(3)));
    c.consume_output(c.output().len()).unwrap();
    assert!(drain_client(&mut c).is_empty());
}

#[test]
fn test_client_preface_refuses_push() {
    let c = ClientConn::new(Config::new());
    let out = c.output();
    assert!(out.starts_with(crate::H2_PREFACE));
    let Decoded::Frame {
        frame: Frame::Settings(s),
        ..
    } = frame::decode(&out[crate::H2_PREFACE.len()..], frame::MAX_FRAME_SIZE_LIMIT).unwrap()
    else {
        panic!()
    };
    assert!(s.iter().any(|p| p == Parameter::EnablePush(false)));
}

#[test]
fn test_request_and_response_round_trip() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c
        .send_request(&get("/hello?x=1"), AfterHeaders::End)
        .unwrap();
    assert_eq!(stream.value(), 1);
    let (_, se) = pump(&mut c, &mut s);
    assert_eq!(
        se,
        [S::Request {
            stream: 1,
            target: "/hello?x=1".into(),
            end: true
        }]
    );
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"content-type", b"text/plain")],
            AfterHeaders::More
        ),
        Ok(ResponsePlan::Body)
    );
    s.send_data(stream, DataOffer::End(b"hi"))
        .map(SendProgress::accepted)
        .unwrap();
    let (ce, _) = pump(&mut c, &mut s);
    assert_eq!(
        ce,
        [
            C::Response {
                stream: 1,
                status: 200,
                end: false
            },
            C::Data {
                stream: 1,
                data: b"hi".to_vec(),
                end: true
            }
        ]
    );
    assert_eq!((c.open_streams(), s.open_streams()), (0, 0));
    // The next stream is 3.
    assert_eq!(
        c.send_request(&get("/"), AfterHeaders::End)
            .unwrap()
            .value(),
        3
    );
}

#[test]
fn test_request_body_informational_and_trailers() {
    let (mut c, mut s) = pair(Config::new());
    let head = RequestParts {
        target: crate::h2::conn::RequestTarget::origin(
            crate::Method::POST,
            Scheme::Https,
            crate::Authority::parse("example.com").unwrap(),
            crate::OriginForm::parse("/upload").unwrap(),
        )
        .unwrap(),
        fields: &[HeaderField::new(b"Content-Length", b"5")],
        marks: RequestMarks::default(),
    };
    let stream = c.send_request(&head, AfterHeaders::More).unwrap();
    assert_eq!(
        c.send_data(stream, DataOffer::More(b"hel"))
            .map(SendProgress::accepted),
        Ok(3)
    );
    // More than the content-length is refused.
    assert_eq!(
        c.send_data(stream, DataOffer::End(b"lo!"))
            .map(SendProgress::accepted),
        Err(SendError::LengthExceeded)
    );
    assert_eq!(
        c.send_data(stream, DataOffer::End(b"lo"))
            .map(SendProgress::accepted),
        Ok(2)
    );
    let (_, se) = pump(&mut c, &mut s);
    assert_eq!(
        se,
        [
            S::Request {
                stream: 1,
                target: "/upload".into(),
                end: false
            },
            S::Data {
                stream: 1,
                data: b"hel".to_vec(),
                end: false
            },
            S::Data {
                stream: 1,
                data: b"lo".to_vec(),
                end: true
            }
        ]
    );
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::EARLY_HINTS,
            &[HeaderField::new(b"link", b"</a.css>; rel=preload")],
            AfterHeaders::More
        ),
        Ok(ResponsePlan::Interim)
    );
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    s.send_data(stream, DataOffer::More(b"ok"))
        .map(SendProgress::accepted)
        .unwrap();
    let pending = s.output().len();
    for name in ["Content-Length", "HOST", "Proxy-Authorization"] {
        assert_eq!(
            s.send_trailers(stream, &[HeaderField::new(name.as_bytes(), b"1")]),
            Err(SendError::Field(
                crate::FieldSection::Trailers.field(0),
                Malformed::ForbiddenTrailer
            ))
        );
        assert_eq!(s.output().len(), pending);
    }
    s.send_trailers(stream, &[HeaderField::new(b"x-sum", b"1")])
        .unwrap();
    let (ce, _) = pump(&mut c, &mut s);
    assert_eq!(
        ce,
        [
            C::Informational {
                stream: 1,
                status: 103
            },
            C::Response {
                stream: 1,
                status: 200,
                end: false
            },
            C::Data {
                stream: 1,
                data: b"ok".to_vec(),
                end: false
            },
            C::Trailers {
                stream: 1,
                fields: 1
            }
        ]
    );
}

#[test]
fn test_head_response_carries_no_body() {
    let (mut c, mut s) = pair(Config::new());
    let head = RequestParts {
        ..with_method(crate::Method::HEAD, "/")
    };
    let stream = c.send_request(&head, AfterHeaders::End).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"10")],
            AfterHeaders::More
        ),
        Ok(ResponsePlan::Ended)
    );
    let (ce, _) = pump(&mut c, &mut s);
    assert_eq!(
        ce,
        [C::Response {
            stream: 1,
            status: 200,
            end: true
        }]
    );
    assert_eq!(c.open_streams(), 0);
}

#[test]
fn test_early_no_content_does_not_end_the_request_upload() {
    let (mut c, mut s) = pair(Config::new());
    let request = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"1")],
        ..with_method(crate::Method::POST, "/")
    };
    let stream = c.send_request(&request, AfterHeaders::More).unwrap();
    pump(&mut c, &mut s);
    for status in [crate::status::EARLY_HINTS, crate::status::NO_CONTENT] {
        assert_eq!(
            s.send_headers(
                stream,
                status,
                &[HeaderField::new(b"content-length", b"0")],
                AfterHeaders::More
            ),
            Err(SendError::Field(
                crate::FieldSection::Response.field(0),
                Malformed::ContentLength
            ))
        );
    }
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"1")],
            AfterHeaders::End
        ),
        Err(SendError::PrematureEnd)
    );
    assert!(s.output().is_empty());
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], AfterHeaders::More),
        Ok(ResponsePlan::Ended)
    );
    assert_eq!(
        pump(&mut c, &mut s).0,
        [C::Response {
            stream: 1,
            status: 204,
            end: true
        }]
    );
    assert_eq!(
        c.send_data(stream, DataOffer::End(b"x"))
            .map(SendProgress::accepted),
        Ok(1)
    );
    assert_eq!(
        pump(&mut c, &mut s).1,
        [S::Data {
            stream: 1,
            data: b"x".to_vec(),
            end: true
        }]
    );
}

#[test]
fn local_admission_survives_peer_settings() {
    let mut c = ClientConn::new(ClientConfig::new().try_max_concurrent_streams(1).unwrap());
    assert_eq!(c.stream_limit(), 1);
    let _ = c.send_request(&get("/"), AfterHeaders::End).unwrap();
    for remote in [9, 0, 2] {
        let mut wire = Vec::new();
        frame::settings_frame(
            &[Parameter::MaxConcurrentStreams(remote)],
            16_384,
            &mut wire,
        )
        .unwrap();
        feed_all(&mut c, &wire);
        while c.poll().unwrap().is_some() {}
        assert_eq!(c.stream_limit(), remote.min(1));
        assert_eq!(
            c.send_request(&get("/"), AfterHeaders::End),
            Err(SendError::Busy)
        );
    }
}

#[test]
fn test_the_peer_stream_limit_makes_the_client_wait() {
    let (mut c, mut s) = pair(Config::new().try_max_concurrent_streams(1).unwrap());
    let first = c.send_request(&get("/a"), AfterHeaders::End).unwrap();
    assert_eq!(
        c.send_request(&get("/b"), AfterHeaders::End),
        Err(SendError::Busy)
    );
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(first, crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    pump(&mut c, &mut s);
    assert!(c.send_request(&get("/b"), AfterHeaders::End).is_ok());
}

#[test]
fn test_request_head_checks() {
    let (mut c, _) = pair(Config::new());
    for bad in ["http://x/", "", "/a\rb"] {
        assert!(crate::OriginForm::parse(bad).is_none());
    }
    for bad in ["user@example.com", "", "127.1"] {
        assert!(crate::Authority::parse(bad).is_none());
    }
    assert!(crate::Method::from_bytes(b"G T").is_err());
    let pending = c.output().len();
    let bad = [
        RequestParts {
            fields: &[HeaderField::new(b"Connection", b"close")],
            ..get("/")
        },
        RequestParts {
            fields: &[HeaderField::new(b"Host", b"x")],
            ..get("/")
        },
        RequestParts {
            fields: &[HeaderField::new(b"a b", b"1")],
            ..get("/")
        },
        RequestParts {
            fields: &[HeaderField::new(b"x", b"a\r\nb")],
            ..get("/")
        },
        RequestParts {
            fields: &[HeaderField::new(b"te", b"gzip")],
            ..get("/")
        },
    ];
    for head in bad {
        assert!(
            matches!(
                c.send_request(&head, AfterHeaders::End),
                Err(SendError::Field(..))
            ),
            "{head:?}"
        );
    }
    assert_eq!(pending, c.output().len());
    // CONNECT carries no :scheme or :path.
    let connect = RequestParts {
        target: RequestTarget::connect(TunnelAuthority::parse("example.com:443").unwrap()),
        ..get("/")
    };
    assert!(c.send_request(&connect, AfterHeaders::More).is_ok());
    // A body promised as empty with END_STREAM is fine; a non-empty one is not.
    let head = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"3")],
        ..get("/")
    };
    assert_eq!(
        c.send_request(&head, AfterHeaders::End),
        Err(SendError::PrematureEnd)
    );
}

#[test]
fn test_request_content_length_requires_one_unsigned_decimal() {
    let mut c = ClientConn::new(Config::new());
    let pending = c.output().len();
    for fields in [
        &[HeaderField::new(b"content-length", b"+5")][..],
        &[HeaderField::new(b"content-length", b"18446744073709551616")],
        &[
            HeaderField::new(b"content-length", b"5"),
            HeaderField::new(b"Content-Length", b"5"),
        ],
    ] {
        let request = RequestParts { fields, ..get("/") };
        assert_eq!(
            c.send_request(&request, AfterHeaders::More),
            Err(SendError::Field(
                crate::FieldSection::Request.field(fields.len() - 1),
                Malformed::ContentLength
            ))
        );
        assert_eq!(c.output().len(), pending);
    }
    let request = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"5")],
        ..get("/")
    };
    assert!(c.send_request(&request, AfterHeaders::More).is_ok());
}

#[test]
fn test_goaway_refuses_unprocessed_streams() {
    let (mut c, mut s) = pair(Config::new());
    for path in ["/a", "/b", "/c"] {
        c.send_request(&get(path), AfterHeaders::End).unwrap();
    }
    pump(&mut c, &mut s);
    // A server that processed stream 1 only.
    let mut wire = vec![];
    frame::encode(
        &Frame::GoAway {
            last_stream: Some(sid(1)),
            code: ErrorCode::NO_ERROR,
            debug: b"",
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    let ce = drain_client(&mut c);
    assert_eq!(
        ce,
        [
            C::GoAway(ErrorCode::NO_ERROR),
            C::Reset {
                stream: 3,
                outcome: ResetOutcome::Excluded {
                    code: ErrorCode::NO_ERROR,
                    last_stream: Some(sid(1))
                },
            },
            C::Reset {
                stream: 5,
                outcome: ResetOutcome::Excluded {
                    code: ErrorCode::NO_ERROR,
                    last_stream: Some(sid(1))
                },
            }
        ]
    );
    assert_eq!(c.open_streams(), 1);
    assert_eq!(
        c.send_request(&get("/d"), AfterHeaders::End),
        Err(SendError::GoingAway)
    );
}

fn goaway(last: u32, code: ErrorCode) -> Vec<u8> {
    let mut wire = vec![];
    let frame = Frame::GoAway {
        last_stream: StreamId::new(last),
        code,
        debug: b"",
    };
    frame::encode(&frame, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
    wire
}

/// Four streams, of which 3 had an interim head and 7 a final one. Being left
/// out says that nothing was done with the request, and a head says otherwise.
#[test]
fn a_later_goaway_leaves_out_more_streams_under_its_own_code() {
    let mut c = client_with_stream("GET");
    for _ in 0..3 {
        c.send_request(&get("/"), AfterHeaders::End).unwrap();
    }
    let mut enc = initial_encoder();
    headers(&mut c, &mut enc, 3, &[(b":status", b"103")], false);
    headers(&mut c, &mut enc, 7, &[(b":status", b"200")], false);
    feed_all(&mut c, &goaway(7, ErrorCode::NO_ERROR));
    assert_eq!(drain_client(&mut c), [C::GoAway(ErrorCode::NO_ERROR)]);
    feed_all(&mut c, &goaway(1, ErrorCode::ENHANCE_YOUR_CALM));
    let code = ErrorCode::ENHANCE_YOUR_CALM;
    let last_stream = Some(sid(1));
    let answered = ResetOutcome::Other(ResetCause::GoAway { code, last_stream });
    let excluded = ResetOutcome::Excluded { code, last_stream };
    assert_eq!(
        drain_client(&mut c),
        [(3, answered), (5, excluded), (7, answered)]
            .map(|(stream, outcome)| C::Reset { stream, outcome })
    );
    assert_eq!(c.open_streams(), 1);

    // What was left out may be on its way elsewhere by now.
    feed_all(&mut c, &goaway(3, ErrorCode::NO_ERROR));
    let raised = ConnErrorKind::Protocol(Violation::GoAwayRaised);
    assert_eq!(drain_client(&mut c), [C::Error(raised)]);
}

#[test]
fn only_a_refusal_without_any_head_says_that_nothing_was_done() {
    let peer = |code| ResetOutcome::Other(ResetCause::Peer(code));
    let refused = ErrorCode::REFUSED_STREAM;
    for (head, code, outcome) in [
        (None, refused, ResetOutcome::Refused),
        (None, ErrorCode::CANCEL, peer(ErrorCode::CANCEL)),
        (Some(&b"103"[..]), refused, peer(refused)),
        (Some(b"200"), refused, peer(refused)),
    ] {
        let mut c = client_with_stream("GET");
        if let Some(status) = head {
            let fields = [(&b":status"[..], status)];
            let expected = match status {
                b"103" => C::Informational {
                    stream: 1,
                    status: 103,
                },
                b"200" => C::Response {
                    stream: 1,
                    status: 200,
                    end: false,
                },
                _ => unreachable!(),
            };
            assert_eq!(
                headers(&mut c, &mut initial_encoder(), 1, &fields, false),
                [expected]
            );
        }
        assert_eq!(c.open_streams(), 1);
        let mut wire = vec![];
        let stream = sid(1);
        frame::encode(
            &Frame::RstStream { stream, code },
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut wire,
        )
        .unwrap();
        feed_all(&mut c, &wire);
        let reset = C::Reset { stream: 1, outcome };
        assert_eq!(drain_client(&mut c), [reset], "{head:?} {code}");
        assert_eq!(c.open_streams(), 0);
        assert!(c.can_open());
    }
}

/// A message is about this layer, and what it stands on is the source.
#[test]
fn an_error_that_holds_an_error_names_it_as_its_source() {
    use std::error::Error;
    let peer = crate::HttpRule::InvalidTarget;
    let frame = FrameError::ZeroIncrement;
    for (error, cause) in [
        (
            &ConnError::new(ConnErrorKind::Frame(frame)) as &dyn Error,
            &frame as &dyn Error,
        ),
        (
            &SendError::Field(crate::FieldSection::Request.field(0), Malformed::Te),
            &Malformed::Te,
        ),
        (&Rejection::Malformed(Malformed::Te), &Malformed::Te),
        (&Malformed::Http(peer), &peer),
    ] {
        assert_eq!(error.source().unwrap().to_string(), cause.to_string());
        assert!(!error.to_string().contains(&cause.to_string()));
    }
    assert!(
        ConnError::new(ConnErrorKind::FlowControl)
            .source()
            .is_none()
    );
}

#[test]
fn test_server_graceful_shutdown_seen_by_a_client() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c.send_request(&get("/a"), AfterHeaders::End).unwrap();
    pump(&mut c, &mut s);
    s.shutdown();
    let (ce, _) = pump(&mut c, &mut s);
    assert_eq!(ce, [C::GoAway(ErrorCode::NO_ERROR)]);
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    let (ce, _) = pump(&mut c, &mut s);
    assert_eq!(
        ce,
        [C::Response {
            stream: 1,
            status: 204,
            end: true
        }]
    );
    assert!(s.is_done());
    assert!(c.is_done());
}

#[test]
fn test_client_shutdown() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c.send_request(&get("/a"), AfterHeaders::End).unwrap();
    c.shutdown();
    assert_eq!(
        c.send_request(&get("/b"), AfterHeaders::End),
        Err(SendError::GoingAway)
    );
    let (_, se) = pump(&mut c, &mut s);
    assert!(matches!(se.first(), Some(S::Request { .. })));
    assert!(!c.is_done());
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    pump(&mut c, &mut s);
    assert!(c.is_done());
}

#[test]
fn test_the_last_stream_identifier_is_used_and_then_no_other() {
    let mut c = ClientConn::new(Config::new());
    assert!(c.can_open(), "before the peer's settings");
    c.side.next_stream = Some(ClientId::checked(StreamId::MAX));
    assert!(c.can_open());
    assert_eq!(
        c.send_request(&get("/last"), AfterHeaders::End),
        Ok(StreamId::MAX)
    );
    assert!(!c.can_open());
    for _ in 0..2 {
        assert_eq!(
            c.send_request(&get("/none"), AfterHeaders::End),
            Err(SendError::GoingAway)
        );
    }
    assert_eq!(c.open_streams(), 1);

    let (mut c, _) = pair(Config::new());
    c.shutdown();
    assert!(!c.can_open());
    c.close(ErrorCode::NO_ERROR);
    assert!(!c.can_open());
}

// ---- A misbehaving server, written by hand.

/// A client past the settings exchange, with stream 1 open.
fn client_with_stream(method: &str) -> ClientConn {
    let mut c = ClientConn::new(Config::new());
    let mut wire = vec![];
    frame::settings_frame(&[], frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
    feed_all(&mut c, &wire);
    assert!(drain_client(&mut c).is_empty());
    let mut request = get("/");
    let method = method.parse().unwrap();
    if method == crate::Method::CONNECT {
        request.target = RequestTarget::connect(TunnelAuthority::parse("example.com:443").unwrap());
    } else {
        request = with_method(method, "/");
    }
    c.send_request(&request, AfterHeaders::End).unwrap();
    c
}

fn headers(
    c: &mut ClientConn,
    enc: &mut Encoder,
    stream: u32,
    fields: &[(&[u8], &[u8])],
    end: bool,
) -> Vec<C> {
    let mut block = vec![];
    enc.encode(
        &fields
            .iter()
            .map(|(n, v)| HeaderField::new(n, v))
            .collect::<Vec<_>>(),
        &mut block,
    )
    .unwrap();
    let mut wire = vec![];
    frame::encode(
        &Frame::Headers {
            stream: sid(stream),
            end_stream: end,
            end_headers: true,
            priority: None,
            fragment: &block,
            padding: None,
        },
        frame::MAX_FRAME_SIZE_LIMIT,
        &mut wire,
    )
    .unwrap();
    feed_all(c, &wire);
    drain_client(c)
}

fn rejected(reason: Malformed) -> Vec<C> {
    vec![C::Reset {
        stream: 1,
        outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Fields(
            Rejection::Malformed(reason),
        ))),
    }]
}

#[test]
fn test_malformed_responses_are_reset() {
    type Fields = &'static [(&'static [u8], &'static [u8])];
    let cases: [(Fields, bool, Malformed); 10] = [
        (&[(b"content-type", b"x")], false, Malformed::Status),
        (&[(b":status", b"20")], false, Malformed::Status),
        (&[(b":status", b"600")], false, Malformed::Status),
        (&[(b":status", b"101")], false, Malformed::Status),
        (&[(b":status", b"100")], true, Malformed::Status),
        (
            &[(b":status", b"200"), (b":path", b"/")],
            false,
            Malformed::UnknownPseudo,
        ),
        (
            &[(b":status", b"200"), (b"Content-Type", b"x")],
            false,
            Malformed::FieldName,
        ),
        (
            &[(b":status", b"204"), (b"transfer-encoding", b"chunked")],
            true,
            Malformed::ConnectionSpecific,
        ),
        (
            &[(b":status", b"204"), (b"content-length", b"+0")],
            true,
            Malformed::ContentLength,
        ),
        (
            &[(b":status", b"200"), (b"content-length", b"4")],
            true,
            Malformed::ContentLength,
        ),
    ];
    for (fields, end, why) in cases {
        let mut c = client_with_stream("GET");
        let got = headers(&mut c, &mut initial_encoder(), 1, fields, end);
        assert_eq!(got, rejected(why), "{fields:?}");
        assert_eq!(c.open_streams(), 0);
    }
}

/// A complete response is not lost to a field that its server should have
/// kept out of the trailers. `te` is for requests alone, there as in a head.
#[test]
fn response_trailers_lose_only_what_may_not_be_sent() {
    let mut c = client_with_stream("GET");
    let mut enc = initial_encoder();
    let open = |c: &mut ClientConn, enc: &mut Encoder| {
        let got = headers(c, enc, 1, &[(b":status", b"200")], false);
        assert!(matches!(got[..], [C::Response { end: false, .. }]));
    };
    open(&mut c, &mut enc);
    let sent: &[(&[u8], &[u8])] = &[
        (b"date", b"now"),
        (b"vary", b"accept"),
        (b"set-cookie", b"a=1"),
        (b"content-length", b"9"),
        (b"x-sum", b"1"),
    ];
    assert_eq!(
        headers(&mut c, &mut enc, 1, sent, true),
        [C::Trailers {
            stream: 1,
            fields: 1
        }]
    );
    assert_eq!(c.open_streams(), 0);

    let mut c = client_with_stream("GET");
    let mut enc = initial_encoder();
    open(&mut c, &mut enc);
    let sent: &[(&[u8], &[u8])] = &[(b"date", b"now"), (b"te", b"trailers")];
    let got = headers(&mut c, &mut enc, 1, sent, true);
    assert_eq!(got, rejected(Malformed::Te));
}

#[test]
fn test_response_body_rules() {
    let data = |c: &mut ClientConn, d: &[u8], end: bool| {
        let mut wire = vec![];
        frame::encode(
            &Frame::Data {
                stream: sid(1),
                end_stream: end,
                data: d,
                padding: None,
            },
            frame::MAX_FRAME_SIZE_LIMIT,
            &mut wire,
        )
        .unwrap();
        feed_all(c, &wire);
        drain_client(c)
    };
    let reset = |error: StreamError| {
        assert_eq!(error.code(), ErrorCode::PROTOCOL_ERROR);
        C::Reset {
            stream: 1,
            outcome: ResetOutcome::Other(ResetCause::Local(error)),
        }
    };
    // DATA before the response head.
    let mut c = client_with_stream("GET");
    assert_eq!(
        data(&mut c, b"x", true),
        [reset(StreamError::DataBeforeResponse)]
    );
    // A 204 cannot carry content, with or without a declared length.
    let mut c = client_with_stream("GET");
    headers(
        &mut c,
        &mut initial_encoder(),
        1,
        &[(b":status", b"204")],
        false,
    );
    assert_eq!(
        data(&mut c, b"x", true),
        [reset(StreamError::LengthExceeded)]
    );
    for (method, status) in [("GET", b"204"), ("GET", b"304"), ("HEAD", b"200")] {
        let mut c = client_with_stream(method);
        let got = headers(
            &mut c,
            &mut initial_encoder(),
            1,
            &[(b":status", status), (b"content-length", b"1")],
            false,
        );
        assert!(matches!(got.as_slice(), [C::Response { end: false, .. }]));
        assert_eq!(
            data(&mut c, b"x", true),
            [reset(StreamError::LengthExceeded)]
        );
    }
    // Tunnel DATA is independent of any Content-Length on a 2xx.
    let mut c = client_with_stream("CONNECT");
    headers(
        &mut c,
        &mut initial_encoder(),
        1,
        &[(b":status", b"200"), (b"content-length", b"0")],
        false,
    );
    assert_eq!(
        data(&mut c, b"x", true),
        [C::Data {
            stream: 1,
            data: b"x".to_vec(),
            end: true
        }]
    );
    let mut c = client_with_stream("CONNECT");
    assert_eq!(
        headers(
            &mut c,
            &mut initial_encoder(),
            1,
            &[(b":status", b"407"), (b"content-length", b"1")],
            true
        ),
        rejected(Malformed::ContentLength)
    );
    // More than the content-length.
    let mut c = client_with_stream("GET");
    let mut enc = initial_encoder();
    headers(
        &mut c,
        &mut enc,
        1,
        &[(b":status", b"200"), (b"content-length", b"2")],
        false,
    );
    assert_eq!(
        data(&mut c, b"abc", true),
        [reset(StreamError::LengthExceeded)]
    );
    // A HEAD response's content-length promises nothing on the wire.
    let mut c = client_with_stream("HEAD");
    let mut enc = initial_encoder();
    let got = headers(
        &mut c,
        &mut enc,
        1,
        &[(b":status", b"200"), (b"content-length", b"10")],
        true,
    );
    assert_eq!(
        got,
        [C::Response {
            stream: 1,
            status: 200,
            end: true
        }]
    );
}

#[test]
fn test_server_only_frames_end_the_connection() {
    // PUSH_PROMISE: push was refused in the client's SETTINGS.
    let mut c = client_with_stream("GET");
    let mut wire = vec![];
    frame::encode(
        &Frame::PushPromise {
            stream: sid(1),
            end_headers: true,
            promised: sid(2),
            fragment: b"\x82",
            padding: None,
        },
        frame::MAX_FRAME_SIZE_LIMIT,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::PushPromise))]
    );
    // PRIORITY_UPDATE is a client's frame.
    let mut c = client_with_stream("GET");
    let mut wire = vec![];
    frame::encode(
        &Frame::PriorityUpdate {
            prioritized: sid(1),
            field: b"u=1",
        },
        frame::MAX_FRAME_SIZE_LIMIT,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::PriorityUpdate))]
    );
    // A response on a stream the client never opened.
    let mut c = client_with_stream("GET");
    let got = headers(
        &mut c,
        &mut initial_encoder(),
        5,
        &[(b":status", b"200")],
        true,
    );
    assert!(matches!(
        got.as_slice(),
        [C::Error(ConnErrorKind::Protocol(
            Violation::IdleStream { .. }
        ))]
    ));
    // The first frame must be SETTINGS.
    let mut c = ClientConn::new(Config::new());
    let mut wire = vec![];
    frame::encode(
        &Frame::Ping {
            ack: false,
            payload: [0; 8],
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::SettingsFirst))]
    );
}

#[test]
fn test_server_resets_do_not_count_against_the_client() {
    let (mut c, mut s) = pair(Config::new());
    for _ in 0..500 {
        let stream = c.send_request(&get("/"), AfterHeaders::End).unwrap();
        pump(&mut c, &mut s);
        s.reset(stream, ErrorCode::CANCEL);
        let (ce, _) = pump(&mut c, &mut s);
        assert!(!ce.iter().any(|e| matches!(e, C::Error(_))), "{ce:?}");
    }
}

#[test]
fn test_continuation_flood_from_a_server_is_refused() {
    let mut c = client_with_stream("GET");
    let mut wire = vec![];
    frame::encode(
        &Frame::Headers {
            stream: sid(1),
            end_stream: true,
            end_headers: false,
            priority: None,
            fragment: b"",
            padding: None,
        },
        frame::MAX_FRAME_SIZE_LIMIT,
        &mut wire,
    )
    .unwrap();
    for _ in 0..1000 {
        frame::encode(
            &Frame::Continuation {
                stream: sid(1),
                end_headers: false,
                fragment: b"",
            },
            frame::MAX_FRAME_SIZE_LIMIT,
            &mut wire,
        )
        .unwrap();
    }
    let mut got = vec![];
    for chunk in wire.chunks(4096) {
        feed_all(&mut c, chunk);
        got.extend(drain_client(&mut c));
        if !got.is_empty() {
            // The error is sticky: every later call reports it again.
            break;
        }
    }
    assert_eq!(
        got,
        [C::Error(ConnErrorKind::Budget(
            ConnectionBudget::Continuations {
                stream: sid(1),
                limit: ClientConfig::new().get_max_continuations()
            }
        ))]
    );
}

#[test]
fn test_client_never_sends_the_connect_protocol_setting() {
    let c = ClientConn::new(ClientConfig::new());
    let out = c.output();
    let Decoded::Frame {
        frame: Frame::Settings(s),
        ..
    } = frame::decode(&out[crate::H2_PREFACE.len()..], frame::MAX_FRAME_SIZE_LIMIT).unwrap()
    else {
        panic!()
    };
    assert!(
        s.iter()
            .all(|p| !matches!(p, Parameter::EnableConnectProtocol(_)))
    );
}

#[test]
fn interleaved_outbound_headers_preserve_inbound_continuations() {
    // :status 200, then literal indexed x-test: abc, reused by stream 3.
    let block = b"\x88\x40\x06x-test\x03abc";
    for split in 0..=block.len() {
        let (mut c, _) = pair(Config::new());
        let first = c.send_request(&get("/"), AfterHeaders::End).unwrap();
        let mut buf = Vec::new();
        frame::encode(
            &Frame::Headers {
                stream: first,
                end_stream: true,
                end_headers: false,
                priority: None,
                fragment: &block[..split],
                padding: None,
            },
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut buf,
        )
        .unwrap();
        assert_eq!(c.feed(&buf), buf.len());
        assert!(c.poll().unwrap().is_none());
        let second = c
            .send_request(&get("/private"), AfterHeaders::More)
            .unwrap();
        c.send_trailers(second, &[HeaderField::new(b"x-extra", b"value")])
            .unwrap();
        buf.clear();
        frame::encode(
            &Frame::Continuation {
                stream: first,
                end_headers: true,
                fragment: &block[split..],
            },
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut buf,
        )
        .unwrap();
        frame::encode(
            &Frame::Headers {
                stream: second,
                end_stream: true,
                end_headers: true,
                priority: None,
                fragment: b"\x88\xbe",
                padding: None,
            },
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut buf,
        )
        .unwrap();
        assert_eq!(c.feed(&buf), buf.len());
        for id in [first, second] {
            let Some(Event::Response {
                stream,
                status:
                    StatusField {
                        status: crate::status::OK,
                        ..
                    },
                fields,
                ..
            }) = c.poll().unwrap()
            else {
                panic!()
            };
            assert_eq!(id, stream);
            assert_eq!(fields.len(), 2);
            assert_eq!(fields.get("x-test"), Some(&b"abc"[..]));
        }
    }
}

#[test]
fn matching_acks_are_exempt_once() {
    let (mut c, _) = pair(Config::new());
    for n in 1..=1100u64 {
        assert_eq!(c.ping(), Probe::Queued);
        assert_eq!(c.ping(), Probe::Outstanding);
        let mut ack = Vec::new();
        frame::encode(
            &Frame::Ping {
                payload: n.to_be_bytes(),
                ack: true,
            },
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut ack,
        )
        .unwrap();
        c.consume_output(c.output().len()).unwrap();
        feed_all(&mut c, &ack);
        assert!(c.poll().unwrap().is_none());
        assert!(c.pending_ping().is_none());
    }
    let mut ack = Vec::new();
    frame::encode(
        &Frame::Ping {
            payload: 1100u64.to_be_bytes(),
            ack: true,
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut ack,
    )
    .unwrap();
    feed_all(&mut c, &ack.repeat(1001));
    assert!(c.poll().is_err());
    assert_eq!(c.ping(), Probe::Finished);
}

/// A probe never carries the payload of another ping this connection sends,
/// even once the count wraps: its ACK would be taken for the other's.
#[test]
fn probe_payloads_stay_clear_of_the_reserved_ones() {
    for reserved in [SHUTDOWN_PING, BDP_PING] {
        assert_ne!(reserved[0], 0);
    }
    let (mut c, _) = pair(Config::new());
    c.probes.sequence.0 = u64::MAX >> 8;
    assert_eq!(c.ping(), Probe::Queued);
    assert_eq!(c.probes.normal.map(|(payload, _)| payload), Some([0; 8]));
}

#[test]
fn window_credit_is_bounded_even_after_useful_work() {
    for stream in [
        FlowTarget::Connection,
        FlowTarget::Stream(sid(1)),
        FlowTarget::Stream(sid(3)),
    ] {
        let mut c = client_with_stream("GET");
        let other = c.send_request(&get("/"), AfterHeaders::End).unwrap();
        c.reset(other, ErrorCode::CANCEL);
        for _ in 0..2000 {
            let _paid = c.ledger.work();
        }
        let mut wire = vec![];
        frame::encode(
            &Frame::WindowUpdate {
                stream,
                increment: Increment::new(1).unwrap(),
            },
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut wire,
        )
        .unwrap();
        feed_all(&mut c, &wire.repeat(1001));
        assert!(
            drain_client(&mut c).contains(&C::Error(ConnErrorKind::Budget(
                ConnectionBudget::Control(ClientConfig::new().get_control_budget())
            )))
        );
    }
}

#[test]
fn sensitive_fields_do_not_enter_the_dynamic_table() {
    let mut c = client_with_stream("GET");
    let req = RequestParts {
        fields: &[HeaderField::sensitive(b"X-Private", b"password")],
        ..get("/")
    };
    let size = c.out.encoder.table_size();
    c.send_request(&req, AfterHeaders::End).unwrap();
    assert_eq!(c.out.encoder.table_size(), size);
}

#[test]
fn informational_cap_is_per_stream() {
    let mut c = ClientConn::new(Config::new().max_interim(1));
    let mut wire = vec![];
    frame::settings_frame(&[], frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
    feed_all(&mut c, &wire);
    assert!(drain_client(&mut c).is_empty());
    let first = c
        .send_request(&get("/"), AfterHeaders::End)
        .unwrap()
        .value();
    let second = c
        .send_request(&get("/"), AfterHeaders::End)
        .unwrap()
        .value();
    let mut enc = initial_encoder();
    for stream in [first, second] {
        assert_eq!(
            headers(&mut c, &mut enc, stream, &[(b":status", b"103")], false),
            [C::Informational {
                stream,
                status: 103
            }]
        );
    }
    assert_eq!(
        headers(&mut c, &mut enc, first, &[(b":status", b"100")], false),
        [C::Reset {
            stream: first,
            outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Fields(
                Rejection::OverLimit(OverLimit::interim(1))
            )))
        }]
    );
    assert_eq!(
        headers(&mut c, &mut enc, second, &[(b":status", b"204")], true),
        [C::Response {
            stream: second,
            status: 204,
            end: true
        }]
    );
}

/// One response head may be as large as all of them together.
#[test]
fn informational_heads_share_the_size_of_one() {
    let early: [(&[u8], &[u8]); 2] = [(b":status", b"103"), (b"link", &[b'x'; 100])];
    let size: usize = early.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
    let size = u32::try_from(size).unwrap();
    for (limit, allowed) in [(2 * size, 2), (2 * size - 1, 1)] {
        let mut c = client(Config::new().try_max_header_list_size(limit).unwrap());
        let mut enc = initial_encoder();
        let stream = c
            .send_request(&get("/"), AfterHeaders::End)
            .unwrap()
            .value();
        for n in 0..=allowed {
            let events = headers(&mut c, &mut enc, stream, &early, false);
            if n < allowed {
                let status = 103;
                assert_eq!(events, [C::Informational { stream, status }]);
            } else {
                let reason = Rejection::OverLimit(OverLimit::interim_lists(limit));
                assert_eq!(
                    events,
                    [C::Reset {
                        stream,
                        outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Fields(
                            reason
                        )))
                    }]
                );
            }
        }
    }
}

#[test]
fn informational_heads_forbid_content_length() {
    let mut c = client_with_stream("GET");
    let events = headers(
        &mut c,
        &mut initial_encoder(),
        1,
        &[(b":status", b"103"), (b"content-length", b"0")],
        false,
    );
    assert_eq!(events, rejected(Malformed::ContentLength));
}

#[test]
fn repeated_settings_preserve_intermediate_limits() {
    let mut c = client_with_stream("GET");
    assert!(c.out.encoder.table_size() > 0);
    let mut wire = vec![];
    frame::settings_frame(
        &[
            Parameter::HeaderTableSize(0),
            Parameter::HeaderTableSize(4096),
        ],
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    assert!(drain_client(&mut c).is_empty());
    assert_eq!(c.out.encoder.table_size(), 0);
    assert_eq!(c.out.encoder.table_max(), 4096);

    wire.clear();
    frame::encode(
        &Frame::WindowUpdate {
            stream: FlowTarget::Stream(sid(1)),
            increment: Increment::new(1).unwrap(),
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    frame::settings_frame(
        &[
            Parameter::InitialWindowSize(WindowSize::new(MAX_WINDOW).unwrap()),
            Parameter::InitialWindowSize(WindowSize::new(65535).unwrap()),
        ],
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    assert_eq!(drain_client(&mut c), [C::Error(ConnErrorKind::FlowControl)]);
}
#[test]
fn stream_errors_cannot_precede_initial_settings() {
    let mut c = ClientConn::new(Config::new());
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    feed_all(&mut c, &[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::SettingsFirst))]
    );
}

/// A `RST_STREAM(NO_ERROR)` before `END_STREAM` ends the body with a reset,
/// never with a clean end, so a truncated download cannot look complete
/// (rama #1402). The session turns the reset into `ErrorKind::Reset`.
#[test]
fn a_no_error_reset_before_the_end_is_not_a_clean_end() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c.send_request(&get("/file"), AfterHeaders::End).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"10")],
            AfterHeaders::More
        ),
        Ok(ResponsePlan::Body)
    );
    s.send_data(stream, DataOffer::More(b"half"))
        .map(SendProgress::accepted)
        .unwrap();
    s.reset(stream, ErrorCode::NO_ERROR);
    let (ce, _) = pump(&mut c, &mut s);
    assert!(
        !ce.iter().any(|e| matches!(e, C::Data { end: true, .. })),
        "{ce:?}"
    );
    assert_eq!(
        ce.last(),
        Some(&C::Reset {
            stream: 1,
            outcome: ResetOutcome::Other(ResetCause::Peer(ErrorCode::NO_ERROR)),
        }),
        "{ce:?}"
    );
}

#[test]
fn trace_never_sends_content_or_credentials() {
    let mut client = ClientConn::new(Config::new());
    let trace = RequestParts {
        ..with_method(crate::Method::TRACE, "/")
    };
    let before = client.output().len();
    for field in [
        HeaderField::new(b"Authorization", b"value"),
        HeaderField::new(b"Proxy-Authorization", b"value"),
        HeaderField::new(b"cOoKiE", b"value"),
        HeaderField::new(b"X-Api-Key", b"value"),
        HeaderField::sensitive(b"x-id", b"value"),
    ] {
        let request = RequestParts {
            fields: &[field],
            ..trace.clone()
        };
        assert_eq!(
            client.send_request(&request, AfterHeaders::End),
            Err(SendError::Field(
                crate::FieldSection::Request.field(0),
                Malformed::TraceCredential
            ))
        );
    }
    let request = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"1")],
        ..trace.clone()
    };
    assert_eq!(
        client.send_request(&request, AfterHeaders::More),
        Err(SendError::BodyForbidden)
    );
    assert_eq!(client.output().len(), before);
    assert_eq!(
        client.send_request(&trace, AfterHeaders::More),
        Err(SendError::BodyForbidden)
    );
    let trace = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"0")],
        ..trace
    };
    let stream = client.send_request(&trace, AfterHeaders::More).unwrap();
    assert_eq!(
        client
            .send_data(stream, DataOffer::End(b"x"))
            .map(SendProgress::accepted),
        Err(SendError::BodyForbidden)
    );
    assert_eq!(
        client
            .send_data(stream, DataOffer::End(b""))
            .map(SendProgress::accepted),
        Ok(0)
    );
}

#[test]
fn trace_checks_credentials_in_request_trailers() {
    let (mut client, mut server) = pair(Config::new());
    let trace = RequestParts {
        ..with_method(crate::Method::TRACE, "/")
    };
    assert_eq!(
        client.send_request(&trace, AfterHeaders::More),
        Err(SendError::BodyForbidden)
    );
    let trace = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"0")],
        ..trace
    };
    let stream = client.send_request(&trace, AfterHeaders::More).unwrap();
    let before = client.output().to_vec();
    for field in [
        HeaderField::new(b"X-Api-Key", b"value"),
        HeaderField::sensitive(b"x-id", b"value"),
    ] {
        assert_eq!(
            client.send_trailers(stream, &[field]),
            Err(SendError::Field(
                crate::FieldSection::Trailers.field(0),
                Malformed::TraceCredential
            ))
        );
        assert_eq!(client.output(), before.as_slice());
    }
    client
        .send_trailers(stream, &[HeaderField::new(b"x-id", b"1")])
        .unwrap();
    let (_, requests) = pump(&mut client, &mut server);
    assert!(matches!(
        requests.as_slice(),
        [S::Request { end: false, .. }, S::Trailers { stream: 1 }]
    ));

    // The restriction is on the request, even when the response has trailers too.
    assert_eq!(
        server.send_headers(stream, crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    server
        .send_trailers(stream, &[HeaderField::sensitive(b"x-id", b"2")])
        .unwrap();
    let (responses, _) = pump(&mut client, &mut server);
    assert!(matches!(
        responses.last(),
        Some(C::Trailers {
            stream: 1,
            fields: 1
        })
    ));
}

#[test]
fn no_continue_expectation_for_an_empty_request() {
    let mut client = ClientConn::new(Config::new());
    let expect = HeaderField::new(b"Expect", b"other, 100-Continue");
    let request = RequestParts {
        fields: &[expect],
        ..get("/")
    };
    let empty = RequestParts {
        fields: &[expect, HeaderField::new(b"content-length", b"0")],
        ..get("/")
    };
    let before = client.output().len();
    assert_eq!(
        client.send_request(&request, AfterHeaders::End),
        Err(SendError::ContinueNeedsBody)
    );
    assert_eq!(
        client.send_request(&empty, AfterHeaders::More),
        Err(SendError::ContinueNeedsBody)
    );
    assert_eq!(client.output().len(), before);
    assert!(client.send_request(&request, AfterHeaders::More).is_ok());
}

/// The server's limit counts here, not the client's own.
#[test]
fn many_streams_given_up_at_once_are_all_remembered() {
    let mut c = client_with_stream("GET");
    let mut ids = vec![1];
    for _ in 1..300 {
        ids.push(
            c.send_request(&get("/"), AfterHeaders::End)
                .unwrap()
                .value(),
        );
    }
    for &id in &ids {
        c.reset(sid(id), ErrorCode::CANCEL);
    }
    let mut wire = vec![];
    for &id in &ids {
        wire.extend(data(id, true));
    }
    assert!(ids.iter().all(|&id| c.recently_reset(sid(id))));
    assert_eq!(c.feed(&wire), wire.len());
    let events = drain_client(&mut c);
    assert!(events.is_empty(), "{events:?}");
}

fn data(stream: u32, end_stream: bool) -> Vec<u8> {
    let mut wire = vec![];
    let frame = Frame::Data {
        stream: sid(stream),
        end_stream,
        data: b"late",
        padding: None,
    };
    frame::encode(&frame, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
    wire
}

/// One after the other, so that the client never has many open.
#[test]
fn late_frames_on_a_forgotten_stream_do_not_end_the_connection() {
    let mut c = client_with_stream("GET");
    c.reset(sid(1), ErrorCode::CANCEL);
    for _ in 0..300 {
        let stream = c.send_request(&get("/"), AfterHeaders::End).unwrap();
        c.reset(stream, ErrorCode::CANCEL);
    }
    assert!(!c.recently_reset(sid(1)) && !c.recently_reset(sid(3)));
    feed_all(&mut c, &data(1, false));
    let events = drain_client(&mut c);
    assert!(events.is_empty(), "{events:?}");
    let mut enc = initial_encoder();
    let ok = [(&b":status"[..], &b"200"[..])];
    let events = headers(&mut c, &mut enc, 3, &ok, false);
    assert!(events.is_empty(), "{events:?}");

    let stream = c
        .send_request(&get("/"), AfterHeaders::End)
        .unwrap()
        .value();
    let response = C::Response {
        stream,
        status: 200,
        end: true,
    };
    assert_eq!(headers(&mut c, &mut enc, stream, &ok, true), [response]);
}

/// A server that had begun to answer a stream that its `GOAWAY` leaves out.
#[test]
fn late_data_on_a_stream_left_out_spares_the_others() {
    let mut c = client_with_stream("GET");
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    let mut enc = initial_encoder();
    let ok = [(&b":status"[..], &b"200"[..])];
    headers(&mut c, &mut enc, 3, &ok, false);
    feed_all(&mut c, &goaway(1, ErrorCode::NO_ERROR));
    assert_eq!(drain_client(&mut c).len(), 2);
    feed_all(&mut c, &data(3, true));
    let events = drain_client(&mut c);
    assert!(events.is_empty(), "{events:?}");
    let response = C::Response {
        stream: 1,
        status: 200,
        end: true,
    };
    assert_eq!(headers(&mut c, &mut enc, 1, &ok, true), [response]);
}

/// A client completes a response when it has read it, so a connection that
/// has served it well survives a bad one now and then.
#[test]
fn bad_responses_weigh_against_the_good_ones() {
    let bad_until_the_end = |good: u32| {
        let mut c = client_with_stream("GET");
        let mut enc = initial_encoder();
        for i in 0..1200u32 {
            let stream = c
                .send_request(&get("/"), AfterHeaders::End)
                .unwrap()
                .value();
            let status: &[u8] = if i % (good + 1) < good { b"204" } else { b"20" };
            let events = headers(&mut c, &mut enc, stream, &[(b":status", status)], true);
            if events.contains(&C::ResetsSpent) {
                return Some(i);
            }
            c.consume_output(c.output().len()).unwrap();
        }
        None
    };
    assert_eq!(bad_until_the_end(3), None);
    assert_eq!(bad_until_the_end(0), Some(200));
}

#[test]
fn shutdown_still_requires_the_first_settings() {
    let mut c = ClientConn::new(Config::new());
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    c.shutdown();
    let mut wire = vec![];
    frame::encode(
        &Frame::Ping {
            ack: false,
            payload: [0; 8],
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::SettingsFirst))]
    );
}

#[test]
fn settings_must_be_legal_at_each_step() {
    for id in [
        SettingId::ENABLE_PUSH,
        SettingId::ENABLE_CONNECT_PROTOCOL,
        SettingId::NO_RFC7540_PRIORITIES,
    ] {
        let mut c = client_with_stream("GET");
        let mut wire = vec![];
        frame::settings_frame(
            &[
                Parameter::new(id, 1).unwrap(),
                Parameter::new(id, 0).unwrap(),
            ],
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut wire,
        )
        .unwrap();
        feed_all(&mut c, &wire);
        assert_eq!(
            c.poll().unwrap_err().code(),
            ErrorCode::PROTOCOL_ERROR,
            "{id:?}"
        );
    }
}

/// What has begun and is not whole is told of at every cut, and by the stream that it
/// belongs to.
#[test]
fn what_is_arriving_is_told_with_its_stream() {
    use Receiving::{Data, Fields};
    let (one, three) = (sid(1), sid(3));
    let frames: [(&[u8], [Option<Receiving>; 3]); 9] = {
        let fields = |block, stream| {
            Some(Fields {
                block: BlockId(block),
                stream,
            })
        };
        let data = Some(Data { stream: one });
        // Before the stream is known, with the frame header, and once the frame is whole.
        [
            // Fields in three frames, the last of them empty.
            (
                &[0, 0, 1, 1, 0, 0, 0, 0, 1, 0x88],
                [fields(0, None), fields(0, Some(one)), fields(0, Some(one))],
            ),
            (
                &[0, 0, 1, 9, 0, 0, 0, 0, 1, 0x90],
                [fields(0, Some(one)); 3],
            ),
            (
                &[0, 0, 0, 9, 4, 0, 0, 0, 1],
                [fields(0, Some(one)), None, None],
            ),
            // Those of another stream, padded.
            (
                &[0, 0, 4, 1, 12, 0x80, 0, 0, 3, 2, 0x88, 0, 0],
                [fields(1, None), fields(1, Some(three)), None],
            ),
            (
                &[0, 0, 4, 0, 8, 0, 0, 0, 1, 2, b'a', 0, 0],
                [None, data, None],
            ),
            (&[0, 0, 0, 0, 0, 0, 0, 0, 1], [None; 3]),
            (&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 1], [None; 3]),
            // Trailers.
            (
                &[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x90],
                [fields(2, None), fields(2, Some(one)), None],
            ),
            (&[0, 0, 0, 0, 1, 0, 0, 0, 3], [None; 3]),
        ]
    };
    let mut c = ClientConn::new(Config::new());
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    feed_all(&mut c, &[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    let mut before = None;
    drain_client(&mut c);
    for (frame, [typed, known, whole]) in frames {
        for (at, byte) in frame.iter().enumerate() {
            feed_all(&mut c, &[*byte]);
            assert!(
                !drain_client(&mut c)
                    .iter()
                    .any(|e| matches!(e, C::Error(_)))
            );
            let expected = match at + 1 {
                n if n == frame.len() => whole,
                ..4 => before,
                4..9 => typed,
                _ => known,
            };
            assert_eq!(c.receiving(), expected, "{frame:?} {at}");
        }
        before = whole;
    }

    // A block stays that of its stream, whatever the peer puts into it, and there is
    // nothing to wait for once the connection has failed over that.
    let mut c = ClientConn::new(Config::new());
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    feed_all(&mut c, &[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    feed_all(&mut c, &[0, 0, 1, 1, 0, 0, 0, 0, 1, 0x88]);
    feed_all(&mut c, &[0, 0, 1, 9, 4, 0, 0, 0, 3]);
    drain_client(&mut c);
    let stream = Some(one);
    assert_eq!(
        c.receiving(),
        Some(Fields {
            block: BlockId(0),
            stream
        })
    );
    feed_all(&mut c, &[0x88]);
    assert!(matches!(drain_client(&mut c)[..], [C::Error(_)]));
    assert_eq!(c.receiving(), None);
}

#[test]
fn a_count_beyond_the_output_changes_nothing() {
    use straumr_base::{BadCount, Transfer};
    /// A request that is partly out, and an answer that the server has yet to read.
    fn begun(taken: fn(usize) -> usize) -> (ClientConn, RequestOutput) {
        let mut c = client(ClientConfig::new().try_max_output(40).unwrap());
        let first = c.send_request(&get("/first"), AfterHeaders::More).unwrap();
        let receipt = c.request_output(first).unwrap();
        let mut ping = Vec::new();
        let payload = [7; 8];
        let frame = Frame::Ping {
            ack: false,
            payload,
        };
        frame::encode(&frame, frame::DEFAULT_MAX_FRAME_SIZE, &mut ping).unwrap();
        feed_all(&mut c, &ping);
        assert!(drain_client(&mut c).is_empty());
        let _ = c.send_data(first, DataOffer::More(&[0; 64])).unwrap();
        assert!(c.output_full() || c.data_room() == 0);
        let n = taken(c.output().len());
        c.consume_output(n).unwrap();
        (c, receipt)
    }
    let state = |c: &ClientConn, receipt: &RequestOutput| {
        (
            c.output().to_vec(),
            (c.consumed(), c.output_end()),
            c.out.unread_answers.clone(),
            c.check_writable,
            (receipt.started(), receipt.complete(), receipt.pending()),
        )
    };
    for taken in [|_| 0, |_| 1, |all| all - 1, |all| all] {
        let (mut c, receipt) = begun(taken);
        let (mut same, other) = begun(taken);
        let offered = c.output().len();
        for reported in [offered + 1, usize::MAX] {
            let refused = BadCount {
                transfer: Transfer::Write,
                offered,
                reported,
            };
            assert_eq!(c.consume_output(reported), Err(refused));
            assert_eq!(state(&c, &receipt), state(&same, &other));
        }
        for c in [&mut c, &mut same] {
            c.consume_output(offered).unwrap();
        }
        assert_eq!(state(&c, &receipt), state(&same, &other));
        assert_eq!(drain_client(&mut c), drain_client(&mut same));
    }
}

/// The bytes of a frame stay where they are while its event is there, though the input has gone
/// on to what came behind it.
#[test]
fn a_lent_frame_is_followed_by_what_came_with_it() {
    for shrinks in [false, true] {
        let (mut c, mut s) = pair(Config::new());
        let stream = c.send_request(&get("/"), AfterHeaders::More).unwrap();
        let _ = pump(&mut c, &mut s);
        let frame = |data, padding, end_stream| {
            let frame = Frame::Data {
                stream,
                end_stream,
                data,
                padding,
            };
            let mut wire = Vec::new();
            frame::encode(&frame, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
            wire
        };
        let (first, second) = (
            frame(b"first", Some(3), false),
            frame(b"second", None, true),
        );
        let cut = first.len() + frame::HEADER_LEN + 2;
        let wire = [first, second].concat();
        assert_eq!(s.feed(&wire[..cut]), cut);
        let Some(Event::Data { data, .. }) = s.poll().unwrap() else {
            panic!("no data")
        };
        assert_eq!(data, b"first");
        if shrinks {
            s.shrink_idle_above(0);
        }
        assert_eq!(s.receiving(), Some(Receiving::Data { stream }));
        assert!(s.poll().unwrap().is_none());
        assert_eq!(s.feed(&wire[cut..]), wire.len() - cut);
        let Some(Event::Data {
            data, end_stream, ..
        }) = s.poll().unwrap()
        else {
            panic!("no data")
        };
        assert_eq!((data, end_stream), (&b"second"[..], true));
        assert_eq!(s.receiving(), None);
        s.shrink_idle_above(0);
        assert!(s.poll().unwrap().is_none());
    }
}

#[test]
fn request_receipts_follow_atomic_headers_even_after_reset_and_failure() {
    for bytes in [0, 1, 2] {
        let mut c = ClientConn::new(ClientConfig::new());
        let prefix = c.output().len();
        let first = c.send_request(&get("/first"), AfterHeaders::End).unwrap();
        let end = c.output().len();
        let receipt = c.request_output(first).unwrap();
        c.reset(first, ErrorCode::CANCEL);
        let second = c.send_request(&get("/second"), AfterHeaders::More).unwrap();
        let withdrawn = c.request_output(second).unwrap();
        c.consume_output(match bytes {
            0 => prefix,
            1 => prefix + 1,
            _ => end,
        })
        .unwrap();
        assert_eq!(receipt.started(), bytes != 0);
        assert_eq!(receipt.complete(), bytes == 2);
        c.close(ErrorCode::PROTOCOL_ERROR);
        assert_eq!(receipt.pending(), bytes == 1);
        assert!(!withdrawn.pending());
        assert!(!withdrawn.started());
        c.consume_output(c.output().len()).unwrap();
        assert_eq!(receipt.complete(), bytes != 0);
        assert!(!receipt.pending());
        assert!(!withdrawn.started());
        assert!(!withdrawn.complete());
    }
}

#[test]
fn data_room_and_wake_agree_through_the_last_header_byte() {
    let mut c = client(ClientConfig::new().try_max_output(32).unwrap());
    c.consume_output(c.output().len()).unwrap();
    let stream = c.send_request(&get("/"), AfterHeaders::More).unwrap();
    c.consume_output(c.output().len()).unwrap();
    assert_eq!(c.send_state(stream), SendState::Ready(23));
    assert_eq!(
        c.send_data(stream, DataOffer::More(&[0; 24])),
        Ok(SendProgress::Partial(23))
    );
    assert_eq!(c.send_state(stream), SendState::OutputFull);
    c.consume_output(frame::HEADER_LEN).unwrap();
    assert_eq!(c.send_state(stream), SendState::OutputFull);
    assert!(drain_client(&mut c).is_empty());
    c.consume_output(1).unwrap();
    assert_eq!(c.send_state(stream), SendState::Ready(1));
    assert_eq!(drain_client(&mut c), [C::Writable(stream.value())]);
}

/// A stream and a request without one wait for the same room, each on its own. Neither
/// loses its turn when the other takes it.
#[test]
fn trailers_and_the_next_request_both_wake() {
    let mut c = client(ClientConfig::new().try_max_output(10).unwrap());
    c.send_window = SendWindow::new(WindowSize::new(0).unwrap());
    let first = c.send_request(&get("/"), AfterHeaders::More).unwrap();
    let next = |c: &mut ClientConn| c.send_request(&get("/b"), AfterHeaders::End);
    assert_eq!(c.send_trailers(first, &[]), Err(SendError::OutputFull));
    assert_eq!(next(&mut c), Err(SendError::OutputFull));
    c.consume_output(c.output().len() - 10).unwrap();
    assert!(drain_client(&mut c).is_empty());
    c.consume_output(1).unwrap();
    let event = c.poll().unwrap();
    assert!(matches!(event, Some(Event::Writable { stream }) if stream == first));
    c.send_trailers(first, &[HeaderField::new(b"a", b"b")])
        .unwrap();
    assert!(c.poll().unwrap().is_none());
    c.consume_output(c.output().len()).unwrap();
    assert_eq!(drain_client(&mut c), [C::Writable(3)]);
    assert_eq!(next(&mut c), Ok(sid(3)));
}

#[test]
fn data_capacity_ends_at_the_declared_length() {
    let mut c = client(ClientConfig::new());
    let request = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"3")],
        ..get("/")
    };
    let id = c.send_request(&request, AfterHeaders::More).unwrap();
    let out = c.request_output(id).unwrap();
    assert_eq!(c.send_state(id), SendState::Ready(3));
    assert_eq!(
        c.send_data(id, DataOffer::More(b"abc")),
        Ok(SendProgress::Taken(3))
    );
    assert_eq!(c.send_state(id), SendState::NoContent);
    assert_eq!(
        c.send_data(id, DataOffer::End(b"x")),
        Err(SendError::LengthExceeded)
    );
    assert_eq!(
        c.send_data(id, DataOffer::End(b"")),
        Ok(SendProgress::Ended(0))
    );
    assert_eq!(c.send_state(id), SendState::Ended);
    assert!(out.pending());
    drop(c);
    assert!(!out.pending() && !out.started() && !out.complete());
}
