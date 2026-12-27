//! The client side, mostly against the server side in memory: each side's
//! output is the other's input.

// Test helpers return values most calls drop.
#![allow(unused_results)]

use super::*;
use std::time::Duration;

fn sid(n: u32) -> StreamId {
    StreamId::new(n).unwrap()
}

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
        cause: ResetCause,
        unprocessed: bool,
    },
    Rejected {
        stream: u32,
        reason: Rejection,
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
            Some(now) => c.poll_at(now),
            None => c.poll(),
        };
        match event {
            Ok(Some(e)) => out.push(match e {
                Event::Response {
                    stream,
                    status,
                    end_stream,
                    ..
                } => C::Response {
                    stream: stream.value(),
                    status: status.status.as_u16(),
                    end: end_stream,
                },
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
                Event::Reset {
                    stream,
                    cause,
                    unprocessed,
                } => C::Reset {
                    stream: stream.value(),
                    cause,
                    unprocessed,
                },
                Event::Rejected { stream, reason } => C::Rejected {
                    stream: stream.value(),
                    reason,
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
    while let Ok(Some(e)) = s.poll() {
        out.push(match e {
            Event::Request {
                stream,
                request,
                end_stream,
                ..
            } => S::Request {
                stream: stream.value(),
                target: request.unwrap().head.view().target().to_string(),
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
    let (mut ce, mut se) = (vec![], vec![]);
    for _ in 0..64 {
        let mut moved = false;
        let out = c.output().to_vec();
        if !out.is_empty() {
            let n = s.feed(&out);
            c.consume_output(n);
            moved |= n > 0;
        }
        se.extend(drain_server(s));
        let out = s.output().to_vec();
        if !out.is_empty() {
            let n = c.feed(&out);
            s.consume_output(n);
            moved |= n > 0;
        }
        ce.extend(drain_client(c));
        if !moved {
            break;
        }
    }
    (ce, se)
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
    RequestParts {
        method: crate::Method::GET,
        scheme: Scheme::Https,
        authority: crate::Authority::parse("example.com").unwrap(),
        path: crate::OriginForm::parse(path),
        fields: &[],
        marks: RequestMarks::default(),
    }
}

#[test]
fn test_client_preface_refuses_push() {
    let c = ClientConn::new(Config::new());
    let out = c.output();
    assert!(out.starts_with(crate::H2_PREFACE));
    let Decoded::Frame {
        frame: Frame::Settings(s),
        ..
    } = frame::decode(&out[crate::H2_PREFACE.len()..], 1 << 24).unwrap()
    else {
        panic!()
    };
    assert!(
        s.iter()
            .any(|(id, v)| id == SettingId::ENABLE_PUSH && v == 0)
    );
}

#[test]
fn test_request_and_response_round_trip() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c.send_request(&get("/hello?x=1"), true).unwrap();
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
            false,
        ),
        Ok(ResponsePlan::Body)
    );
    s.send_data(stream, b"hi", true).unwrap();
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
    assert_eq!(c.send_request(&get("/"), true).unwrap().value(), 3);
}

#[test]
fn test_request_body_informational_and_trailers() {
    let (mut c, mut s) = pair(Config::new());
    let head = RequestParts {
        method: crate::Method::POST,
        scheme: Scheme::Https,
        authority: crate::Authority::parse("example.com").unwrap(),
        path: crate::OriginForm::parse("/upload"),
        fields: &[HeaderField::new(b"Content-Length", b"5")],
        marks: RequestMarks::default(),
    };
    let stream = c.send_request(&head, false).unwrap();
    assert_eq!(c.send_data(stream, b"hel", false), Ok(3));
    // More than the content-length is refused.
    assert_eq!(c.send_data(stream, b"lo!", true), Err(SendError::Body));
    assert_eq!(c.send_data(stream, b"lo", true), Ok(2));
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
            false,
        ),
        Ok(ResponsePlan::Interim)
    );
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    s.send_data(stream, b"ok", false).unwrap();
    let pending = s.output().len();
    for name in ["Content-Length", "HOST", "Proxy-Authorization"] {
        assert_eq!(
            s.send_trailers(stream, &[HeaderField::new(name.as_bytes(), b"1")]),
            Err(SendError::Field(Malformed::ForbiddenTrailer))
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
        method: crate::Method::HEAD,
        ..get("/")
    };
    let stream = c.send_request(&head, true).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"10")],
            false,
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
fn test_connect_success_keeps_data_open_in_both_directions() {
    let (mut c, mut s) = pair(Config::new());
    let request = RequestParts {
        method: crate::Method::CONNECT,
        authority: crate::Authority::parse("example.com:443").unwrap(),
        fields: &[HeaderField::new(b"content-length", b"0")],
        ..get("")
    };
    let bad = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"1")],
        ..request.clone()
    };
    assert_eq!(c.send_request(&bad, false), Err(SendError::Body));
    let stream = c.send_request(&request, false).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"Content-Length", b"0")],
            false
        ),
        Err(SendError::Field(Malformed::ContentLength))
    );
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], false),
        Ok(ResponsePlan::Tunnel)
    );
    assert_eq!(
        pump(&mut c, &mut s).0,
        [C::Response {
            stream: 1,
            status: 204,
            end: false
        }]
    );
    assert_eq!(c.send_data(stream, b"in", true), Ok(2));
    assert_eq!(s.send_data(stream, b"out", true), Ok(3));
    let (ce, se) = pump(&mut c, &mut s);
    assert_eq!(
        ce,
        [C::Data {
            stream: 1,
            data: b"out".to_vec(),
            end: true
        }]
    );
    assert_eq!(
        se,
        [S::Data {
            stream: 1,
            data: b"in".to_vec(),
            end: true
        }]
    );
}

#[test]
fn test_early_no_content_does_not_end_the_request_upload() {
    let (mut c, mut s) = pair(Config::new());
    let request = RequestParts {
        method: crate::Method::POST,
        fields: &[HeaderField::new(b"content-length", b"1")],
        ..get("/")
    };
    let stream = c.send_request(&request, false).unwrap();
    pump(&mut c, &mut s);
    for status in [crate::status::EARLY_HINTS, crate::status::NO_CONTENT] {
        assert_eq!(
            s.send_headers(
                stream,
                status,
                &[HeaderField::new(b"content-length", b"0")],
                false
            ),
            Err(SendError::Field(Malformed::ContentLength))
        );
    }
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"1")],
            true
        ),
        Err(SendError::Body)
    );
    assert!(s.output().is_empty());
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], false),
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
    assert_eq!(c.send_data(stream, b"x", true), Ok(1));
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
fn test_the_peer_stream_limit_makes_the_client_wait() {
    let (mut c, mut s) = pair(Config::new().try_max_concurrent_streams(1).unwrap());
    let first = c.send_request(&get("/a"), true).unwrap();
    assert_eq!(c.send_request(&get("/b"), true), Err(SendError::Busy));
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(first, crate::status::NO_CONTENT, &[], true),
        Ok(ResponsePlan::Ended)
    );
    pump(&mut c, &mut s);
    assert!(c.send_request(&get("/b"), true).is_ok());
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
        RequestParts { ..get("*") },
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
            matches!(c.send_request(&head, true), Err(SendError::Field(_))),
            "{head:?}"
        );
    }
    assert_eq!(pending, c.output().len());
    // CONNECT carries no :scheme or :path.
    let connect = RequestParts {
        method: crate::Method::CONNECT,
        path: None,
        authority: crate::Authority::parse("example.com:443").unwrap(),
        ..get("/")
    };
    assert!(c.send_request(&connect, false).is_ok());
    // A body promised as empty with END_STREAM is fine; a non-empty one is not.
    let head = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"3")],
        ..get("/")
    };
    assert_eq!(c.send_request(&head, true), Err(SendError::Body));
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
            c.send_request(&request, false),
            Err(SendError::Field(Malformed::ContentLength))
        );
        assert_eq!(c.output().len(), pending);
    }
    let request = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"5")],
        ..get("/")
    };
    assert!(c.send_request(&request, false).is_ok());
}

#[test]
fn test_goaway_refuses_unprocessed_streams() {
    let (mut c, mut s) = pair(Config::new());
    for path in ["/a", "/b", "/c"] {
        c.send_request(&get(path), true).unwrap();
    }
    pump(&mut c, &mut s);
    // A server that processed stream 1 only.
    let mut wire = vec![];
    frame::encode(
        &Frame::GoAway {
            last_stream: sid(1),
            code: ErrorCode::NO_ERROR,
            debug: b"",
        },
        16_384,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
    let ce = drain_client(&mut c);
    assert_eq!(
        ce,
        [
            C::GoAway(ErrorCode::NO_ERROR),
            C::Reset {
                stream: 3,
                cause: ResetCause::GoAway {
                    code: ErrorCode::NO_ERROR,
                    last_stream: sid(1)
                },
                unprocessed: true
            },
            C::Reset {
                stream: 5,
                cause: ResetCause::GoAway {
                    code: ErrorCode::NO_ERROR,
                    last_stream: sid(1)
                },
                unprocessed: true
            }
        ]
    );
    assert_eq!(c.open_streams(), 1);
    assert_eq!(c.send_request(&get("/d"), true), Err(SendError::GoingAway));
}

fn goaway(last: u32, code: ErrorCode) -> Vec<u8> {
    let mut wire = vec![];
    let frame = Frame::GoAway {
        last_stream: StreamId::masked(last),
        code,
        debug: b"",
    };
    frame::encode(&frame, 16_384, &mut wire).unwrap();
    wire
}

/// Four streams, of which 3 had an interim head and 7 a final one. Being left
/// out says that nothing was done with the request, and a head says otherwise.
#[test]
fn a_later_goaway_leaves_out_more_streams_under_its_own_code() {
    let mut c = client_with_stream("GET");
    for _ in 0..3 {
        c.send_request(&get("/"), true).unwrap();
    }
    let mut enc = Encoder::new(4096);
    headers(&mut c, &mut enc, 3, &[(b":status", b"103")], false);
    headers(&mut c, &mut enc, 7, &[(b":status", b"200")], false);
    c.feed(&goaway(7, ErrorCode::NO_ERROR));
    assert_eq!(drain_client(&mut c), [C::GoAway(ErrorCode::NO_ERROR)]);
    c.feed(&goaway(1, ErrorCode::ENHANCE_YOUR_CALM));
    let left_out = [(3, false), (5, true), (7, false)];
    assert_eq!(
        drain_client(&mut c),
        left_out.map(|(stream, unprocessed)| C::Reset {
            stream,
            cause: ResetCause::GoAway {
                code: ErrorCode::ENHANCE_YOUR_CALM,
                last_stream: sid(1),
            },
            unprocessed,
        })
    );
    assert_eq!(c.open_streams(), 1);

    // What was left out may be on its way elsewhere by now.
    c.feed(&goaway(3, ErrorCode::NO_ERROR));
    let raised = ConnErrorKind::Protocol(Violation::GoAwayRaised);
    assert_eq!(drain_client(&mut c), [C::Error(raised)]);
}

#[test]
fn only_a_refusal_without_any_head_says_that_nothing_was_done() {
    for (head, code, unprocessed) in [
        (None, ErrorCode::REFUSED_STREAM, true),
        (None, ErrorCode::CANCEL, false),
        (Some(&b"103"[..]), ErrorCode::REFUSED_STREAM, false),
        (Some(b"200"), ErrorCode::REFUSED_STREAM, false),
    ] {
        let mut c = client_with_stream("GET");
        if let Some(status) = head {
            let fields = [(&b":status"[..], status)];
            headers(&mut c, &mut Encoder::new(4096), 1, &fields, false);
        }
        let mut wire = vec![];
        let stream = sid(1);
        frame::encode(&Frame::RstStream { stream, code }, 16_384, &mut wire).unwrap();
        c.feed(&wire);
        let reset = C::Reset {
            stream: 1,
            cause: ResetCause::Peer(code),
            unprocessed,
        };
        assert_eq!(drain_client(&mut c), [reset], "{head:?} {code}");
    }
}

/// A message is about this layer, and what it stands on is the source.
#[test]
fn an_error_that_holds_an_error_names_it_as_its_source() {
    use std::error::Error;
    let peer = crate::PeerError::InvalidTarget;
    let frame = FrameError::ZeroIncrement;
    for (error, cause) in [
        (
            &ConnError::new(ConnErrorKind::Frame(frame)) as &dyn Error,
            &frame as &dyn Error,
        ),
        (&SendError::Field(Malformed::Te), &Malformed::Te),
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
    let stream = c.send_request(&get("/a"), true).unwrap();
    pump(&mut c, &mut s);
    s.shutdown();
    let (ce, _) = pump(&mut c, &mut s);
    assert_eq!(ce, [C::GoAway(ErrorCode::NO_ERROR)]);
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], true),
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
    let stream = c.send_request(&get("/a"), true).unwrap();
    c.shutdown();
    assert_eq!(c.send_request(&get("/b"), true), Err(SendError::GoingAway));
    let (_, se) = pump(&mut c, &mut s);
    assert!(matches!(se.first(), Some(S::Request { .. })));
    assert!(!c.is_done());
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], true),
        Ok(ResponsePlan::Ended)
    );
    pump(&mut c, &mut s);
    assert!(c.is_done());
}

#[test]
fn test_the_last_stream_identifier_is_used_and_then_no_other() {
    let mut c = ClientConn::new(Config::new());
    assert!(c.can_open(), "before the peer's settings");
    c.next_stream = StreamId::MAX.value();
    assert!(c.can_open());
    assert_eq!(c.send_request(&get("/last"), true), Ok(StreamId::MAX));
    assert!(!c.can_open());
    for _ in 0..2 {
        assert_eq!(
            c.send_request(&get("/none"), true),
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
    frame::settings_frame(&[], 16_384, &mut wire).unwrap();
    c.feed(&wire);
    assert!(drain_client(&mut c).is_empty());
    let mut request = get("/");
    request.method = method.parse().unwrap();
    if request.method == crate::Method::CONNECT {
        request.authority = crate::Authority::parse("example.com:443").unwrap();
        request.path = None;
    }
    c.send_request(&request, true).unwrap();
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
        fields.iter().map(|(n, v)| HeaderField::new(n, v)),
        &mut block,
    );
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
        1 << 24,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
    drain_client(c)
}

fn rejected(reason: Malformed) -> Vec<C> {
    vec![
        C::Rejected {
            stream: 1,
            reason: Rejection::Malformed(reason),
        },
        C::Reset {
            stream: 1,
            cause: ResetCause::Local(StreamError::Fields(Rejection::Malformed(reason))),
            unprocessed: false,
        },
    ]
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
        let got = headers(&mut c, &mut Encoder::new(4096), 1, fields, end);
        assert_eq!(got, rejected(why), "{fields:?}");
        assert_eq!(c.open_streams(), 0);
    }
}

/// A complete response is not lost to a field that its server should have
/// kept out of the trailers. `te` is for requests alone, there as in a head.
#[test]
fn response_trailers_lose_only_what_may_not_be_sent() {
    let mut c = client_with_stream("GET");
    let mut enc = Encoder::new(4096);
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
    let mut enc = Encoder::new(4096);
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
            1 << 24,
            &mut wire,
        )
        .unwrap();
        c.feed(&wire);
        drain_client(c)
    };
    let reset = |error: StreamError| {
        assert_eq!(error.code(), ErrorCode::PROTOCOL_ERROR);
        C::Reset {
            stream: 1,
            cause: ResetCause::Local(error),
            unprocessed: false,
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
        &mut Encoder::new(4096),
        1,
        &[(b":status", b"204")],
        false,
    );
    assert_eq!(data(&mut c, b"x", true), [reset(StreamError::BodyLength)]);
    for (method, status) in [("GET", b"204"), ("GET", b"304"), ("HEAD", b"200")] {
        let mut c = client_with_stream(method);
        let got = headers(
            &mut c,
            &mut Encoder::new(4096),
            1,
            &[(b":status", status), (b"content-length", b"1")],
            false,
        );
        assert!(matches!(got.as_slice(), [C::Response { end: false, .. }]));
        assert_eq!(data(&mut c, b"x", true), [reset(StreamError::BodyLength)]);
    }
    // Tunnel DATA is independent of any Content-Length on a 2xx.
    let mut c = client_with_stream("CONNECT");
    headers(
        &mut c,
        &mut Encoder::new(4096),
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
            &mut Encoder::new(4096),
            1,
            &[(b":status", b"407"), (b"content-length", b"1")],
            true
        ),
        rejected(Malformed::ContentLength)
    );
    // More than the content-length.
    let mut c = client_with_stream("GET");
    let mut enc = Encoder::new(4096);
    headers(
        &mut c,
        &mut enc,
        1,
        &[(b":status", b"200"), (b"content-length", b"2")],
        false,
    );
    assert_eq!(data(&mut c, b"abc", true), [reset(StreamError::BodyLength)]);
    // A HEAD response's content-length promises nothing on the wire.
    let mut c = client_with_stream("HEAD");
    let mut enc = Encoder::new(4096);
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
        1 << 24,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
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
        1 << 24,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::PriorityUpdate))]
    );
    // A response on a stream the client never opened.
    let mut c = client_with_stream("GET");
    let got = headers(
        &mut c,
        &mut Encoder::new(4096),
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
        16_384,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::SettingsFirst))]
    );
}

#[test]
fn test_server_resets_do_not_count_against_the_client() {
    let (mut c, mut s) = pair(Config::new());
    for _ in 0..500 {
        let stream = c.send_request(&get("/"), true).unwrap();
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
        1 << 24,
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
            1 << 24,
            &mut wire,
        )
        .unwrap();
    }
    let mut got = vec![];
    for chunk in wire.chunks(4096) {
        c.feed(chunk);
        got.extend(drain_client(&mut c));
        if !got.is_empty() {
            // The error is sticky: every later call reports it again.
            break;
        }
    }
    assert_eq!(got, [C::Error(ConnErrorKind::ContinuationFlood)]);
}

#[test]
fn test_client_never_sends_the_connect_protocol_setting() {
    let c = ClientConn::new(Config::new().connect_protocol(true));
    let out = c.output();
    let Decoded::Frame {
        frame: Frame::Settings(s),
        ..
    } = frame::decode(&out[crate::H2_PREFACE.len()..], 1 << 24).unwrap()
    else {
        panic!()
    };
    assert!(
        s.iter()
            .all(|(id, _)| id != SettingId::ENABLE_CONNECT_PROTOCOL)
    );
}

#[test]
fn interleaved_outbound_headers_preserve_inbound_continuations() {
    // :status 200, then literal indexed x-test: abc, reused by stream 3.
    let block = b"\x88\x40\x06x-test\x03abc";
    for split in 0..=block.len() {
        let (mut c, _) = pair(Config::new());
        let first = c.send_request(&get("/"), true).unwrap();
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
            16384,
            &mut buf,
        )
        .unwrap();
        assert_eq!(c.feed(&buf), buf.len());
        assert!(c.poll().unwrap().is_none());
        let second = c.send_request(&get("/private"), false).unwrap();
        c.send_trailers(second, &[HeaderField::new(b"x-extra", b"value")])
            .unwrap();
        buf.clear();
        frame::encode(
            &Frame::Continuation {
                stream: first,
                end_headers: true,
                fragment: &block[split..],
            },
            16384,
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
            16384,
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
            16384,
            &mut ack,
        )
        .unwrap();
        c.consume_output(c.output().len());
        c.feed(&ack);
        assert!(c.poll().unwrap().is_none());
        assert!(!c.awaiting_ping());
    }
    let mut ack = Vec::new();
    frame::encode(
        &Frame::Ping {
            payload: 1100u64.to_be_bytes(),
            ack: true,
        },
        16384,
        &mut ack,
    )
    .unwrap();
    c.feed(&ack.repeat(1001));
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
    c.probes = u64::MAX >> 8;
    assert_eq!(c.ping(), Probe::Queued);
    assert_eq!(c.probe.map(|(payload, _)| payload), Some([0; 8]));
}

#[test]
fn window_credit_is_bounded_even_after_useful_work() {
    for stream in [StreamId::ZERO, sid(1), sid(3)] {
        let mut c = client_with_stream("GET");
        let other = c.send_request(&get("/"), true).unwrap();
        c.reset(other, ErrorCode::CANCEL);
        for _ in 0..2000 {
            let _paid = c.ledger.work();
        }
        let mut wire = vec![];
        frame::encode(
            &Frame::WindowUpdate {
                stream,
                increment: 1,
            },
            16384,
            &mut wire,
        )
        .unwrap();
        c.feed(&wire.repeat(1001));
        assert!(drain_client(&mut c).contains(&C::Error(ConnErrorKind::ControlFlood)));
    }
}

#[test]
fn sensitive_fields_do_not_enter_the_dynamic_table() {
    let mut c = client_with_stream("GET");
    let req = RequestParts {
        fields: &[HeaderField::sensitive(b"X-Private", b"password")],
        ..get("/")
    };
    let size = c.encoder.table_size();
    c.send_request(&req, true).unwrap();
    assert_eq!(c.encoder.table_size(), size);
}

#[test]
fn informational_cap_is_per_stream() {
    let mut c = ClientConn::new(Config::new().max_interim(1));
    let mut wire = vec![];
    frame::settings_frame(&[], 16_384, &mut wire).unwrap();
    c.feed(&wire);
    assert!(drain_client(&mut c).is_empty());
    let first = c.send_request(&get("/"), true).unwrap().value();
    let second = c.send_request(&get("/"), true).unwrap().value();
    let mut enc = Encoder::new(4096);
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
        [C::Rejected {
            stream: first,
            reason: Rejection::OverLimit(OverLimit::interim(1))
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
        let mut enc = Encoder::new(4096);
        let stream = c.send_request(&get("/"), true).unwrap().value();
        for n in 0..=allowed {
            let events = headers(&mut c, &mut enc, stream, &early, false);
            if n < allowed {
                let status = 103;
                assert_eq!(events, [C::Informational { stream, status }]);
            } else {
                let reason = Rejection::OverLimit(OverLimit::interim_lists(limit));
                assert_eq!(events[0], C::Rejected { stream, reason });
            }
        }
    }
}

#[test]
fn informational_heads_forbid_content_length() {
    let mut c = client_with_stream("GET");
    let events = headers(
        &mut c,
        &mut Encoder::new(4096),
        1,
        &[(b":status", b"103"), (b"content-length", b"0")],
        false,
    );
    assert_eq!(events, rejected(Malformed::ContentLength));
}

#[test]
fn repeated_settings_preserve_intermediate_limits() {
    let mut c = client_with_stream("GET");
    assert!(c.encoder.table_size() > 0);
    let mut wire = vec![];
    frame::settings_frame(
        &[
            (SettingId::HEADER_TABLE_SIZE, 0),
            (SettingId::HEADER_TABLE_SIZE, 4096),
        ],
        16384,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
    assert!(drain_client(&mut c).is_empty());
    assert_eq!(c.encoder.table_size(), 0);
    assert_eq!(c.encoder.table_max(), 4096);

    wire.clear();
    frame::encode(
        &Frame::WindowUpdate {
            stream: sid(1),
            increment: 1,
        },
        16384,
        &mut wire,
    )
    .unwrap();
    frame::settings_frame(
        &[
            (SettingId::INITIAL_WINDOW_SIZE, MAX_WINDOW),
            (SettingId::INITIAL_WINDOW_SIZE, 65535),
        ],
        16384,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
    assert_eq!(drain_client(&mut c), [C::Error(ConnErrorKind::FlowControl)]);
}
#[test]
fn stream_errors_cannot_precede_initial_settings() {
    let mut c = ClientConn::new(Config::new());
    c.send_request(&get("/"), true).unwrap();
    c.feed(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::SettingsFirst))]
    );
}

/// Moves the client's output into the server, and drains the server.
fn to_server(c: &mut ClientConn, s: &mut ServerConn) {
    let out = c.output().to_vec();
    let n = s.feed(&out);
    c.consume_output(n);
    drain_server(s);
}
/// Moves all the server's output into the client; returns the body bytes.
fn to_client(s: &mut ServerConn, c: &mut ClientConn, now: Option<Instant>) -> usize {
    let mut body = 0;
    loop {
        let out = s.output().to_vec();
        if out.is_empty() {
            return body;
        }
        let n = c.feed(&out);
        s.consume_output(n);
        for e in drain_client_at(c, now) {
            match e {
                C::Data { data, .. } => body += data.len(),
                C::Error(e) => panic!("{e:?}"),
                _ => {}
            }
        }
    }
}

/// A `RST_STREAM(NO_ERROR)` before `END_STREAM` ends the body with a reset,
/// never with a clean end, so a truncated download cannot look complete
/// (rama #1402). The session turns the reset into `ErrorKind::Reset`.
#[test]
fn a_no_error_reset_before_the_end_is_not_a_clean_end() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c.send_request(&get("/file"), true).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"10")],
            false,
        ),
        Ok(ResponsePlan::Body)
    );
    s.send_data(stream, b"half", false).unwrap();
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
            cause: ResetCause::Peer(ErrorCode::NO_ERROR),
            unprocessed: false
        }),
        "{ce:?}"
    );
}

#[test]
fn adaptive_window_keeps_growing_across_samples() {
    let mut c = ClientConn::new(Config::new().try_stream_window(65_535).unwrap());
    let mut s = ServerConn::new(Config::new().try_max_output(1 << 26).unwrap());
    let mut now = Instant::now();
    pump(&mut c, &mut s);
    let stream = c.send_request(&get("/big"), true).unwrap();
    to_server(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    let chunk = vec![7u8; 1 << 20];
    let mut windows = vec![c.config.stream_window];
    let mut per_trip = vec![];
    for _ in 0..12 {
        // One round trip: the server fills what window it has, the client
        // reads it and pings, and the answer comes back 100 ms later.
        now += Duration::from_secs(11);
        while s.send_data(stream, &chunk, false).unwrap() > 0 {}
        per_trip.push(to_client(&mut s, &mut c, Some(now)));
        to_server(&mut c, &mut s);
        now += Duration::from_millis(100);
        to_client(&mut s, &mut c, Some(now));
        to_server(&mut c, &mut s);
        windows.push(c.config.stream_window);
    }
    // Growth does not stop after the first sample, and it reaches the cap.
    let grown = windows.windows(2).filter(|w| w[1] > w[0]).count();
    assert!(grown >= 5, "{windows:?}");
    assert_eq!(windows.last(), Some(&bdp::LIMIT), "{windows:?}");
    assert!(c.config.connection_window >= bdp::LIMIT);
    // And the server could use it: a round trip carries the window.
    assert!(
        per_trip.last().is_some_and(|n| *n > 8 << 20),
        "{per_trip:?}"
    );

    // Without the time nothing pings and nothing grows.
    let mut c = ClientConn::new(Config::new().try_stream_window(65_535).unwrap());
    let mut s = ServerConn::new(Config::new());
    pump(&mut c, &mut s);
    let stream = c.send_request(&get("/big"), true).unwrap();
    to_server(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    while s.send_data(stream, &chunk, false).unwrap() > 0 {}
    to_client(&mut s, &mut c, None);
    assert!(!c.output().windows(8).any(|w| w == BDP_PING));
    assert_eq!(c.config.stream_window, 65_535);
}

/// A request forwarded from the event's regular fields keeps each of their
/// never-indexed marks, even where the same name and value also came without one.
#[test]
fn never_indexed_marks_survive_forwarding() {
    let private = [
        HeaderField::new(b"x-private", b"1"),
        HeaderField::sensitive(b"x-private", b"1"),
        HeaderField::new(b"x-private", b"1"),
    ];
    let (mut client, mut proxy) = pair(Config::new());
    let (mut onward, mut origin) = pair(Config::new());
    let sent = RequestParts {
        fields: &private,
        ..get("/a")
    };
    client.send_request(&sent, true).unwrap();
    assert_eq!(proxy.feed(client.output()), client.output().len());
    let Ok(Some(Event::Request { request, .. })) = proxy.poll() else {
        panic!("no request")
    };
    let ReceivedRequest { head, fields, .. } = request.unwrap();
    let regular: Vec<HeaderField<'_>> = fields
        .iter()
        .filter(|f| !f.name.starts_with(b":") && f.name != b"host")
        .collect();
    assert_eq!(regular, private);
    let view = head.view();
    let forwarded = RequestParts {
        authority: crate::Authority::parse(view.host().unwrap()).unwrap(),
        path: crate::OriginForm::parse(view.target()),
        fields: &regular,
        ..get("/")
    };
    onward.send_request(&forwarded, true).unwrap();
    assert_eq!(origin.feed(onward.output()), onward.output().len());
    let Ok(Some(Event::Request { request, .. })) = origin.poll() else {
        panic!("no forwarded request")
    };
    let fields = request.unwrap().fields;
    assert_eq!(fields.iter().skip(4).collect::<Vec<_>>(), private);
    assert_eq!(fields.get(":path"), Some(&b"/a"[..]));
}

/// The request that arrives in `wire`, and its marks.
fn received(server: &mut ServerConn, wire: &[u8]) -> (crate::OwnedRequestHead, RequestMarks) {
    assert_eq!(server.feed(wire), wire.len());
    let Ok(Some(Event::Request { request, .. })) = server.poll() else {
        panic!("no request")
    };
    let ReceivedRequest { head, fields, .. } = request.unwrap();
    let marks = RequestMarks::received(fields);
    (head, marks)
}

/// Forwards a request that arrived as `wire`, and returns the marks it had
/// at the proxy and at the origin.
fn forward(wire: &[u8], proxy: &mut ServerConn) -> [RequestMarks; 2] {
    let (head, marks) = received(proxy, wire);
    let view = head.view();
    let connect = view.method() == crate::Method::CONNECT;
    let (mut onward, mut origin) = pair(Config::new());
    let request = RequestParts {
        method: view.method(),
        authority: crate::Authority::parse(view.host().unwrap()).unwrap(),
        path: crate::OriginForm::parse(view.target()).filter(|_| !connect),
        marks,
        ..get("/")
    };
    onward.send_request(&request, true).unwrap();
    [marks, received(&mut origin, onward.output()).1]
}

/// Each mark on its own, on values the static table holds and on others.
#[test]
fn pseudo_field_marks_survive_forwarding() {
    let none = RequestMarks::default();
    let each = [
        none,
        RequestMarks {
            method: true,
            ..none
        },
        RequestMarks {
            scheme: true,
            ..none
        },
        RequestMarks {
            authority: true,
            ..none
        },
        RequestMarks { path: true, ..none },
    ];
    for marks in each {
        for (method, path) in [("GET", "/"), ("PROPFIND", "/a?token=b")] {
            let (mut client, mut proxy) = pair(Config::new());
            let sent = RequestParts {
                method: crate::Method::from_bytes(method.as_bytes()).unwrap(),
                marks,
                ..get(path)
            };
            client.send_request(&sent, true).unwrap();
            assert_eq!(forward(client.output(), &mut proxy), [marks; 2]);
        }
        // A `CONNECT` has only two of them, and a mark adds no field.
        let (mut client, mut proxy) = pair(Config::new());
        let connect = RequestParts {
            method: crate::Method::CONNECT,
            path: None,
            authority: crate::Authority::parse("example.com:443").unwrap(),
            marks,
            ..get("/")
        };
        client.send_request(&connect, true).unwrap();
        let left = RequestMarks {
            scheme: false,
            path: false,
            ..marks
        };
        assert_eq!(forward(client.output(), &mut proxy), [left; 2]);
    }
}

/// `host` and `:authority` go on as one field, so a mark on either is kept.
#[test]
fn a_mark_on_host_goes_on_with_the_authority() {
    let field = |name, sensitive| HeaderField {
        name,
        value: b"example.com",
        sensitive,
    };
    for (authority, host) in [
        (None, Some(true)),
        (None, Some(false)),
        (Some(false), Some(true)),
        (Some(true), Some(false)),
        (Some(true), Some(true)),
        (Some(false), Some(false)),
        (Some(true), None),
        (Some(false), None),
    ] {
        let mut block = vec![];
        Encoder::new(4096).encode(
            [
                HeaderField::new(b":method", b"GET"),
                HeaderField::new(b":scheme", b"https"),
                HeaderField::new(b":path", b"/"),
            ]
            .into_iter()
            .chain(authority.map(|mark| field(b":authority", mark)))
            .chain(host.map(|mark| field(b"host", mark))),
            &mut block,
        );
        let mut wire = vec![];
        frame::encode(
            &Frame::Headers {
                stream: sid(1),
                end_stream: true,
                end_headers: true,
                priority: None,
                fragment: &block,
                padding: None,
            },
            16384,
            &mut wire,
        )
        .unwrap();
        let (_, mut proxy) = pair(Config::new());
        let marks = RequestMarks {
            authority: authority == Some(true) || host == Some(true),
            ..RequestMarks::default()
        };
        assert_eq!(forward(&wire, &mut proxy), [marks; 2]);
    }
}

/// A status goes from one connection's event into the other's response as it
/// is, interim and final.
#[test]
fn a_status_mark_survives_forwarding() {
    for sensitive in [false, true] {
        let (mut near, mut proxy) = pair(Config::new());
        let (mut onward, mut origin) = pair(Config::new());
        let stream = near.send_request(&get("/"), true).unwrap();
        onward.send_request(&get("/"), true).unwrap();
        pump(&mut near, &mut proxy);
        pump(&mut onward, &mut origin);
        for status in [crate::status::EARLY_HINTS, crate::status::OK] {
            let head = StatusField { status, sensitive };
            let end = !status.is_informational();
            let _plan = origin.send_headers(stream, head, &[], end).unwrap();
            let wire = origin.output().to_vec();
            origin.consume_output(wire.len());
            assert_eq!(onward.feed(&wire), wire.len());
            let got = match onward.poll() {
                Ok(Some(Event::Informational { status, .. })) if !end => status,
                Ok(Some(Event::Response { status, .. })) if end => status,
                other => panic!("{other:?}"),
            };
            assert_eq!(got, head);
            let _plan = proxy.send_headers(stream, got, &[], end).unwrap();
            let wire = proxy.output().to_vec();
            proxy.consume_output(wire.len());
            assert_eq!(near.feed(&wire), wire.len());
            let Ok(Some(Event::Informational { status, .. } | Event::Response { status, .. })) =
                near.poll()
            else {
                panic!("no response")
            };
            assert_eq!(status, head);
        }
    }
}

#[test]
fn trace_never_sends_content_or_credentials() {
    let mut client = ClientConn::new(Config::new());
    let trace = RequestParts {
        method: crate::Method::TRACE,
        ..get("/")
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
            client.send_request(&request, true),
            Err(SendError::Field(Malformed::TraceCredential))
        );
    }
    let request = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"1")],
        ..trace.clone()
    };
    assert_eq!(client.send_request(&request, false), Err(SendError::Body));
    assert_eq!(client.output().len(), before);
    let stream = client.send_request(&trace, false).unwrap();
    assert_eq!(client.send_data(stream, b"x", true), Err(SendError::Body));
    assert_eq!(client.send_data(stream, b"", true), Ok(0));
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
    assert_eq!(client.send_request(&request, true), Err(SendError::Body));
    assert_eq!(client.send_request(&empty, false), Err(SendError::Body));
    assert_eq!(client.output().len(), before);
    assert!(client.send_request(&request, false).is_ok());
}

fn tunnel_request() -> RequestParts<'static> {
    RequestParts {
        method: crate::Method::CONNECT,
        authority: crate::Authority::parse("example.com:443").unwrap(),
        ..get("")
    }
}

#[test]
fn connect_payload_waits_for_success() {
    for final_status in [crate::status::OK, crate::status::FORBIDDEN] {
        let (mut c, mut s) = pair(Config::new());
        let id = c.send_request(&tunnel_request(), false).unwrap();
        pump(&mut c, &mut s);
        for status in [crate::status::EARLY_HINTS, final_status] {
            assert_eq!(c.send_data(id, b"pending", false), Err(SendError::Body));
            assert!(c.output().is_empty());
            let plan = if status.is_informational() {
                ResponsePlan::Interim
            } else if status == crate::status::OK {
                ResponsePlan::Tunnel
            } else {
                ResponsePlan::Body
            };
            assert_eq!(s.send_headers(id, status, &[], false), Ok(plan));
            pump(&mut c, &mut s);
        }
        if final_status == crate::status::OK {
            assert_eq!(c.send_data(id, b"in", true), Ok(2));
        } else {
            assert_eq!(c.send_data(id, b"in", true), Err(SendError::Body));
            s.send_trailers(id, &[]).unwrap();
            assert_eq!(
                pump(&mut c, &mut s).0,
                [C::Trailers {
                    stream: 1,
                    fields: 0
                }]
            );
            assert_eq!(c.send_data(id, b"", true), Ok(0));
        }
    }
}

/// The `2xx` that makes it a tunnel can already be on its way, and the server
/// would reset the stream for `HEADERS` on that.
#[test]
fn a_pending_connect_takes_no_trailers() {
    let (mut c, mut s) = pair(Config::new());
    let id = c.send_request(&tunnel_request(), false).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(c.send_trailers(id, &[]), Err(SendError::OutOfOrder));
    assert!(c.output().is_empty());
    // It can still give up its side with DATA.
    assert_eq!(c.send_data(id, b"", true), Ok(0));
}

/// The server's limit counts here, not the client's own.
#[test]
fn many_streams_given_up_at_once_are_all_remembered() {
    let mut c = client_with_stream("GET");
    let mut ids = vec![1];
    for _ in 1..300 {
        ids.push(c.send_request(&get("/"), true).unwrap().value());
    }
    for &id in &ids {
        c.reset(sid(id), ErrorCode::CANCEL);
    }
    let mut wire = vec![];
    for &id in &ids {
        wire.extend(data(id, true));
    }
    assert!(ids.iter().all(|&id| c.recently_reset(id)));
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
    frame::encode(&frame, 16_384, &mut wire).unwrap();
    wire
}

/// One after the other, so that the client never has many open.
#[test]
fn late_frames_on_a_forgotten_stream_do_not_end_the_connection() {
    let mut c = client_with_stream("GET");
    c.reset(sid(1), ErrorCode::CANCEL);
    for _ in 0..300 {
        let stream = c.send_request(&get("/"), true).unwrap();
        c.reset(stream, ErrorCode::CANCEL);
    }
    assert!(!c.recently_reset(1) && !c.recently_reset(3));
    c.feed(&data(1, false));
    let events = drain_client(&mut c);
    assert!(events.is_empty(), "{events:?}");
    let mut enc = Encoder::new(4096);
    let ok = [(&b":status"[..], &b"200"[..])];
    let events = headers(&mut c, &mut enc, 3, &ok, false);
    assert!(events.is_empty(), "{events:?}");

    let stream = c.send_request(&get("/"), true).unwrap().value();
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
    c.send_request(&get("/"), true).unwrap();
    let mut enc = Encoder::new(4096);
    let ok = [(&b":status"[..], &b"200"[..])];
    headers(&mut c, &mut enc, 3, &ok, false);
    c.feed(&goaway(1, ErrorCode::NO_ERROR));
    assert_eq!(drain_client(&mut c).len(), 2);
    c.feed(&data(3, true));
    let events = drain_client(&mut c);
    assert!(events.is_empty(), "{events:?}");
    let response = C::Response {
        stream: 1,
        status: 200,
        end: true,
    };
    assert_eq!(headers(&mut c, &mut enc, 1, &ok, true), [response]);
}

#[test]
fn tunnels_end_with_data_and_never_trailers() {
    let (mut c, mut s) = pair(Config::new());
    let id = c.send_request(&tunnel_request(), false).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(id, crate::status::OK, &[], false),
        Ok(ResponsePlan::Tunnel)
    );
    pump(&mut c, &mut s);
    assert_eq!(c.send_trailers(id, &[]), Err(SendError::OutOfOrder));
    assert_eq!(s.send_trailers(id, &[]), Err(SendError::OutOfOrder));
    assert!(c.output().is_empty() && s.output().is_empty());

    let mut wire = vec![];
    frame::encode(
        &Frame::Headers {
            stream: id,
            end_stream: true,
            end_headers: true,
            priority: None,
            fragment: &[],
            padding: None,
        },
        16384,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
    s.feed(&wire);
    assert!(matches!(
        drain_client(&mut c).last(),
        Some(C::Reset {
            cause: ResetCause::Local(StreamError::Fields(Rejection::Malformed(
                Malformed::TunnelHeaders
            ))),
            ..
        })
    ));
    assert_eq!(drain_server(&mut s), [S::Reset { stream: 1 }]);
}

/// Past the end of what the server sends, `HEADERS` are refused as on any
/// other stream that is half closed.
#[test]
fn headers_after_the_end_of_a_tunnel_are_on_a_closed_stream() {
    let (mut c, mut s) = pair(Config::new());
    let id = c.send_request(&tunnel_request(), false).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(id, crate::status::OK, &[], true),
        Ok(ResponsePlan::Ended)
    );
    pump(&mut c, &mut s);
    let events = headers(
        &mut c,
        &mut Encoder::new(4096),
        id.value(),
        &[(b"x", b"1")],
        true,
    );
    assert_eq!(
        events,
        [C::Reset {
            stream: 1,
            cause: ResetCause::Local(StreamError::StreamClosed),
            unprocessed: false
        }]
    );
}

/// A client completes a response when it has read it, so a connection that
/// has served it well survives a bad one now and then.
#[test]
fn bad_responses_weigh_against_the_good_ones() {
    let bad_until_the_end = |good: u32| {
        let mut c = client_with_stream("GET");
        let mut enc = Encoder::new(4096);
        for i in 0..1200u32 {
            let stream = c.send_request(&get("/"), true).unwrap().value();
            let status: &[u8] = if i % (good + 1) < good { b"204" } else { b"20" };
            let events = headers(&mut c, &mut enc, stream, &[(b":status", status)], true);
            if events.contains(&C::ResetsSpent) {
                return Some(i);
            }
            c.consume_output(c.output().len());
        }
        None
    };
    assert_eq!(bad_until_the_end(3), None);
    assert_eq!(bad_until_the_end(0), Some(200));
}

#[test]
fn shutdown_still_requires_the_first_settings() {
    let mut c = ClientConn::new(Config::new());
    c.send_request(&get("/"), true).unwrap();
    c.shutdown();
    let mut wire = vec![];
    frame::encode(
        &Frame::Ping {
            ack: false,
            payload: [0; 8],
        },
        16384,
        &mut wire,
    )
    .unwrap();
    c.feed(&wire);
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
        frame::settings_frame(&[(id, 1), (id, 0)], 16384, &mut wire).unwrap();
        c.feed(&wire);
        assert_eq!(
            c.poll().unwrap_err().code(),
            ErrorCode::PROTOCOL_ERROR,
            "{id:?}"
        );
    }
}

#[test]
fn adaptive_window_grows_when_the_connection_limits_the_stream() {
    let config = Config::new()
        .try_connection_window(65_535)
        .unwrap()
        .auto_release(true);
    let mut c = ClientConn::new(config);
    let mut s = ServerConn::new(Config::new());
    let now = Instant::now();
    pump(&mut c, &mut s);
    let stream = c.send_request(&get("/big"), true).unwrap();
    to_server(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    assert_eq!(s.send_data(stream, &vec![7; 100_000], false), Ok(65_535));
    assert_eq!(to_client(&mut s, &mut c, Some(now)), 65_535);
    to_server(&mut c, &mut s);
    to_client(&mut s, &mut c, Some(now + Duration::from_millis(100)));
    to_server(&mut c, &mut s);
    assert_eq!(s.connection_send_window(), 2 * 65_535);
    assert_eq!(s.stream_send_window(stream), 256 * 1024 - 65_535);
}

/// An answer of which nobody knows when it came says nothing about the round trip. It is
/// ours all the same, so it costs the peer nothing, and it does not keep the next sample
/// from beginning.
#[test]
fn a_sample_whose_answer_has_no_time_is_dropped() {
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .auto_release(true);
    let mut c = ClientConn::new(config);
    let mut s = ServerConn::new(Config::new());
    let now = Instant::now();
    pump(&mut c, &mut s);
    // From here on a control frame that is not paid for would end the connection.
    c.config = c.config.control_budget(0, 0);
    c.ledger = Ledger::new(&c.config);
    let stream = c.send_request(&get("/big"), true).unwrap();
    to_server(&mut c, &mut s);
    let head = s.send_headers(stream, crate::status::OK, &[], false);
    assert_eq!(head, Ok(ResponsePlan::Body));
    let pings = |c: &ClientConn| c.output().windows(8).filter(|w| *w == BDP_PING).count();
    // Two full frames are half a window, so the credit for them is all given back.
    let body = vec![7; 45_000];
    for (sent, pinged, answered, window) in [
        (32_768, Some(now), None, 65_535),
        (32_768, None, None, 65_535),
        (
            45_000,
            Some(now),
            Some(now + Duration::from_millis(100)),
            90_000,
        ),
    ] {
        assert_eq!(s.send_data(stream, &body[..sent], false), Ok(sent));
        assert_eq!(to_client(&mut s, &mut c, pinged), sent);
        assert_eq!(pings(&c), usize::from(pinged.is_some()));
        to_server(&mut c, &mut s);
        to_client(&mut s, &mut c, answered);
        assert_eq!(c.config.stream_window, window);
        to_server(&mut c, &mut s);
    }
}

/// What has begun and is not whole is told of at every cut, and by the stream that it
/// belongs to.
#[test]
fn what_is_arriving_is_told_with_its_stream() {
    use Receiving::{Data, Fields};
    let (one, three) = (sid(1), sid(3));
    let frames: [(&[u8], [Option<Receiving>; 3]); 9] = {
        let fields = |block, stream| Some(Fields { block, stream });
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
    c.send_request(&get("/"), true).unwrap();
    c.send_request(&get("/"), true).unwrap();
    c.feed(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    let mut before = None;
    drain_client(&mut c);
    for (frame, [typed, known, whole]) in frames {
        for (at, byte) in frame.iter().enumerate() {
            c.feed(&[*byte]);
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
    c.send_request(&get("/"), true).unwrap();
    c.send_request(&get("/"), true).unwrap();
    c.feed(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    c.feed(&[0, 0, 1, 1, 0, 0, 0, 0, 1, 0x88]);
    c.feed(&[0, 0, 1, 9, 4, 0, 0, 0, 3]);
    drain_client(&mut c);
    let stream = Some(one);
    assert_eq!(c.receiving(), Some(Fields { block: 0, stream }));
    c.feed(&[0x88]);
    assert!(matches!(drain_client(&mut c)[..], [C::Error(_)]));
    assert_eq!(c.receiving(), None);
}

// ---- The budgets, each at its last frame that passes and the first that does
// not.

fn client(config: Config) -> ClientConn {
    let mut c = ClientConn::new(config);
    let mut wire = vec![];
    frame::settings_frame(&[], 16_384, &mut wire).unwrap();
    c.feed(&wire);
    assert!(drain_client(&mut c).is_empty());
    c.consume_output(usize::MAX);
    c
}

fn encoded(f: &Frame<'_>) -> Vec<u8> {
    let mut wire = vec![];
    frame::encode(f, 16_384, &mut wire).unwrap();
    wire
}

fn error_of(c: &mut ClientConn, wire: &[u8]) -> Option<ConnErrorKind> {
    assert_eq!(c.feed(wire), wire.len());
    match drain_client(c).pop() {
        Some(C::Error(e)) => Some(e),
        _ => None,
    }
}

const PING: Frame<'static> = Frame::Ping {
    ack: false,
    payload: [7; 8],
};

/// The request does, so that the control frames of a server whose answer was
/// not waited for are paid for. The response does not pay again.
#[test]
fn a_request_and_its_body_pay_for_control_frames() {
    let mut c = client(Config::new().control_budget(1, 1));
    let ping = encoded(&PING);
    assert_eq!(error_of(&mut c, &ping), None);
    let id = c.send_request(&get("/"), true).unwrap().value();
    assert_eq!(error_of(&mut c, &ping), None);
    let ok = [(&b":status"[..], &b"200"[..])];
    headers(&mut c, &mut Encoder::new(4096), id, &ok, false);
    c.feed(&data(id, false));
    assert_eq!(drain_client(&mut c).len(), 1);
    assert_eq!(error_of(&mut c, &ping), None);
    assert_eq!(error_of(&mut c, &ping), Some(ConnErrorKind::ControlFlood));

    let mut c = client(Config::new().control_budget(1, 1));
    let id = c.send_request(&get("/"), true).unwrap().value();
    assert_eq!(error_of(&mut c, &ping), None);
    headers(&mut c, &mut Encoder::new(4096), id, &ok, false);
    assert_eq!(error_of(&mut c, &ping), Some(ConnErrorKind::ControlFlood));
}

/// A page is left: all its requests are cancelled at once, and the server has
/// answered each of them already. More of them than the control budget has.
#[test]
fn answers_to_cancelled_requests_are_no_flood() {
    let mut c = client(Config::new());
    let ids: Vec<u32> = (0..1500)
        .map(|_| c.send_request(&get("/"), true).unwrap().value())
        .collect();
    for &id in &ids {
        c.reset(sid(id), ErrorCode::CANCEL);
    }
    c.consume_output(usize::MAX);
    let mut enc = Encoder::new(4096);
    for &id in &ids {
        let fields = [(&b":status"[..], &b"200"[..])];
        assert!(headers(&mut c, &mut enc, id, &fields, false).is_empty());
        let mut wire = encoded(&Frame::Data {
            stream: sid(id),
            end_stream: true,
            data: b"",
            padding: None,
        });
        wire.extend(encoded(&Frame::RstStream {
            stream: sid(id),
            code: ErrorCode::NO_ERROR,
        }));
        assert_eq!(error_of(&mut c, &wire), None);
    }
    assert_eq!(c.recent_resets.len(), 0);
}

#[test]
fn a_cancelled_request_has_only_so_many_sections_to_come() {
    // Interim heads, the final one, and the trailers, less what has come.
    for (come, due) in [(0, 4), (1, 3), (2, 2), (3, 1)] {
        let mut c = client(Config::new().max_interim(2).control_budget(0, 0));
        let id = c.send_request(&get("/"), true).unwrap().value();
        let mut enc = Encoder::new(4096);
        for i in 0..come {
            let status: &[u8] = if i == 2 { b"200" } else { b"103" };
            let events = headers(&mut c, &mut enc, id, &[(b":status", status)], false);
            assert_eq!(events.len(), 1);
        }
        c.reset(sid(id), ErrorCode::CANCEL);
        for _ in 0..due {
            let events = headers(&mut c, &mut enc, id, &[(b"x", b"1")], false);
            assert!(events.is_empty(), "{come}: {events:?}");
        }
        assert_eq!(
            headers(&mut c, &mut enc, id, &[(b"x", b"1")], false),
            [C::Error(ConnErrorKind::ControlFlood)]
        );
    }
}

/// Like any other reset for a fault of the server.
#[test]
fn too_many_interim_heads_are_charged_as_a_reset() {
    let mut c = client(Config::new().max_interim(0).reset_budget(1, 0));
    let mut enc = Encoder::new(4096);
    let early = [(&b":status"[..], &b"103"[..])];
    for last in [false, true] {
        let id = c.send_request(&get("/"), true).unwrap().value();
        c.consume_output(usize::MAX);
        let events = headers(&mut c, &mut enc, id, &early, false);
        let rejected = C::Rejected {
            stream: id,
            reason: Rejection::OverLimit(OverLimit::interim(0)),
        };
        if last {
            assert_eq!(events, [C::ResetsSpent, rejected]);
        } else {
            assert_eq!(events, [rejected]);
        }
        let kind = c.output()[3];
        assert_eq!(kind, if last { 7 } else { 3 }, "GOAWAY or RST_STREAM");
    }
}

/// The server has got one response too many wrong. That keeps the client from
/// asking for more, and costs it nothing that it has asked for.
#[test]
fn a_client_without_reset_credit_finishes_what_it_has_begun() {
    let mut c = client(Config::new().reset_budget(0, 4));
    let mut enc = Encoder::new(4096);
    let ids: Vec<u32> = (0..3)
        .map(|_| c.send_request(&get("/"), true).unwrap().value())
        .collect();
    let bad = [(&b":status"[..], &b"20"[..])];
    let events = headers(&mut c, &mut enc, ids[0], &bad, true);
    assert!(
        matches!(
            events[..],
            [
                C::ResetsSpent,
                C::Rejected { .. },
                C::Reset { stream: 1, .. }
            ]
        ),
        "{events:?}"
    );
    assert!(!c.can_open());
    assert_eq!(c.send_request(&get("/"), true), Err(SendError::GoingAway));
    // No other word of it, whatever else is wrong or right.
    let events = headers(&mut c, &mut enc, ids[1], &bad, true);
    assert!(
        matches!(events[..], [C::Rejected { .. }, C::Reset { stream: 3, .. }]),
        "{events:?}"
    );
    assert!(!c.is_done());
    let good = [(&b":status"[..], &b"204"[..])];
    let events = headers(&mut c, &mut enc, ids[2], &good, true);
    assert_eq!(
        events,
        [C::Response {
            stream: 5,
            status: 204,
            end: true
        }]
    );
    assert!(c.is_done());
    assert!(!c.can_open(), "a good response does not bring it back");
}

/// Every response received allows for the resets it is set to, up to the burst.
#[test]
fn received_responses_pay_for_resets() {
    let mut c = client(Config::new().reset_budget(3, 2));
    let mut enc = Encoder::new(4096);
    let mut respond = |status: &[u8]| {
        let id = c.send_request(&get("/"), true).unwrap().value();
        let events = headers(&mut c, &mut enc, id, &[(b":status", status)], true);
        c.consume_output(usize::MAX);
        !events.contains(&C::ResetsSpent)
    };
    for (good, bad) in [(1, 3), (1, 2), (2, 3)] {
        assert!((0..good).all(|_| respond(b"204")));
        assert!((0..bad).all(|_| respond(b"20")));
    }
    assert!(!respond(b"20"));
}

/// Wherever the writing has got to, the peer reads whole frames and whole field
/// blocks up to the `GOAWAY`, and nothing of a request that had not begun.
#[test]
fn a_client_that_ends_sends_nothing_that_had_not_begun() {
    let long = "v".repeat(40_000);
    let build = || {
        let mut c = ClientConn::new(Config::new());
        let fields = [HeaderField::new(b"x-long", long.as_bytes())];
        let parts = RequestParts {
            fields: &fields,
            ..get("/long")
        };
        c.send_request(&parts, true).unwrap();
        c.send_request(&get("/next"), true).unwrap();
        c
    };
    let whole = build().output().to_vec();
    let mut starts = Vec::new();
    let mut at = crate::H2_PREFACE.len();
    while let Some(header) = frame::FrameHeader::parse(&whole[at..]) {
        starts.push((at, header));
        at += frame::HEADER_LEN + header.len as usize;
    }
    assert_eq!(at, whole.len());
    let continues = |kind| kind == frame::FrameType::CONTINUATION;
    assert!(starts.iter().any(|(_, header)| continues(header.kind)));
    // Where it can stop. What comes before the first request is never left out.
    let first = starts
        .iter()
        .position(|(_, header)| header.kind == frame::FrameType::HEADERS)
        .unwrap();
    let mut ends: Vec<usize> = starts[first..]
        .iter()
        .filter(|(_, header)| !continues(header.kind))
        .map(|(at, _)| *at)
        .collect();
    ends.push(whole.len());
    let near = starts.iter().map(|(at, _)| *at).chain([whole.len()]);
    let cuts = near.flat_map(|at| [at - 1, at, at + 1, at + 8, at + 9]);
    for written in cuts.chain([0, 1]).filter(|n| *n <= whole.len()) {
        for step in [written.max(1), 7] {
            let mut c = build();
            let mut left = written;
            while left > 0 {
                let n = left.min(step);
                c.consume_output(n);
                left -= n;
            }
            c.close_with(ErrorCode::INTERNAL_ERROR, "why");
            let end = *ends.iter().find(|end| **end >= written).unwrap();
            let kept = c.output().strip_prefix(&whole[written..end]);
            let goaway = encoded(&Frame::GoAway {
                last_stream: StreamId::ZERO,
                code: ErrorCode::INTERNAL_ERROR,
                debug: b"why",
            });
            assert_eq!(kept, Some(&goaway[..]), "after {written}");
        }
    }
}

#[test]
fn eviction_follows_reset_order_and_keeps_the_highest_forgotten_id() {
    let mut c = client(Config::new().control_budget(0, 0));
    for _ in 0..300 {
        c.send_request(&get("/"), true).unwrap();
    }
    for id in (1..600).rev().step_by(2) {
        c.reset(sid(id), ErrorCode::CANCEL);
    }
    c.consume_output(usize::MAX);
    c.shrink_idle_above(0);
    for _ in 0..302 {
        let stream = c.send_request(&get("/"), true).unwrap();
        c.reset(stream, ErrorCode::CANCEL);
    }
    assert_eq!(c.recent_resets.len(), 600);
    assert_eq!(c.forgotten, 599);
    assert!(!c.recently_reset(599));
    assert!(!c.recently_reset(597));
    assert!(c.recently_reset(595));
    // A remembered stream below the watermark still has its own allowance.
    assert_eq!(error_of(&mut c, &data(595, true)), None);
    assert!(c.recent_resets.get_mut(595).unwrap().ended);
}
