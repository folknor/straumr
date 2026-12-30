use super::*;
use crate::BodyFraming;

fn get() -> Request {
    Request::get("/").header("host", "a")
}

#[test]
fn test_terminal_phases_retire_upload_tokens() {
    for (handoff, complete) in [(false, false), (true, false), (true, true)] {
        let mut conn = ClientConn::new();
        let mut out = Vec::new();
        let request = Request::post("/")
            .header("host", "a")
            .upgrade("x")
            .chunked()
            .expect_continue();
        let token = conn.send_request(&request, &mut out).unwrap().unwrap();
        if handoff {
            if complete {
                let _taken = conn.feed(b"HTTP/1.1 100 Continue\r\n\r\n");
                assert!(matches!(conn.poll(), Ok(ClientEvent::Continue)));
                conn.end_body(token, &mut out).unwrap();
            }
            let _taken = conn.feed(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n",
            );
            if complete {
                assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
                assert!(conn.is_upgraded());
                assert_eq!(conn.outstanding(), 0);
            } else {
                assert_eq!(
                    conn.poll().unwrap_err(),
                    PeerError::UnexpectedUpgrade(crate::UpgradeRefusal::UploadIncomplete)
                );
                assert!(!conn.is_upgraded());
            }
        } else {
            conn.feed_eof();
            assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedEof);
            assert_eq!(conn.outstanding(), 1);
        }
        assert!(!conn.is_waiting_for_continue());
        out.clear();
        assert!(matches!(
            conn.send_body(token, b"x", &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(matches!(
            conn.end_body(token, &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(out.is_empty());
    }
}

/// Borrowed and stored fields have the same validation order, including
/// when pipeline admission will also fail.
#[test]
fn connect_fields_are_checked_before_admission() {
    type Fields<'a> = &'a [(&'a str, &'a [u8])];
    const CASES: &[(&str, Fields<'static>)] = &[
        ("a.example:443", &[]),
        ("[::1]:8443", &[("Proxy-Authorization", b"Basic dTpw")]),
        ("a:1", &[("x-a", b"1"), ("x-a", b""), ("x-b", b"\xff")]),
        ("a:1", &[("Expect", b"something-else")]),
        ("a.example", &[]),
        ("a:", &[("x\n", b"")]),
        ("a:1", &[("host", b"b:1")]),
        ("a:1", &[("host", b"not a host"), ("x\n", b"")]),
        ("a:1", &[("x y", b"1"), ("host", b"b")]),
        ("a:1", &[("x", b"a\r\nb"), ("x y", b"1")]),
        ("a:1", &[("x", b" padded")]),
        ("a:1", &[("content-length", b"0")]),
        ("a:1", &[("connection", b"close")]),
        ("a:1", &[("expect", b"100-continue"), ("x y", b"")]),
        ("a:1", &[("Expect", b"other, 100-Continue"), ("x", b"1")]),
    ];
    let limits = Limits::new().try_with_pipeline_depth(2).unwrap();
    let states: [fn(&mut ClientConn); 6] = [
        |_| {},
        |conn| assert_eq!(conn.feed(b"junk"), 4),
        ClientConn::feed_eof,
        |conn| {
            conn.send_request(&get(), &mut Vec::new()).unwrap();
        },
        |conn| {
            conn.send_request(&get(), &mut Vec::new()).unwrap();
            conn.send_request(&get(), &mut Vec::new()).unwrap();
        },
        |conn| {
            conn.send_request(&get().close(), &mut Vec::new()).unwrap();
        },
    ];
    for (index, prepare) in states.iter().enumerate() {
        for &(authority, fields) in CASES {
            let Some(authority) = crate::Authority::parse(authority) else {
                panic!("{authority}")
            };
            let mut conns = [
                ClientConn::with_limits(limits),
                ClientConn::with_limits(limits),
            ];
            conns.iter_mut().for_each(prepare);
            let [direct, built] = &mut conns;
            let mut outs = [b"before".to_vec(), b"before".to_vec()];
            let request = fields
                .iter()
                .fold(Request::connect(authority), |request, (name, value)| {
                    request.header(name, value)
                });
            let results = [
                direct
                    .send_request(
                        Request::connect(authority).with_fields(
                            &fields
                                .iter()
                                .map(|(n, v)| crate::HeaderField::new(n.as_bytes(), v))
                                .collect::<Vec<_>>(),
                            &[],
                        ),
                        &mut outs[0],
                    )
                    .map(|_| ()),
                built.send_request(&request, &mut outs[1]).map(|token| {
                    if let Some(token) = token {
                        built.end_body(token, &mut Vec::new()).unwrap();
                    }
                }),
            ];
            let case = format!("state {index}, {fields:?}");
            assert_eq!(results[0], results[1], "{case}");
            assert_eq!(outs[0], outs[1], "{case}");
            if results[0].is_err() {
                assert_eq!(outs[0], b"before", "{case}");
                continue;
            }
            for (answer, upgraded, reusable) in [
                (
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi",
                    true,
                    false,
                ),
                ("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n", false, true),
                (
                    "HTTP/1.1 407 No\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n",
                    false,
                    false,
                ),
            ] {
                for request in [true, false] {
                    let mut conn = ClientConn::with_limits(limits);
                    let mut out = Vec::new();
                    if request {
                        let connect = Request::connect(authority);
                        let token = conn.send_request(&connect, &mut out).unwrap();
                        if let Some(token) = token {
                            conn.end_body(token, &mut out).unwrap();
                        }
                    } else {
                        conn.send_request(
                            Request::connect(authority).with_fields(&[], &[]),
                            &mut out,
                        )
                        .unwrap();
                    }
                    assert!(!conn.can_send());
                    assert_eq!(conn.feed(answer.as_bytes()), answer.len());
                    assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
                    assert_eq!(conn.is_upgraded(), upgraded, "{answer}");
                    if upgraded {
                        assert_eq!(conn.remaining_input(), b"hi");
                    } else {
                        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
                    }
                    assert_eq!(conn.is_reusable(), reusable, "{answer}");
                }
            }
        }
    }
}

#[test]
fn interim_close_stops_pipelining_and_survives_the_final_head() {
    let limits = Limits::new().try_with_pipeline_depth(2).unwrap();
    for report in [false, true] {
        let mut conn = ClientConn::with_limits(limits);
        conn.set_report_informational(report);
        let mut out = Vec::new();
        conn.send_request(&get(), &mut out).unwrap();
        assert!(conn.can_send());
        let hints = b"HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n";
        assert_eq!(conn.feed(hints), hints.len());
        if report {
            assert!(matches!(conn.poll(), Ok(ClientEvent::Informational(_))));
        }
        assert!(matches!(conn.poll(), Ok(ClientEvent::NeedInput)));
        assert!(!conn.can_send());
        out.clear();
        assert!(conn.send_request(&get(), &mut out).is_err());
        assert!(out.is_empty());

        let answer = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(conn.feed(answer), answer.len());
        assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
        assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
        assert!(!conn.is_reusable());
        assert!(matches!(conn.poll(), Ok(ClientEvent::Closed)));
    }
}

#[test]
fn test_interim_responses_are_skipped() {
    let mut conn = ClientConn::new();
    conn.send_request(&get(), &mut Vec::new()).unwrap();
    let _taken = conn.feed(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let ClientEvent::Response(r) = conn.poll().unwrap() else {
        panic!("expected response");
    };
    assert_eq!(r.status(), 200);
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Body(b"ok")));
    assert!(matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd));
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Idle));
}

#[test]
fn test_unrequested_upgrade_and_unsolicited_data_are_errors() {
    let mut conn = ClientConn::new();
    conn.send_request(&get(), &mut Vec::new()).unwrap();
    let _taken =
        conn.feed(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n");
    assert_eq!(
        conn.poll().unwrap_err(),
        PeerError::UnexpectedUpgrade(crate::UpgradeRefusal::NotOffered)
    );

    let mut conn = ClientConn::new();
    let _taken = conn.feed(b"HTTP/1.1 200 OK\r\n\r\n");
    assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedData);
}

#[test]
fn switching_protocols_requires_a_complete_message_and_connection_option() {
    for (connection, sent, switches) in [
        ("", 2, false),
        ("Connection: keep-alive\r\n", 2, false),
        ("Connection: upgrade\r\n", 1, false),
        ("Connection: keep-alive, UpGrade\r\n", 2, true),
    ] {
        let mut conn = ClientConn::new();
        let mut out = Vec::new();
        let request = Request::post("/")
            .header("host", "a")
            .upgrade("x")
            .content_length(2);
        let token = conn.send_request(&request, &mut out).unwrap().unwrap();
        conn.send_body(token, &b"ab"[..sent], &mut out).unwrap();
        let response = format!("HTTP/1.1 101 Switch\r\n{connection}Upgrade: x\r\n\r\n");
        assert_eq!(conn.feed(response.as_bytes()), response.len());
        if switches {
            assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
        } else {
            assert_eq!(
                conn.poll().unwrap_err(),
                PeerError::UnexpectedUpgrade(if sent < 2 {
                    crate::UpgradeRefusal::UploadIncomplete
                } else {
                    crate::UpgradeRefusal::MissingConnection
                })
            );
        }
        assert_eq!(conn.is_upgraded(), switches);
    }
}

/// A `101` switches only to a protocol the request offered (RFC
/// 9110 section 7.8); a back end answering an upgrade to something else
/// must not take over the connection.
#[test]
fn test_switching_protocols_must_name_an_offered_protocol() {
    let answer = |offers: &[&str], upgrade: &str| {
        let mut request = Request::get("/").header("host", "a");
        for offer in offers {
            request = request.upgrade(offer);
        }
        let mut conn = ClientConn::new();
        conn.send_request(&request, &mut Vec::new()).unwrap();
        let response =
            format!("HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n{upgrade}\r\n");
        let _taken = conn.feed(response.as_bytes());
        match conn.poll() {
            Ok(ClientEvent::Response(r)) => {
                assert_eq!(r.status(), 101);
                matches!(conn.poll(), Ok(ClientEvent::Upgraded))
            }
            Err(e) => {
                assert!(matches!(e, PeerError::UnexpectedUpgrade(_)));
                false
            }
            other => panic!("unexpected {other:?}"),
        }
    };
    // The protocol offered, in any case, with or without a version.
    assert!(answer(&["websocket"], "Upgrade: websocket\r\n"));
    assert!(answer(&["websocket"], "Upgrade: WebSocket\r\n"));
    assert!(answer(&["websocket/13"], "Upgrade: websocket\r\n"));
    assert!(answer(&["websocket"], "Upgrade: websocket/13\r\n"));
    // One of several offers.
    assert!(answer(&["foo", "websocket"], "Upgrade: websocket\r\n"));
    // Anything not offered, h2c above all, or no protocol at all.
    assert!(!answer(&["websocket"], "Upgrade: websocket/\r\n"));
    assert!(!answer(&["websocket"], "Upgrade: websocket/1/2\r\n"));
    assert!(!answer(&["websocket"], "Upgrade: h2c\r\n"));
    assert!(!answer(&["websocket"], "Upgrade: foo\r\n"));
    assert!(!answer(&["websocket"], "Upgrade: websocket, foo\r\n"));
    assert!(!answer(
        &["websocket"],
        "Upgrade: websocket\r\nUpgrade: foo\r\n"
    ));
    assert!(!answer(&["websocket/13"], "Upgrade: websocket/14\r\n"));
    assert!(!answer(&["websocket"], "Upgrade:\r\n"));
    assert!(!answer(&["websocket"], ""));
}

#[test]
fn test_head_response_has_no_body_and_connection_is_reused() {
    let mut conn = ClientConn::new();
    conn.send_request(
        &Request::new(crate::Method::HEAD, "/").header("host", "a"),
        &mut Vec::new(),
    )
    .unwrap();
    let _taken = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
    let ClientEvent::Response(r) = conn.poll().unwrap() else {
        panic!("expected response");
    };
    assert_eq!(r.framing(), BodyFraming::None);
    assert!(matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd));
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Idle));
    conn.send_request(&get(), &mut Vec::new()).unwrap();
    assert!(matches!(
        conn.send_request(&get(), &mut Vec::new()),
        Err(UsageError::InvalidState(_))
    ));
}

#[test]
fn test_close_and_streaming_request_prevent_reuse() {
    let mut conn = ClientConn::new();
    conn.send_request(&get().close(), &mut Vec::new()).unwrap();
    let _taken = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    while !matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd) {}
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Closed));
    assert!(conn.send_request(&get(), &mut Vec::new()).is_err());

    let mut conn = ClientConn::new();
    let mut out = Vec::new();
    let token = conn
        .send_request(&Request::post("/").header("host", "a").chunked(), &mut out)
        .unwrap()
        .unwrap();
    let _taken = conn.feed(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
    while !matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd) {}
    assert!(matches!(conn.poll().unwrap(), ClientEvent::Closed));
    assert!(matches!(conn.send_body(token, b"x", &mut out), Ok(())));
    assert!(matches!(conn.end_body(token, &mut out), Ok(())));
    assert!(matches!(
        conn.end_body(token, &mut out),
        Err(UsageError::InvalidState(_))
    ));
}

#[test]
fn test_eof_before_response_is_an_error() {
    let mut conn = ClientConn::new();
    conn.send_request(&get(), &mut Vec::new()).unwrap();
    conn.feed_eof();
    assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedEof);
}

#[test]
fn borrowed_fields_and_buffered_body_are_reserved_before_writing() {
    struct Exact {
        remaining: usize,
        reserved: bool,
        bytes: Vec<u8>,
    }
    impl crate::Output for Exact {
        fn remaining_capacity(&self) -> usize {
            self.remaining
        }
        fn reserve(&mut self, additional: usize) {
            assert!(!self.reserved);
            assert_eq!(additional, self.remaining);
            self.reserved = true;
        }
        fn put(&mut self, bytes: &[u8]) {
            assert!(self.reserved);
            self.remaining -= bytes.len();
            self.bytes.extend_from_slice(bytes);
        }
    }
    let request = Request::post("/").body(&b"abc"[..]).close();
    let host = [crate::HeaderField::new(b"host", b"a")];
    let login = [crate::HeaderField::sensitive(b"x-private", b"abc")];
    let input = request.with_fields(&host, &login);
    let wire=b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 3\r\nconnection: close\r\nx-private: abc\r\n\r\nabc";
    let mut out = Exact {
        remaining: wire.len() - 1,
        reserved: false,
        bytes: Vec::new(),
    };
    let mut conn = ClientConn::new();
    assert_eq!(
        conn.send_request(input, &mut out),
        Err(UsageError::HeadersTooLarge)
    );
    assert!(out.bytes.is_empty());
    assert_eq!(conn.outstanding(), 0);
    out.remaining += 1;
    assert_eq!(conn.send_request(input, &mut out), Ok(None));
    assert_eq!(out.bytes, wire);
    let request = Request::get("/")
        .upgrade("a")
        .header("host", "a")
        .upgrade("b/2");
    let wire=b"GET / HTTP/1.1\r\nconnection: upgrade\r\nupgrade: a\r\nhost: a\r\nconnection: upgrade\r\nupgrade: b/2\r\n\r\n";
    let mut conn = ClientConn::new();
    for remaining in 0..=wire.len() {
        let mut out = Exact {
            remaining,
            reserved: false,
            bytes: Vec::new(),
        };
        let sent = conn.send_request(&request, &mut out);
        if remaining < wire.len() {
            assert_eq!(sent, Err(UsageError::HeadersTooLarge));
            assert!(out.bytes.is_empty() && !out.reserved);
        } else {
            assert_eq!(sent, Ok(None));
            assert_eq!(out.bytes, wire);
        }
    }
}
