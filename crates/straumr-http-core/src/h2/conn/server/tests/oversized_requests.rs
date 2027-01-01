use super::*;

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
    let _ = c.headers(1, &f, true).get(3, "/next");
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
    refuse(
        &mut conn,
        1,
        true,
        OverLimit::header_list(200).status().into(),
    );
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
fn refusal_sends_the_status_of_the_limit_that_was_crossed() {
    let limits = Limits::new()
        .try_with_max_start_line(crate::ByteCount(64))
        .unwrap();
    let config = Config::new()
        .message_limits(limits)
        .try_max_header_list_size(250)
        .unwrap();
    let (mut conn, mut reader) = open(config);
    let mut c = Client::bare();
    let path = format!("/{}", "p".repeat(100));
    let wire = c.get(1, &path).post(3, &[(b"x-big", &[b'a'; 300])]).take();
    assert_eq!(
        run_refusing(&mut conn, &wire),
        [
            Ev::Oversized {
                stream: 1,
                reason: Rejection::OverLimit(limits.over_start_line()),
                end: true,
            },
            Ev::Oversized {
                stream: 3,
                reason: Rejection::OverLimit(OverLimit::header_list(250)),
                end: false,
            },
        ]
    );
    let head = |stream, status: &str| Out::Headers {
        stream,
        end: true,
        fields: vec![(":status".into(), status.into())],
    };
    assert_eq!(
        reader.read(&mut conn),
        [
            head(1, "414"),
            head(3, "431"),
            Out::Rst {
                stream: 3,
                code: ErrorCode::NO_ERROR
            },
        ]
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
        let size = Parameter::HeaderTableSize;
        frame::settings_frame(
            &[size(0), size(100)],
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut wire,
        )
        .unwrap();
        assert!(run(&mut conn, &wire).is_empty());
        let _ = reader.read(&mut conn);
        // From here the first block must begin with an update.
        reader
            .dec
            .set_max_size(crate::h2::hpack::TableSize::new(100).expect("valid HPACK table size"));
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
            } = frame::decode(conn.output(), frame::DEFAULT_MAX_FRAME_SIZE).unwrap()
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
            assert_eq!(reader.dec.table_size(), conn.out.encoder.table_size());
            assert_eq!(conn.out.encoder.table_size(), 42);
        }
        assert_eq!(c.block(&[(b"x-late", b"1")]).len(), 1, "an index");
        let _ = c.post(5, &[(b"x-late", b"1")]);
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
                AfterHeaders::End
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
        assert_eq!(reader.dec.table_size(), conn.out.encoder.table_size());
    }
}

/// The error is that of HTTP/1.1, also if the list is too large to be kept.
#[test]
fn a_request_over_a_limit_of_http1_has_the_error_that_it_has_there() {
    let limits = Limits::new()
        .try_with_max_start_line(crate::ByteCount(64))
        .and_then(|l| l.try_with_max_header_bytes(crate::ByteCount(400)))
        .and_then(|l| l.try_with_max_headers(crate::FieldCount(4)))
        .and_then(|l| l.try_with_max_field_line(crate::ByteCount(200)))
        .unwrap();
    let config = Config::new().message_limits(limits);
    let long = |n| format!("/{}", "p".repeat(n));
    let (large, huge) = ([b'v'; 300], [b'v'; 4000]);
    for (config, path, fields, want, status) in [
        (
            config,
            long(100),
            vec![],
            Rejection::OverLimit(limits.over_start_line()),
            414,
        ),
        // Both are too much, and there is no room for the path.
        (
            config,
            long(4000),
            vec![(&b"a"[..], &huge[..])],
            Rejection::OverLimit(limits.over_start_line()),
            414,
        ),
        (
            config,
            long(100),
            vec![(b"a", &huge)],
            Rejection::OverLimit(limits.over_start_line()),
            414,
        ),
        (
            config,
            long(1),
            vec![(b"a", &large)],
            Rejection::OverLimit(limits.over_field_line()),
            431,
        ),
        (
            config,
            long(1),
            vec![(b"a", &b""[..]); 4],
            Rejection::OverLimit(limits.over_headers()),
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
        assert_eq!(head.over().status().as_u16(), status);
        assert_eq!(head.method(), Some(&Method::GET));
        // The connection goes on, also where that one is too large as well.
        assert!(matches!(
            conn.poll(),
            Ok(Some(Event::Request { reply_to, .. })) if reply_to.stream() == sid(3)
        ));
    }
}

/// The target of a `CONNECT` is its authority, and that of an extended one its path,
/// both charged for the full method. This holds also if there was no
/// room for it, or none for the `:protocol` that tells the two apart.
#[test]
fn the_target_of_an_oversized_connect_is_known() {
    const LINE: usize = 64;
    let limits = Limits::new()
        .try_with_max_start_line(crate::ByteCount(LINE))
        .unwrap();
    let line = (Rejection::OverLimit(limits.over_start_line()), 414);
    let list = |n| (Rejection::OverLimit(OverLimit::header_list(n)), 431);
    let plain = LINE - "CONNECT  HTTP/1.1\r\n".len();
    let extended = plain;
    // The size of the list, the length of the authority, that of the path of an
    // extended one.
    for (size, authority, path, (want, status)) in [
        (50, plain, None, list(50)),
        (50, plain + 1, None, line),
        (100, 4000, None, line),
        // The protocol is lost with the path.
        (100, 1, Some(extended), list(100)),
        (100, 1, Some(extended + 1), line),
        (100, 1, Some(LINE - "GET  HTTP/1.1\r\n".len()), line),
        // The authority is stored, and is not the target.
        (200, 100, Some(1), list(200)),
        // Nor is it if it was lost.
        (50, 100, Some(1), list(50)),
        (50, 100, Some(extended + 1), line),
    ] {
        for extended_allowed in [true, false] {
            let config = Config::new()
                .message_limits(limits)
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
            assert_eq!(head.over().status().as_u16(), status, "{case:?}");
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

        let line = method.len() + 1 + 12;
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
            .try_with_max_start_line(crate::ByteCount(line))
            .and_then(|l| l.try_with_max_header_bytes(crate::ByteCount(section)))
            .and_then(|l| l.try_with_max_headers(crate::FieldCount(lines.len().max(cookies))))
            .and_then(|l| l.try_with_max_field_line(crate::ByteCount(longest)))
            .unwrap();
        let ask = |limits: Limits| {
            let config = Config::new().message_limits(limits).connect_protocol(true);
            let (mut conn, _) = open(config);
            run(&mut conn, &Client::bare().headers(1, &all, true).take())
        };
        let case = (others, cookies, crumb, host, protocol);
        let taken = ask(limits);
        assert!(
            matches!(taken[..], [Ev::Request { stream: 1, .. }]),
            "{case:?}: {taken:?}"
        );
        let head: Set = |l, n| l.try_with_max_head_bytes(crate::ByteCount(n));
        let bytes: Set = |l, n| l.try_with_max_header_bytes(crate::ByteCount(n));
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
    let malformed = Rejection::Malformed(Malformed::Http(HttpRule::InvalidMethod));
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
                let sent = conn.send_headers(
                    sid(1),
                    status,
                    &[],
                    if end {
                        AfterHeaders::End
                    } else {
                        AfterHeaders::More
                    },
                );
                assert_eq!(sent, Err(SendError::RefusalRequired), "{status:?}");
            }
        }
        assert!(conn.output().is_empty());
        let too_large = crate::Status::new(431).unwrap();
        let sent = conn.send_headers(sid(1), too_large, &[], AfterHeaders::More);
        if method.is_empty() {
            assert_eq!(sent, Err(SendError::UnknownMethodBody));
            assert_eq!(
                conn.send_headers(sid(1), too_large, &[], AfterHeaders::End),
                Ok(ResponsePlan::Ended)
            );
            assert_eq!(reader.read(&mut conn).len(), 1);
            continue;
        }
        assert_eq!(sent, Ok(ResponsePlan::Body));
        assert_eq!(
            conn.send_data(sid(1), DataOffer::End(b"no"))
                .map(SendProgress::accepted),
            Ok(2)
        );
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
        let _ = c.headers(1, &[(b":method", b"GET"), (b"x-big", &big)], end);
        assert_eq!(run(&mut conn, &c.take()).len(), 1);
        assert_eq!(run(&mut conn, &c.get(3, "/").take()), refused(3));
        refuse(
            &mut conn,
            1,
            end,
            OverLimit::header_list(250).status().into(),
        );
        assert_eq!(conn.open_streams(), 0);
        assert_eq!(run(&mut conn, &c.get(5, "/").take()), refused(5));
        let _ = reader.read(&mut conn);
        assert!(matches!(
            run(&mut conn, &c.get(7, "/").take())[..],
            [Ev::Request { stream: 7, .. }]
        ));
    }
}
