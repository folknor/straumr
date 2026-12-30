use super::*;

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
                assert!(
                    conn.send_headers(sid(1), status, &[], AfterHeaders::More)
                        .is_ok()
                );
            }
            assert_eq!(
                run(&mut conn, &c.data(1, b"pending", true).take()),
                [Ev::Reset {
                    stream: 1,
                    outcome: ResetOutcome::Other(ResetCause::Local(StreamError::LengthExceeded)),
                }]
            );
        }
    }
}

#[test]
fn a_tunnel_can_end_in_just_the_sending_direction() {
    let (mut conn, mut reader) = open(Config::new());
    let plain: [(&[u8], &[u8]); 2] = [(b":method", b"CONNECT"), (b":authority", b"a.example:443")];
    run_ok(&mut conn, &Client::bare().headers(1, &plain, false).take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    assert!(matches!(
        reader.read(&mut conn).as_slice(),
        [Out::Headers { end: true, .. }]
    ));
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"x"))
            .map(SendProgress::accepted),
        Err(SendError::Ended)
    );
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
    let _ = c.headers(1, &WS, false);
    let mut evs = vec![];
    let mut extended = false;
    feed_all(&mut conn, &c.take());
    while let Some(e) = conn.poll().unwrap() {
        if let Event::Request {
            reply_to,
            request:
                Ok(ReceivedRequest {
                    form:
                        RequestForm::ExtendedConnect {
                            head,
                            scheme,
                            protocol,
                        },
                    ..
                }),
            end_stream,
            ..
        } = &e
        {
            let h = head.view();
            assert_eq!(h.method_str(), "CONNECT");
            assert_eq!(h.path(), "/chat");
            assert_eq!(h.body_size(), crate::BodySize::Empty);
            assert_eq!(h.query(), Some("room=1"));
            assert_eq!(h.host(), Some("example.com"));
            assert_eq!(*scheme, Scheme::Https);
            assert_eq!(protocol.bytes(), b"websocket");
            extended = true;
            assert!(!end_stream);
            assert_eq!(reply_to.stream().value(), 1);
        }
        evs.push(own(e));
    }
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert!(extended);

    // Extended CONNECT keeps CONNECT response semantics.
    assert_eq!(
        conn.send_headers(
            sid(1),
            crate::status::OK,
            &[HeaderField::new(b"content-length", b"0")],
            AfterHeaders::More
        ),
        Err(SendError::Field(
            crate::FieldSection::Response.field(0),
            Malformed::ContentLength
        ))
    );
    // The 2xx head, then DATA both ways until each side ends.
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Tunnel)
    );
    assert_eq!(
        conn.send_data(sid(1), DataOffer::More(b"from server"))
            .map(SendProgress::accepted),
        Ok(11)
    );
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
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"bye"))
            .map(SendProgress::accepted),
        Ok(3)
    );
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
    assert!(conn.reply_to(sid(1)).is_none());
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
    feed_all(&mut conn, &Client::bare().headers(1, &plain, false).take());
    let event = conn.poll().unwrap().unwrap();
    assert!(matches!(
        &event,
        Event::Request {
            request: Ok(ReceivedRequest {
                form: RequestForm::Connect { .. },
                ..
            }),
            ..
        }
    ));
    let evs = [own(event)];
    assert!(conn.poll().unwrap().is_none());
    assert_eq!(
        evs,
        [Ev::Request {
            stream: 1,
            path: "a.example:443".into(),
            end: false
        }]
    );
    assert!(conn.reply_to(sid(1)).is_some());
}
