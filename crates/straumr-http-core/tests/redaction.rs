//! Secrets leaked through logs.
//!
//! `Debug` of a message, and of whatever holds or processes one, shows
//! structure: methods, field names, protocol metadata, lengths and counts. No
//! list of names knows where a secret can be: a signed URL is in `Location`,
//! a reset token in the path that follows it, a session in a field of the
//! application's own. So no request target, reason phrase, field value,
//! payload or buffer is shown. Accessors return the real bytes.
//!
//! The tests format the same thing twice, with two markers of one length in
//! the same place. Whatever form a leak takes, the two outputs differ.

#[cfg(feature = "h2")]
use straumr_http_core::h2::{
    ErrorCode,
    conn::{self, Event, RequestMarks, RequestParts},
    frame::{self, Frame, FrameType, StreamId},
    hpack::{Decoder, Encoder, HeaderList},
};
use straumr_http_core::{
    FieldSpan, FinalStatus, HeaderField, Limits, Method, OutgoingBody, Response,
    h1::{
        ClientConn, ClientEvent, Request, ResponseHeadRef, ServerConn, ServerEvent,
        parse_request_head, parse_response_head,
    },
};
#[cfg(feature = "h2")]
use straumr_http_core::{OriginForm, Scheme};

/// The same letters, so that Huffman coding gives them one length as well.
const MARKS: [&str; 2] = ["Secret0189", "9810terceS"];

fn both(value: &impl std::fmt::Debug) -> [String; 2] {
    [format!("{value:?}"), format!("{value:#?}")]
}

/// `show` formats something that has the marker in it.
fn hidden(what: &str, show: impl Fn(&str) -> Vec<String>) {
    let [one, other] = MARKS.map(&show);
    assert!(!one.is_empty(), "{what}");
    assert_eq!(one.len(), other.len(), "{what}");
    for (shown, other) in one.into_iter().zip(other) {
        assert_eq!(shown, other, "{what}");
        assert!(!shown.contains(MARKS[0]), "{what}: {shown}");
    }
}

#[cfg(feature = "h2")]
fn stream() -> StreamId {
    StreamId::new(1).unwrap()
}

#[test]
fn received_requests_show_no_text() {
    let place = |target: &str, name: &str, mark: &str| {
        format!(
            "POST {target} HTTP/1.1\r\nHost: a\r\nConnection: {mark}, close\r\n{name}: {mark}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{}\r\n0\r\nX-Sum: {mark}\r\n\r\n",
            &mark[..5]
        )
    };
    for name in ["Authorization", "referer", "X-Tenant", "Host-Of", "Cookie"] {
        for target in ["/reset/", "/?key=", "http://a/"] {
            hidden(&format!("{name} {target}"), |mark| {
                let wire = place(&format!("{target}{mark}"), name, mark);
                let mut shown = Vec::new();
                let mut conn = ServerConn::new();
                conn.set_trailers(straumr_http_core::h1::Trailers::Report);
                assert_eq!(conn.feed(wire.as_bytes()), wire.len());
                shown.extend(both(&conn));
                let mut kinds = 0;
                loop {
                    let event = conn.poll().unwrap();
                    shown.extend(both(&event));
                    match event {
                        ServerEvent::Request(head) => {
                            kinds += 1;
                            // The accessors still have it.
                            assert!(head.target().ends_with(mark));
                            assert_eq!(head.header(name), Some(mark.as_bytes()));
                            shown.extend(both(&head));
                            shown.extend(both(&head.raw()));
                            shown.extend(both(&head.headers()));
                            shown.extend(both(&head.header_all(name)));
                            shown.extend(both(&head.header_list(name)));
                            shown.extend(both(&head.connection_options()));
                            shown.extend(both(&head.hop_by_hop()));
                            shown.extend(both(&head.hop_by_hop().into_owned()));
                            let owned = head.to_owned();
                            shown.extend(both(&owned));
                            let storage = owned.recycle();
                            shown.extend(both(&storage));
                            let again = head.copy_into(storage);
                            shown.extend(both(&again));
                        }
                        ServerEvent::Body(_) | ServerEvent::Trailers(_) => kinds += 1,
                        ServerEvent::RequestEnd => break,
                        _ => {}
                    }
                }
                assert_eq!(kinds, 3);
                let mut slots = [FieldSpan::default(); 8];
                let parsed = parse_request_head(wire.as_bytes(), &Limits::new(), &mut slots);
                shown.extend(both(&parsed));
                shown
            });
        }
    }
}

/// The reason phrase is whatever the peer likes to write.
#[test]
fn received_responses_show_no_text() {
    for name in ["Location", "set-cookie", "X-Tenant"] {
        hidden(name, |mark| {
            let hint = format!("HTTP/1.1 103 {mark}\r\nLink: {mark}\r\n\r\n");
            let wire = format!(
                "HTTP/1.1 302 see /reset/{mark}\r\n{name}: /reset/{mark}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{}\r\n0\r\nX-Sum: {mark}\r\n\r\n",
                &mark[..5]
            );
            let mut slots = [FieldSpan::default(); 8];
            let mut shown = Vec::new();
            shown.extend(both(&parse_response_head(
                wire.as_bytes(),
                &Limits::new(),
                straumr_http_core::h1::ResponseContext::origin(Method::GET),
                &mut slots,
            )));
            let mut conn = ClientConn::new();
            conn.set_trailers(straumr_http_core::h1::Trailers::Report);
            conn.set_informational(straumr_http_core::h1::Informational::Report);
            let request = Request::get("/").header("host", "a");
            conn.send_request(&request, &mut Vec::new()).unwrap();
            let wire = hint + &wire;
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            shown.extend(both(&conn));
            let mut kinds = 0;
            loop {
                let event = conn.poll().unwrap();
                shown.extend(both(&event));
                match event {
                    ClientEvent::Response(head) => {
                        kinds += 1;
                        assert!(head.reason().ends_with(mark.as_bytes()));
                        shown.extend(both(&head.headers()));
                        shown.extend(both(&head.header_all(name)));
                    }
                    ClientEvent::Informational(_)
                    | ClientEvent::Body(_)
                    | ClientEvent::Trailers(_) => kinds += 1,
                    ClientEvent::ResponseEnd => break,
                    _ => {}
                }
            }
            assert_eq!(kinds, 4);
            shown
        });
    }
}

#[test]
fn outgoing_messages_show_no_text() {
    for name in ["authorization", "referer", "x-tenant"] {
        hidden(name, |mark| {
            let request = Request::get(&format!("/reset/{mark}?key={mark}"))
                .header("host", mark)
                .header(name, mark)
                .body(mark.as_bytes().to_vec());
            assert_eq!(request.header_value(name), Some(mark.as_bytes()));
            let response = Response::new(FinalStatus::OK)
                .header(name, mark)
                .body(mark.as_bytes().to_vec());
            assert_eq!(response.header_value(name), Some(mark.as_bytes()));
            let fields: &[(&str, &[u8])] = &[(name, mark.as_bytes())];
            // Nothing has checked the name of this one yet.
            let text = format!("a {mark}");
            let unchecked: &[(&str, &[u8])] = &[(&text, b"x")];
            let mut upgrade = ResponseHeadRef::new(FinalStatus::OK, fields, OutgoingBody::Empty);
            upgrade.upgrade = Some(mark);
            [
                both(&request),
                both(&response),
                both(&Response::switching_protocols(mark)),
                both(&upgrade),
                both(&ResponseHeadRef::new(
                    FinalStatus::OK,
                    unchecked,
                    OutgoingBody::Empty,
                )),
            ]
            .concat()
        });
    }
}

/// Both ends of a connection at every step of an exchange, what they report,
/// and the tables, which keep the values they have indexed.
#[test]
#[cfg(feature = "h2")]
fn http2_connections_and_events_show_no_text() {
    hidden("exchange", |mark| {
        let mut shown = Vec::new();
        let config = conn::Config::new();
        let mut client = conn::ClientConn::new(config);
        let mut server = conn::ServerConn::new(conn::ServerConfig::new());
        let path = format!("/reset/{mark}?key={mark}");
        let fields = [
            HeaderField::new(b"x-tenant", mark.as_bytes()),
            HeaderField::new(b"cookie", mark.as_bytes()),
        ];
        let request = RequestParts {
            target: conn::RequestTarget::origin(
                Method::POST,
                Scheme::Https,
                straumr_http_core::Authority::parse(mark).unwrap(),
                OriginForm::parse(&path).unwrap(),
            )
            .unwrap(),
            fields: &fields,
            marks: RequestMarks::default(),
        };
        shown.extend(both(&request));
        shown.extend(both(&request.target));
        // The client may send requests once it has seen the settings.
        client.feed(server.output());
        server.consume_output(server.output().len()).unwrap();
        while client.poll().unwrap().is_some() {}
        let id = client
            .send_request(&request, conn::AfterHeaders::More)
            .unwrap();
        client
            .send_data(id, conn::DataOffer::More(mark.as_bytes()))
            .map(conn::SendProgress::accepted)
            .unwrap();
        client.send_trailers(id, &fields[..1]).unwrap();
        shown.extend(both(&client));

        let wire = client.output().to_vec();
        client.consume_output(wire.len()).unwrap();
        // In two parts, so that the server is also seen in the middle.
        for part in [&wire[..wire.len() - 3], &wire[wire.len() - 3..]] {
            assert_eq!(server.feed(part), part.len());
            shown.extend(both(&server));
            while let Some(event) = server.poll().unwrap() {
                shown.extend(both(&event));
            }
            shown.extend(both(&server));
        }
        assert_eq!(
            server.send_headers(
                id,
                straumr_http_core::status::OK,
                &fields,
                conn::AfterHeaders::More
            ),
            Ok(conn::ResponsePlan::Body)
        );
        server
            .send_data(id, conn::DataOffer::End(mark.as_bytes()))
            .map(conn::SendProgress::accepted)
            .unwrap();
        shown.extend(both(&server));
        assert_eq!(client.feed(server.output()), server.output().len());
        let mut data = 0;
        while let Some(event) = client.poll().unwrap() {
            shown.extend(both(&event));
            if let Event::Data { data: bytes, .. } = event {
                data += 1;
                assert_eq!(bytes, mark.as_bytes());
            }
        }
        assert_eq!(data, 1);
        shown.extend(both(&client));
        shown
    });
}

#[test]
#[cfg(feature = "h2")]
fn hpack_shows_no_text() {
    hidden("hpack", |mark| {
        let mut encoder = Encoder::new(
            straumr_http_core::h2::hpack::TableSize::new(256).expect("valid HPACK table size"),
        );
        let mut decoder = Decoder::new(
            straumr_http_core::h2::hpack::TableSize::new(256).expect("valid HPACK table size"),
        );
        let mut list = HeaderList::new(4096);
        let mut shown = Vec::new();
        // More than the tables hold, so that some of it is evicted and still
        // in their memory.
        for i in 0..9 {
            let mut block = Vec::new();
            let name = format!("x-{i}");
            let field = HeaderField::new(name.as_bytes(), mark.as_bytes());
            encoder.encode(&[field], &mut block).unwrap();
            decoder.decode(&block, &mut list).unwrap();
            assert_eq!(list.complete().unwrap().get(&name), Some(mark.as_bytes()));
            shown.extend(both(&encoder));
            shown.extend(both(&decoder));
            shown.extend(both(&list));
            shown.extend(both(&field));
        }
        // A name is shown only if it is one. Nothing has checked these.
        for name in [
            format!("a {mark}"),
            format!(": {mark}"),
            format!("{mark}\n"),
        ] {
            shown.extend(both(&HeaderField::new(name.as_bytes(), b"")));
        }
        shown
    });
}

#[test]
#[cfg(feature = "h2")]
fn frames_show_no_payload() {
    hidden("frames", |mark| {
        let bytes = mark.as_bytes();
        let stream = stream();
        let settings = [0xff, 0xff, bytes[0], bytes[1], bytes[2], bytes[3]];
        let settings = frame::Settings::from_payload(&settings).unwrap();
        let frames = [
            Frame::Data {
                stream,
                end_stream: false,
                data: bytes,
                padding: None,
            },
            Frame::Headers {
                stream,
                end_stream: false,
                end_headers: true,
                priority: None,
                fragment: bytes,
                padding: Some(1),
            },
            Frame::PushPromise {
                stream,
                end_headers: true,
                promised: StreamId::new(2).unwrap(),
                fragment: bytes,
                padding: None,
            },
            Frame::Ping {
                ack: false,
                payload: bytes[..8].try_into().unwrap(),
            },
            Frame::GoAway {
                last_stream: Some(stream),
                code: ErrorCode::NO_ERROR,
                debug: bytes,
            },
            Frame::Continuation {
                stream,
                end_headers: true,
                fragment: bytes,
            },
            Frame::PriorityUpdate {
                prioritized: stream,
                field: bytes,
            },
            Frame::Unknown {
                kind: FrameType::new(0xfa),
                flags: 0,
                stream: straumr_http_core::h2::frame::FlowTarget::Stream(stream),
                payload: bytes,
            },
        ];
        let mut shown = Vec::from(both(&settings.iter()));
        for frame in frames {
            let mut wire = Vec::new();
            frame::encode(&frame, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
            shown.extend(both(&frame));
            shown.extend(both(&frame::decode(&wire, frame::DEFAULT_MAX_FRAME_SIZE)));
        }
        shown
    });
}

/// What is left to see.
#[test]
fn structure_names_and_lengths_are_shown() {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(
        b"GET /cb?token=1 HTTP/1.1\r\nHost: a\r\nAUTHORIZATION: Bearer 1\r\nX-L: a=\"1,2\", b\r\nx-l:\r\n\r\n",
    );
    let ServerEvent::Request(head) = conn.poll().unwrap() else {
        panic!()
    };
    let shown = format!("{head:?}");
    let expected = r#"RequestHead { method: "GET", target: <11 bytes>, version: Http11, headers: [("Host", <1 bytes>), ("AUTHORIZATION", <8 bytes>), ("X-L", <10 bytes>), ("x-l", <0 bytes>)], framing: "#;
    assert!(shown.starts_with(expected), "{shown}");
    assert_eq!(
        format!("{:?}", head.header_all("x-l")),
        "[<10 bytes>, <0 bytes>]"
    );
    assert_eq!(
        format!("{:?}", head.header_list("x-l")),
        "[<7 bytes>, <1 bytes>]"
    );

    let request = Request::get("/q").header("host", "a").body(&b"abc"[..]);
    assert_eq!(
        format!("{request:?}"),
        r#"Request { method: GET, target: <2 bytes>, fields: [("host", <1 bytes>)], body: <3 bytes>, error: None }"#
    );
    assert_eq!(
        format!("{:?}", HeaderField::sensitive(b":path", b"/q")),
        "<5 bytes>: <2 bytes> (never indexed)"
    );
    assert_eq!(
        format!("{:?}", HeaderField::new(b"a\nb", b"/q")),
        "<3 bytes>: <2 bytes>"
    );
}

#[cfg(feature = "h2")]
#[test]
fn frame_lengths_are_shown() {
    let data = Event::Data {
        stream: stream(),
        data: b"abc",
        end_stream: true,
    };
    assert_eq!(
        format!("{data:?}"),
        "Data { stream: StreamId(1), data: <3 bytes>, end_stream: true }"
    );
    let ping = Frame::Ping {
        ack: true,
        payload: [7; 8],
    };
    assert_eq!(
        format!("{ping:?}"),
        "Ping { ack: true, payload: <8 bytes> }"
    );
}

#[test]
fn authority_and_its_parts_hide_the_host() {
    use straumr_http_core::grammar::{Authority, Origin, TunnelAuthority, WebAuthority};

    hidden("authority", |mark| {
        let authority = Authority::parse(mark).unwrap();
        let web = WebAuthority::parse(mark).unwrap();
        let owned = WebAuthority::parse_owned(mark.to_owned()).unwrap();
        let opened = format!("{mark}:443");
        let tunnel = TunnelAuthority::parse(&opened).unwrap();
        let endpoint = authority.endpoint();
        let origin = Origin {
            scheme: b"https",
            host: endpoint.host,
            port: endpoint.port(),
        };
        [
            both(&authority),
            both(&web),
            both(&owned),
            both(&tunnel),
            both(&endpoint),
            both(&endpoint.host),
            both(&origin),
        ]
        .concat()
    });
}

#[test]
fn debug_bounds_lists_and_tokens() {
    let name = "x".repeat(4096);
    let fields = vec![(name.as_str(), &b"secret"[..]); 4096];
    let head = ResponseHeadRef::new(FinalStatus::OK, &fields, OutgoingBody::Empty);
    #[cfg(feature = "h2")]
    let payload = [255, 255, 0xde, 0xad, 0xbe, 0xef].repeat(2000);
    #[cfg(feature = "h2")]
    let settings = frame::Settings::from_payload(&payload).unwrap();
    let shown = both(&head).into_iter();
    #[cfg(feature = "h2")]
    let shown = shown.chain(both(&settings));
    for text in shown
        .chain(both(&straumr_http_core::h1::UpgradeHeadScan::default()))
        .chain(both(&HeaderField::sensitive(b"private-name", b"value")))
    {
        assert!(text.len() < 1024);
        assert!(!text.contains("3735928559") && !text.contains("private-name"));
    }
}
