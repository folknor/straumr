use super::*;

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
    client.send_request(&sent, AfterHeaders::End).unwrap();
    assert_eq!(proxy.feed(client.output()), client.output().len());
    let Ok(Some(Event::Request { request, .. })) = proxy.poll() else {
        panic!("no request")
    };
    let received = request.unwrap();
    let mut regular = Vec::new();
    let forwarded = received.forward(&mut regular).unwrap();
    assert_eq!(forwarded.fields, private);
    onward.send_request(&forwarded, AfterHeaders::End).unwrap();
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
    let received = request.unwrap();
    let fields = received.fields;
    let head = received.into_projection();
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
        target: if connect {
            RequestTarget::connect(view.authority().unwrap()).unwrap()
        } else {
            RequestTarget::origin(
                view.method(),
                Scheme::Https,
                view.authority().unwrap(),
                crate::OriginForm::parse(view.target()).unwrap(),
            )
            .unwrap()
        },
        marks,
        ..get("/")
    };
    onward.send_request(&request, AfterHeaders::End).unwrap();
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
                marks,
                ..with_method(crate::Method::from_bytes(method.as_bytes()).unwrap(), path)
            };
            client.send_request(&sent, AfterHeaders::End).unwrap();
            assert_eq!(forward(client.output(), &mut proxy), [marks; 2]);
        }
        // A `CONNECT` has only two of them, and a mark adds no field.
        let (mut client, mut proxy) = pair(Config::new());
        let connect = RequestParts {
            target: crate::h2::conn::RequestTarget::connect(
                crate::Authority::parse("example.com:443").unwrap(),
            )
            .unwrap(),
            marks,
            ..get("/")
        };
        client.send_request(&connect, AfterHeaders::End).unwrap();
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
        initial_encoder()
            .encode(
                [
                    HeaderField::new(b":method", b"GET"),
                    HeaderField::new(b":scheme", b"https"),
                    HeaderField::new(b":path", b"/"),
                ]
                .into_iter()
                .chain(authority.map(|mark| field(b":authority", mark)))
                .chain(host.map(|mark| field(b"host", mark))),
                &mut block,
            )
            .unwrap();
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
            frame::DEFAULT_MAX_FRAME_SIZE,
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
        let stream = near.send_request(&get("/"), AfterHeaders::End).unwrap();
        onward.send_request(&get("/"), AfterHeaders::End).unwrap();
        pump(&mut near, &mut proxy);
        pump(&mut onward, &mut origin);
        for status in [crate::status::EARLY_HINTS, crate::status::OK] {
            let head = StatusField { status, sensitive };
            let end = !status.is_informational();
            let _plan = origin
                .send_headers(
                    stream,
                    head,
                    &[],
                    if end {
                        AfterHeaders::End
                    } else {
                        AfterHeaders::More
                    },
                )
                .unwrap();
            let wire = origin.output().to_vec();
            origin.consume_output(wire.len());
            assert_eq!(onward.feed(&wire), wire.len());
            let got = match onward.poll() {
                Ok(Some(Event::Informational { status, .. })) if !end => status,
                Ok(Some(Event::Response { status, .. })) if end => status,
                other => panic!("{other:?}"),
            };
            assert_eq!(got, head);
            let _plan = proxy
                .send_headers(
                    stream,
                    got,
                    &[],
                    if end {
                        AfterHeaders::End
                    } else {
                        AfterHeaders::More
                    },
                )
                .unwrap();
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
