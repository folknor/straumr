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

/// What `forward` gives for a request with these fields behind its pseudo-fields.
fn onward(fields: &[HeaderField<'_>], end_stream: bool) -> Vec<(Vec<u8>, Vec<u8>, bool)> {
    let head = [
        HeaderField::new(b":method", b"POST"),
        HeaderField::new(b":scheme", b"https"),
        HeaderField::new(b":authority", b"example.com"),
        HeaderField::new(b":path", b"/"),
    ];
    let mut block = vec![];
    initial_encoder()
        .encode(&[&head[..], fields].concat(), &mut block)
        .unwrap();
    let mut wire = vec![];
    frame::encode(
        &Frame::Headers {
            stream: sid(1),
            end_stream,
            end_headers: true,
            priority: None,
            fragment: &block,
            padding: None,
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    let (mut next, mut proxy) = pair(Config::new());
    assert_eq!(proxy.feed(&wire), wire.len());
    let Ok(Some(Event::Request { request, .. })) = proxy.poll() else {
        panic!("no request")
    };
    let received = request.unwrap();
    let mut regular = Vec::new();
    let request = received.forward(&mut regular).unwrap();
    let after = if end_stream {
        AfterHeaders::End
    } else {
        AfterHeaders::More
    };
    next.send_request(&request, after).unwrap();
    let kept = request.fields.iter();
    kept.map(|f| (f.name.to_vec(), f.value.to_vec(), f.sensitive))
        .collect()
}

/// The credential for this proxy and what describes one hop stay here, as they do
/// on the way to HTTP/1.1.
#[test]
fn what_is_meant_for_this_hop_is_not_forwarded() {
    let fields = [
        HeaderField::new(b"host", b"example.com"),
        HeaderField::sensitive(b"proxy-authorization", b"Basic dTpw"),
        HeaderField::new(b"te", b"trailers"),
        HeaderField::new(b"trailer", b"x-sum"),
        HeaderField::sensitive(b"authorization", b"Bearer t"),
        HeaderField::new(b"content-length", b"2"),
    ];
    assert_eq!(
        onward(&fields, false),
        [
            (b"authorization".to_vec(), b"Bearer t".to_vec(), true),
            (b"content-length".to_vec(), b"2".to_vec(), false),
        ]
    );
}

/// No client may send a `100-continue` without content, so a proxy that got one
/// drops it and the request still goes on.
#[test]
fn a_continue_expectation_that_means_nothing_is_not_forwarded() {
    let expect = |value| HeaderField::new(b"expect", value);
    let values = |value, end| -> Vec<Vec<u8>> {
        let kept = onward(&[expect(value)], end);
        assert!(kept.iter().all(|(name, ..)| name == b"expect"));
        kept.into_iter().map(|(_, value, _)| value).collect()
    };
    assert_eq!(values(b"100-continue", false), [b"100-continue"]);
    assert!(values(b"100-Continue", true).is_empty());
    assert_eq!(
        values(b"a, 100-continue,b=\"x,y\"", true),
        [&b"a"[..], b"b=\"x,y\""]
    );
    assert_eq!(values(b"a, b", true), [b"a, b"]);
}

/// The request that arrives in `wire`, and its marks.
fn received(server: &mut ServerConn, wire: &[u8]) -> (crate::OwnedRequestHead, RequestMarks) {
    assert_eq!(server.feed(wire), wire.len());
    let Ok(Some(Event::Request { request, .. })) = server.poll() else {
        panic!("no request")
    };
    let received = request.unwrap();
    let fields = received.fields;
    let head = received.into_head();
    let marks = RequestMarks::received(fields);
    (head, marks)
}

/// Forwards a request that arrived as `wire`, and returns the marks it had
/// at the proxy and at the origin.
fn forward(wire: &[u8], proxy: &mut ServerConn) -> [RequestMarks; 2] {
    assert_eq!(proxy.feed(wire), wire.len());
    let Ok(Some(Event::Request { request, .. })) = proxy.poll() else {
        panic!("no request")
    };
    let request = request.unwrap();
    let marks = RequestMarks::received(request.fields);
    let mut regular = Vec::new();
    let request = request.forward(&mut regular).unwrap();
    let (mut onward, mut origin) = pair(Config::new());
    onward.send_request(&request, AfterHeaders::End).unwrap();
    [marks, received(&mut origin, onward.output()).1]
}

/// The next hop judges the host of a tunnel. Here it only has to have a port.
#[test]
fn a_connect_goes_on_as_it_came() {
    let connect = |authority: &[u8]| {
        let mut block = vec![];
        let head = [
            HeaderField::new(b":method", b"CONNECT"),
            HeaderField::new(b":authority", authority),
        ];
        initial_encoder().encode(&head, &mut block).unwrap();
        let mut wire = vec![];
        let frame = Frame::Headers {
            stream: sid(1),
            end_stream: false,
            end_headers: true,
            priority: None,
            fragment: &block,
            padding: None,
        };
        frame::encode(&frame, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
        wire
    };
    for authority in ["A.example:000443", "a..:443", "a%41:443", "[v1.a:b]:1"] {
        let (_, mut proxy) = pair(Config::new());
        let wire = connect(authority.as_bytes());
        assert_eq!(proxy.feed(&wire), wire.len());
        let Ok(Some(Event::Request { request, .. })) = proxy.poll() else {
            panic!("no request")
        };
        let request = request.unwrap();
        let mut regular = Vec::new();
        let forwarded = request.forward(&mut regular).unwrap();
        assert!(!format!("{forwarded:?}").contains(authority));
        let (mut onward, mut origin) = pair(Config::new());
        onward.send_request(&forwarded, AfterHeaders::More).unwrap();
        let (head, _) = received(&mut origin, onward.output());
        let view = head.view();
        assert_eq!(
            (view.method(), view.target()),
            (crate::Method::CONNECT, authority)
        );
        #[cfg(feature = "client")]
        assert_eq!(request.forward_http1().unwrap().target(), authority);
    }
    for authority in ["a", "a:", "a:0", "a:65536"] {
        let (_, mut proxy) = pair(Config::new());
        let wire = connect(authority.as_bytes());
        assert_eq!(proxy.feed(&wire), wire.len());
        let Ok(Some(Event::Rejected { reason, .. })) = proxy.poll() else {
            panic!("{authority} was taken")
        };
        let rule = Malformed::Http(crate::HttpRule::InvalidTarget);
        assert_eq!(reason, Rejection::Malformed(rule), "{authority}");
    }
}

/// The form of a received request is public, and another head can be put into it.
#[test]
fn the_head_of_another_request_opens_no_tunnel() {
    let (mut client, mut proxy) = pair(Config::new());
    client.send_request(&get("/a"), AfterHeaders::End).unwrap();
    assert_eq!(proxy.feed(client.output()), client.output().len());
    let Ok(Some(Event::Request { request, .. })) = proxy.poll() else {
        panic!("no request")
    };
    let request = request.unwrap();
    let fields = request.fields;
    let head = request.into_head();
    let form = crate::h2::conn::RequestForm::Connect { head };
    let request = crate::h2::conn::ReceivedRequest { form, fields };
    assert!(matches!(
        request.forward(&mut Vec::new()),
        Err(SendError::Control(Malformed::Authority))
    ));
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
            target: RequestTarget::connect(TunnelAuthority::parse("example.com:443").unwrap()),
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
                &[
                    HeaderField::new(b":method", b"GET"),
                    HeaderField::new(b":scheme", b"https"),
                    HeaderField::new(b":path", b"/"),
                ]
                .into_iter()
                .chain(authority.map(|mark| field(b":authority", mark)))
                .chain(host.map(|mark| field(b"host", mark)))
                .collect::<Vec<_>>(),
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
            origin.consume_output(wire.len()).unwrap();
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
            proxy.consume_output(wire.len()).unwrap();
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
