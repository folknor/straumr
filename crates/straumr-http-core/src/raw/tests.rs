use super::*;
use crate::{ServerConn, ServerEvent};

fn stored_head(input: &[u8]) -> crate::headers::IndexedHead {
    let mut conn = ServerConn::new();
    let _taken = conn.feed(input);
    let Ok(ServerEvent::Request(req)) = conn.poll() else {
        panic!("no request in {input:?}");
    };
    req.to_owned().block
}

fn reparse(bytes: &[u8], fields: &[FieldSpan]) -> OwnedRequestHead {
    let mut slots = vec![FieldSpan::default(); fields.len()];
    let Parsed::Complete { head, len } =
        parse_request_head(bytes, &Limits::ceilings(), &mut slots).unwrap()
    else {
        panic!()
    };
    assert_eq!(len, bytes.len());
    assert_eq!(head.view().raw().fields(), fields);
    head.view().to_owned()
}

#[test]
fn changed_length_is_interpreted_from_the_bytes() {
    let crate::headers::IndexedHead { mut bytes, fields } =
        stored_head(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n");
    std::sync::Arc::make_mut(&mut bytes)[fields[1].value.start as usize] = b'7';
    assert_eq!(reparse(&bytes, &fields).view().content_length(), Some(7));
}

#[test]
fn test_span_get_and_len_never_panic() {
    let head = b"abc";
    assert_eq!(Span { start: 0, end: 3 }.get(head), Some(&b"abc"[..]));
    assert_eq!(Span { start: 2, end: 9 }.get(head), None);
    assert_eq!(Span { start: 3, end: 1 }.get(head), None);
    assert_eq!(Span { start: 3, end: 1 }.len(), 0);
    assert_eq!(
        Span {
            start: u32::MAX,
            end: u32::MAX
        }
        .get(head),
        None
    );
    assert!(Span { start: 1, end: 1 }.is_empty());
}

#[test]
fn test_raw_head_spans_point_at_the_parts() {
    let crate::headers::IndexedHead { bytes, fields } =
        stored_head(b"\r\nPUT /f?q HTTP/1.0\r\nX:  v \r\nHost: h\r\n\r\nbody");
    assert_eq!(
        bytes.as_slice(),
        b"PUT /f?q HTTP/1.0\r\nX:  v \r\nHost: h\r\n\r\n"
    );
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].value.of(&bytes), b"v");
    let mut conn = ServerConn::new();
    let _taken = conn.feed(&bytes);
    let Ok(ServerEvent::Request(req)) = conn.poll() else {
        panic!()
    };
    let raw = req.raw();
    assert_eq!(raw.bytes(), &bytes[..]);
    assert_eq!(raw.start_line().of(raw.bytes()), b"PUT /f?q HTTP/1.0");
    assert_eq!(raw.version().of(raw.bytes()), b"HTTP/1.0");
    assert!(!format!("{raw:?}").contains("PUT"));
}

#[test]
fn test_owned_head_view_equals_original() {
    let input = b"GET http://a.test/p?q=1 HTTP/1.1\r\nHost: b\r\nCookie: s=1\r\nVia: 1.1 x\r\nVia: 1.1 y\r\n\r\n";
    let mut conn = ServerConn::new();
    let _taken = conn.feed(input);
    let Ok(ServerEvent::Request(req)) = conn.poll() else {
        panic!()
    };
    let owned = req.to_owned();
    let view = owned.http1().unwrap();
    assert_eq!(view.method_str(), req.method_str());
    assert_eq!(view.target(), req.target());
    assert_eq!(view.target_form(), req.target_form());
    assert_eq!(view.path(), req.path());
    assert_eq!(view.query(), req.query());
    assert_eq!(view.host(), req.host());
    assert_eq!(view.version(), req.version());
    assert_eq!(view.framing(), req.framing());
    assert_eq!(view.persistence(), req.persistence());
    assert!(view.headers().eq(req.headers()));
    assert!(view.header_all("via").eq(req.header_all("via")));
    assert_eq!(format!("{owned:?}"), format!("{req:?}"));
    let crate::headers::IndexedHead {
        bytes: b,
        fields: f,
    } = stored_head(input);
    let rebuilt = reparse(&b, &f);
    assert_eq!(rebuilt, owned);
}

/// Vectors that held a longer head with more fields give the shorter one, and nothing of
/// what was in them.
#[test]
fn a_head_is_rebuilt_from_reused_vectors() {
    let long = b"POST /long?q HTTP/1.1\r\nHost: other\r\nCookie: s=1\r\nContent-Length: 0\r\n\r\n";
    let short = b"GET / HTTP/1.0\r\nHost: a\r\n\r\n";
    let crate::headers::IndexedHead { bytes, fields } = stored_head(long);
    let mut conn = ServerConn::new();
    assert_eq!(conn.feed(short), short.len());
    let Ok(ServerEvent::Request(req)) = conn.poll() else {
        panic!()
    };
    let rebuilt = req.copy_into(HeadStorage(Some(crate::headers::IndexedHead {
        bytes,
        fields,
    })));
    assert_eq!(rebuilt, req.to_owned());
    assert_eq!(rebuilt.http1().unwrap().raw().bytes(), short);
    assert_eq!(rebuilt.view().headers().count(), 1);
}

#[test]
fn connect_with_a_star_in_the_host_is_authority_form() {
    let crate::headers::IndexedHead { bytes, fields } =
        stored_head(b"CONNECT *example:443 HTTP/1.1\r\nHost: proxy\r\n\r\n");
    let owned = reparse(&bytes, &fields);
    assert_eq!(owned.view().target_form(), crate::TargetForm::Authority);
    assert_eq!(owned.view().host(), Some("*example:443"));
}

fn build(target: &str, fields: &[(&str, &[u8])]) -> Result<OwnedRequestHead, HttpRule> {
    let method = crate::Method::POST;
    OwnedRequestHead::build(&method, target, fields.iter().copied(), &Limits::new())
}

#[test]
fn a_built_head_is_the_one_the_wire_gives() {
    let fields: [(&str, &[u8]); 5] = [
        ("Host", b"a:80"),
        ("Connection", b"upgrade"),
        ("Upgrade", b"websocket"),
        ("X-Obs", b"\xff \tx"),
        ("Content-Length", b"3"),
    ];
    let wire = b"POST http://b/p?q HTTP/1.1\r\nHost: a:80\r\nConnection: upgrade\r\nUpgrade: websocket\r\nX-Obs: \xff \tx\r\nContent-Length: 3\r\n\r\n";
    let crate::headers::IndexedHead {
        bytes,
        fields: spans,
    } = stored_head(wire);
    let built = build("http://b/p?q", &fields).unwrap();
    assert_eq!(built, reparse(&bytes, &spans));
    assert_eq!(built.view().header("x-obs"), Some(&b"\xff \tx"[..]));
}

/// A part is the value itself. Whoever has one with whitespace around it
/// compares something else than what is sent on.
#[test]
fn a_built_head_takes_no_whitespace_around_a_value() {
    for value in [&b" v"[..], b"v ", b"\tv", b"v\t", b" ", b"\t"] {
        let built = build("/", &[("host", b"a"), ("v", value)]);
        assert_eq!(built, Err(HttpRule::InvalidHeaderValue), "{value:?}");
    }
    let empty = build("/", &[("host", b"a"), ("v", b"")]).unwrap();
    assert_eq!(empty.view().header("v"), Some(&b""[..]));
}

/// It is the head that the wire would have given with the other path.
#[test]
fn a_path_is_replaced_and_nothing_else() {
    let head = |method: &str, target: &str, version: &str| {
        let fields = "X-A: 1\r\nHost:  h:80 \r\nX-Empty:\r\nCookie: s=1\r\n\r\n";
        let wire = format!("{method} {target} HTTP/{version}\r\n{fields}");
        let crate::headers::IndexedHead { bytes, fields } = stored_head(wire.as_bytes());
        reparse(&bytes, &fields)
    };
    for version in ["1.0", "1.1"] {
        for (before, path, after) in [
            ("/a/", "/a", "/a"),
            ("/a/?q=/?", "/longer/path", "/longer/path?q=/?"),
            ("/", "//b", "//b"),
            ("/a", "/a", "/a"),
            ("http://x/a/?q", "/a", "http://x/a?q"),
            // There is no path in these.
            ("http://x?q", "/a", "http://x/a?q"),
            ("http://x", "/a", "http://x/a"),
            ("http://x?q", "/", "http://x?q"),
        ] {
            let mut changed = head("GET", before, version);
            changed.set_path(path).unwrap();
            assert_eq!(changed, head("GET", after, version), "{before}");
            assert_eq!(changed.view().path(), path);
        }
        for (method, target, path) in [
            ("GET", "/a", ""),
            ("GET", "/a", "b"),
            ("GET", "/a", "/b?c"),
            ("GET", "/a", "/b c"),
            ("GET", "/a", "/b\r\nx: y"),
            ("GET", "/a", "/b#c"),
            ("GET", "/a", "http://x/"),
            ("GET", "/a", "/\u{e5}"),
            ("OPTIONS", "*", "/"),
            ("CONNECT", "x:1", "/"),
        ] {
            let mut kept = head(method, target, version);
            assert_eq!(kept.set_path(path), Err(UsageError::InvalidTarget));
            assert_eq!(kept, head(method, target, version));
        }
    }
}

fn received(wire: &str) -> OwnedRequestHead {
    let crate::headers::IndexedHead { bytes, fields } = stored_head(wire.as_bytes());
    reparse(&bytes, &fields)
}

/// It is the head that the wire would have given with the other fields, and the
/// lines that stay are the same to the byte.
#[test]
fn fields_are_replaced_and_nothing_else() {
    type Changes = &'static [(&'static str, Option<&'static [u8]>)];
    let cases: [(&str, Changes, &str); 11] = [
        (
            "X:1\r\nx:  2 \r\nY:\t3\t\r\n",
            &[("x", None)],
            "Y:\t3\t\r\n",
        ),
        (
            "Y: 1\r\nX: 2\r\n",
            &[("X", None), ("absent", None)],
            "Y: 1\r\n",
        ),
        ("X: 1\r\n", &[("X", None)], ""),
        ("", &[("x", Some(b"\xc3\xa6"))], "x: \u{e6}\r\n"),
        // Taken away first, in whatever order they are named.
        (
            "a:1\r\nB: 2\r\nA: 3\r\nc:4\r\n",
            &[
                ("A", Some(b"5")),
                ("b", Some(b"")),
                ("a", None),
                ("a", Some(b"6")),
            ],
            "c:4\r\nA: 5\r\nb: \r\na: 6\r\n",
        ),
        // The host is found wherever it is by then.
        (
            "X: 1\r\nHost:  h:80 \r\n",
            &[("x", None)],
            "Host:  h:80 \r\n",
        ),
        (
            "Host: a\r\nX: 1\r\n",
            &[("host", Some(b"b"))],
            "X: 1\r\nhost: b\r\n",
        ),
        // What is said of the body and the connection goes by the fields.
        (
            "Host: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n",
            &[("content-length", None)],
            "Host: a\r\nExpect: 100-continue\r\n",
        ),
        (
            "Host: a\r\nContent-Length: 3\r\n",
            &[("content-length", Some(b"70000"))],
            "Host: a\r\ncontent-length: 70000\r\n",
        ),
        (
            "Host: a\r\nConnection: close, upgrade\r\nUpgrade: x\r\n",
            &[("connection", Some(b"upgrade"))],
            "Host: a\r\nUpgrade: x\r\nconnection: upgrade\r\n",
        ),
        (
            "Host: a\r\nConnection: keep-alive\r\nUpgrade: x\r\n",
            &[("connection", None), ("upgrade", None)],
            "Host: a\r\n",
        ),
    ];
    for start in [
        "POST /a?b HTTP/1.0",
        "POST http://x/a HTTP/1.1",
        "GET / HTTP/1.1",
    ] {
        for (before, changes, after) in cases {
            // Only HTTP/1.0 goes without one.
            let host = if start.ends_with("1.1") && !before.contains("Host") {
                "Host: z\r\n"
            } else {
                ""
            };
            let head = |fields: &str| received(&format!("{start}\r\n{host}{fields}\r\n"));
            let mut changed = head(before);
            changed.set_headers(changes).unwrap();
            assert_eq!(changed, head(after), "{start} {before:?}");
            assert_eq!(changed.block.bytes.capacity(), changed.block.bytes.len());
        }
    }
}

#[test]
fn fields_that_no_head_can_have_change_nothing() {
    let chunked = Some(&b"chunked"[..]);
    let refused = UsageError::InvalidRequest;
    type Changes<'a> = &'a [(&'a str, Option<&'a [u8]>)];
    let cases: [(&str, Changes<'_>, UsageError); 11] = [
        (
            "1.1",
            &[("x", None), ("host", None)],
            refused(HttpRule::MissingHost),
        ),
        (
            "1.1",
            &[("host", Some(b"a")), ("Host", Some(b"a"))],
            refused(HttpRule::InvalidHost),
        ),
        (
            "1.1",
            &[("host", Some(b"a b"))],
            refused(HttpRule::InvalidHost),
        ),
        (
            "1.1",
            &[("x", None), ("transfer-encoding", chunked)],
            refused(HttpRule::ConflictingFraming),
        ),
        // The whole of it is refused, and the length is still there.
        (
            "1.0",
            &[("content-length", None), ("transfer-encoding", chunked)],
            refused(HttpRule::TransferEncodingInHttp10),
        ),
        (
            "1.1",
            &[("x", Some(b"1\r\ny: 2"))],
            crate::FieldRule::BareCr.at(crate::FieldSection::Request.field(0)),
        ),
        (
            "1.1",
            &[("x", Some(b" 1"))],
            crate::FieldRule::InvalidHeaderValue.at(crate::FieldSection::Request.field(0)),
        ),
        (
            "1.1",
            &[("x", Some(b"1\n"))],
            crate::FieldRule::InvalidHeaderValue.at(crate::FieldSection::Request.field(0)),
        ),
        (
            "1.1",
            &[("x: 1\r\ny", Some(b"2"))],
            crate::FieldRule::InvalidHeaderName.at(crate::FieldSection::Request.field(0)),
        ),
        // Also where there is nothing to take away.
        (
            "1.1",
            &[("absent", None), ("", None)],
            crate::FieldRule::InvalidHeaderName.at(crate::FieldSection::Request.field(1)),
        ),
        (
            "1.1",
            &[("a b", None)],
            crate::FieldRule::InvalidHeaderName.at(crate::FieldSection::Request.field(0)),
        ),
    ];
    for (version, changes, error) in cases {
        let head = received(&format!(
            "POST / HTTP/{version}\r\nHost: h\r\nX:  1\r\nContent-Length: 3\r\n\r\n"
        ));
        let mut kept = head.clone();
        assert_eq!(kept.set_headers(changes), Err(error), "{changes:?}");
        assert_eq!(kept, head);
    }
    let mut connect = received("CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n");
    let body = connect.set_headers(&[("content-length", Some(b"1"))]);
    assert_eq!(body, Err(refused(HttpRule::ConnectBody)));
}

/// The ceilings hold for both, so that no change is refused for an earlier one.
#[test]
fn a_changed_head_stays_within_the_ceilings() {
    let ceilings = Limits::ceilings();
    let over = |error| Err(UsageError::InvalidRequest(error));
    let mut head = received("GET / HTTP/1.0\r\n\r\n");

    let rest = "GET / HTTP/1.0\r\n".len();
    let path = format!("/{}", "p".repeat(ceilings.max_start_line() - rest));
    assert_eq!(
        head.set_path(&format!("{path}p")),
        over(ceilings.over_start_line().into())
    );
    head.set_path(&path).unwrap();
    head.set_headers(&[("x", Some(b"1"))]).unwrap();
    head.set_headers(&[("x", None)]).unwrap();
    assert_eq!(head.view().path(), path);
    head.set_path("/").unwrap();

    let value = vec![b'v'; ceilings.max_header_bytes() - "x: \r\n\r\n".len()];
    head.set_headers(&[("x", Some(&value))]).unwrap();
    let all = head.clone();
    let more = head.set_headers(&[("y", Some(b""))]);
    assert_eq!(more, over(ceilings.over_header_bytes().into()));
    assert_eq!(head, all);

    let mut many = vec![("X", Some(&b""[..])); ceilings.max_headers()];
    head.set_headers(&many).unwrap();
    assert_eq!(head.view().headers().len(), many.len());
    many.push(("x", None));
    many.push(("X", Some(b"")));
    assert_eq!(
        head.set_headers(&many),
        over(ceilings.over_headers().into())
    );
}

/// For each byte, wherever it is: a part stays within its place, or the
/// head is refused.
#[test]
fn no_part_of_a_built_head_can_become_another() {
    for b in 0..=u8::MAX {
        let value = [b'x', b, b'y'];
        match build("/", &[("host", b"a"), ("v", &value)]) {
            Ok(head) => {
                assert_eq!(head.view().header("v"), Some(&value[..]));
                assert_eq!(head.view().headers().len(), 2);
            }
            Err(_) => assert!(b < 0x20 || b == 0x7f, "{b}"),
        }
        let text = format!("x{}y", char::from(b));
        if let Ok(head) = build("/", &[("host", b"a"), (&text, b"v")]) {
            assert!(crate::grammar::is_tchar(b));
            assert_eq!(head.view().header(&text), Some(&b"v"[..]));
        }
        let target = format!("/{text}");
        if let Ok(head) = build(&target, &[("host", b"a")]) {
            assert_eq!(head.view().target(), target);
            assert_eq!(head.view().headers().len(), 1);
        }
    }
    for target in [
        "/a HTTP/1.1\r\nx: y\r\n\r\n",
        "/a HTTP/1.1\r\nx: y",
        "a",
        "",
    ] {
        assert_eq!(
            build(target, &[("host", b"a")]),
            Err(HttpRule::InvalidTarget)
        );
    }
    for value in [&b"\r\n"[..], b"1\r\nx: 2", b"1\r\n\r\n", b"\n"] {
        assert!(build("/", &[("host", b"a"), ("v", value)]).is_err());
    }
    assert_eq!(
        build("/", &[("host", b"a"), ("", b"")]),
        Err(HttpRule::InvalidHeaderName)
    );
}

#[test]
fn a_built_head_is_refused_for_what_the_parser_refuses() {
    let length = ("content-length", &b"1"[..]);
    let host = ("host", &b"a"[..]);
    for (fields, error) in [
        (&[][..], HttpRule::MissingHost),
        (&[host, host], HttpRule::InvalidHost),
        (&[("host", b"a b")], HttpRule::InvalidHost),
        (&[host, length, length], HttpRule::DuplicateContentLength),
        (
            &[host, length, ("transfer-encoding", b"chunked")],
            HttpRule::ConflictingFraming,
        ),
    ] {
        assert_eq!(build("/", fields), Err(error));
    }
}

/// The limits are those of the parser to the byte, and it names the one.
#[test]
fn a_built_head_has_the_budgets_of_the_parser() {
    let limits = Limits::new()
        .try_with_max_start_line(24)
        .and_then(|l| l.try_with_max_header_bytes(40))
        .and_then(|l| l.try_with_max_field_line(20))
        .and_then(|l| l.try_with_max_headers(3));
    let limits = limits.unwrap();
    let method = crate::Method::GET;
    for path in 0..12 {
        for value in 0..40 {
            for more in 0..5 {
                let target = format!("/{}", "p".repeat(path));
                let text = "v".repeat(value);
                let mut fields = vec![("host", &b"a"[..]), ("x", text.as_bytes())];
                fields.resize(2 + more, ("y", b""));
                let mut wire = format!("GET {target} HTTP/1.1\r\n").into_bytes();
                for (name, value) in &fields {
                    crate::wire::write_field(&mut wire, name, value);
                }
                wire.extend_from_slice(b"\r\n");
                for total in [30, 45, 64] {
                    let limits = limits.try_with_max_head_bytes(total).unwrap();
                    let mut slots = [FieldSpan::default(); 8];
                    let parsed = match parse_request_head(&wire, &limits, &mut slots) {
                        Ok(Parsed::Complete { head, .. }) => Ok(head.view().to_owned()),
                        Ok(Parsed::Partial) => panic!("a whole head"),
                        Err(ParseError::Peer(error)) => Err(error),
                        Err(error) => panic!("a slot for each field: {error}"),
                    };
                    let fields = fields.iter().copied();
                    let built = OwnedRequestHead::build(&method, &target, fields, &limits);
                    assert_eq!(built, parsed, "{path} {value} {more} {total}");
                }
            }
        }
    }
    // It takes no more fields than it has room for.
    let many = Limits::new()
        .try_with_max_headers(crate::tuning::MAX_FIELDS)
        .unwrap();
    for limits in [limits, many] {
        let mut left = limits.max_head_bytes() - b"GET / HTTP/1.1\r\n".len();
        let mut over = false;
        let endless = std::iter::from_fn(|| {
            assert!(!over, "there is no room for it");
            let line = b"x: 1\r\n".len();
            over = left < line;
            left = left.saturating_sub(line);
            Some(("x", &b"1"[..]))
        });
        let head = OwnedRequestHead::build(&method, "/", endless, &limits);
        assert!(matches!(head, Err(HttpRule::OverLimit(_))), "{head:?}");
    }
}

#[test]
fn test_stateless_request_parse_complete_partial_and_errors() {
    let mut fields = [FieldSpan::default(); 4];
    let input = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET";
    let Ok(Parsed::Complete { head, len }) = parse_request_head(input, &Limits::new(), &mut fields)
    else {
        panic!()
    };
    assert_eq!(len, input.len() - 3);
    assert_eq!(head.view().host(), Some("a"));
    for cut in 0..len {
        let mut fields = [FieldSpan::default(); 4];
        assert!(matches!(
            parse_request_head(&input[..cut], &Limits::new(), &mut fields),
            Ok(Parsed::Partial)
        ));
    }
    let mut fields = [FieldSpan::default(); 4];
    assert_eq!(
        parse_request_head(b"GET / HTTP/1.1\r\n\r\n", &Limits::new(), &mut fields).err(),
        Some(ParseError::Peer(HttpRule::MissingHost))
    );
    assert_eq!(
        parse_request_head(
            b"GET / HTTP/1.1\nHost: a\r\n\r\n",
            &Limits::new(),
            &mut fields
        )
        .err(),
        Some(ParseError::Peer(HttpRule::BareLf))
    );
    // More fields than the caller's array holds is no fault of the peer, and
    // more than the limit allows is one, however short the array.
    let mut one = [FieldSpan::default(); 1];
    assert_eq!(
        parse_request_head(
            b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n",
            &Limits::new(),
            &mut one
        )
        .err(),
        Some(ParseError::FewSlots)
    );
    let limits = Limits::new().try_with_max_headers(1).unwrap();
    let input = b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
    assert_eq!(
        parse_request_head(input, &limits, &mut one).err(),
        Some(ParseError::Peer(limits.over_headers().into()))
    );
    // Empty lines are taken with the head, use up its budget, and are
    // not in it. Which budget a head breaks first does not change.
    let input = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let over = |whole| {
        let limits = Limits::new().try_with_max_head_bytes(whole).unwrap();
        Some(ParseError::Peer(limits.over_head().into()))
    };
    for (whole, slots, error) in [
        (26, 0, over(26)),
        (27, 0, Some(ParseError::FewSlots)),
        (27, 1, over(27)),
        (28, 0, Some(ParseError::FewSlots)),
        (28, 1, over(28)),
        (29, 1, None),
    ] {
        let limits = Limits::new().try_with_max_head_bytes(whole).unwrap();
        match parse_request_head(input, &limits, &mut one[..slots]) {
            Ok(Parsed::Complete { head, len }) => {
                assert_eq!((len, error), (input.len(), None));
                let raw = head.view().raw();
                assert_eq!(raw.bytes(), &input[2..]);
                assert_eq!(raw.fields()[0].name, Span { start: 16, end: 20 });
                assert_eq!(raw.fields()[0].value, Span { start: 22, end: 23 });
            }
            Ok(other) => panic!("{whole} {slots}: {other:?}"),
            Err(e) => assert_eq!(Some(e), error, "{whole} {slots}"),
        }
    }
    let mut none: [FieldSpan; 0] = [];
    assert!(matches!(
        parse_request_head(b"GET / HTTP/1.0\r\n\r\n", &Limits::new(), &mut none),
        Ok(Parsed::Complete { .. })
    ));
}
