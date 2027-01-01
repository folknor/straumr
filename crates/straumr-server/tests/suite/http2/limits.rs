use super::*;

/// One request as either version of HTTP sends it. What frames a body of
/// unknown length in HTTP/1.1 goes into the head there.
struct Ask {
    method: Method,
    path: String,
    fields: Vec<(&'static str, String)>,
    /// One cookie in each, which HTTP/2 sends apart (RFC 9113 section 8.2.3).
    crumbs: Vec<&'static str>,
    /// There is a body of undeclared length, and these are behind it.
    trailers: Option<Vec<(&'static str, &'static str)>>,
}
impl Ask {
    fn get(path: String, fields: Vec<(&'static str, String)>) -> Self {
        Self {
            method: Method::GET,
            path,
            fields,
            crumbs: Vec::new(),
            trailers: None,
        }
    }
    /// The request line and the field lines, each with its end.
    fn lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("{} {} HTTP/1.1\r\n", self.method, self.path),
            "host: localhost\r\n".to_owned(),
        ];
        let fields = self.fields.iter();
        lines.extend(fields.map(|(name, value)| format!("{name}: {value}\r\n")));
        if !self.crumbs.is_empty() {
            lines.push(format!("cookie: {}\r\n", self.crumbs.join("; ")));
        }
        if self.trailers.is_some() {
            lines.push("transfer-encoding: chunked\r\n".to_owned());
        }
        lines
    }
    fn over_http1(&self, server: &Served) -> u16 {
        let mut io = server.stream(&[b"http/1.1"]);
        let mut wire = self.lines().concat() + "\r\n";
        if let Some(trailers) = &self.trailers {
            wire += "1\r\nx\r\n0\r\n";
            for (name, value) in trailers {
                wire += &format!("{name}: {value}\r\n");
            }
            wire += "\r\n";
        }
        // It can be refused before all of it is out.
        let _sent = io.write_all(wire.as_bytes());
        let mut answer = [0; 12];
        io.read_exact(&mut answer).unwrap();
        std::str::from_utf8(&answer[9..]).unwrap().parse().unwrap()
    }
    /// Zero is a stream that was reset.
    fn over_http2(&self, client: &mut Client) -> u16 {
        let fields = self.fields.iter().map(|(name, value)| (*name, &value[..]));
        let crumbs = self.crumbs.iter().map(|crumb| ("cookie", *crumb));
        let fields: Vec<_> = fields.chain(crumbs).collect();
        let method = self.method.clone();
        let stream = client.ask(method, &self.path, &fields, self.trailers.is_none());
        if let Some(trailers) = &self.trailers {
            client.send(stream, b"x", false);
            let trailers = trailers
                .iter()
                .map(|(name, value)| HeaderField::new(name.as_bytes(), value.as_bytes()));
            let trailers: Vec<_> = trailers.collect();
            // The server may have refused the head by then.
            let _sent = client.conn.send_trailers(stream, &trailers);
            client.flush().unwrap();
        }
        client.wait(stream).status
    }
}

/// The client chooses the version, so it must not choose the limits with it.
#[test]
fn both_versions_hold_a_request_to_the_same_limits() {
    use straumr_http_core::Limits;
    let usual = || Ask {
        crumbs: vec!["a=1", "b=2", "c=3"],
        ..Ask::get(
            format!("/?q={}", "x".repeat(40)),
            vec![("one", "1".to_owned()), ("long", "y".repeat(90))],
        )
    };
    let upload = |trailers| Ask {
        method: Method::POST,
        path: "/collect".to_owned(),
        trailers: Some(trailers),
        ..usual()
    };
    let many = |n| Ask::get("/".to_owned(), vec![("a", "1".to_owned()); n]);
    let mut cases = Vec::new();
    for ask in [usual, || Ask {
        method: Method::POST,
        path: "/collect".to_owned(),
        trailers: Some(Vec::new()),
        crumbs: vec!["a=1", "b=2", "c=3"],
        fields: vec![("one", "1".to_owned()), ("long", "y".repeat(90))],
    }] {
        let lines = ask().lines();
        let line = lines[0].len();
        let section = lines[1..].concat().len() + 2;
        let longest = lines[1..].iter().map(String::len).max().unwrap();
        type Set = fn(Limits, usize) -> Limits;
        let exact: [(Set, usize, u16); 5] = [
            (
                |l, n| {
                    l.try_with_max_start_line(straumr_http_core::ByteCount(n))
                        .unwrap()
                },
                line,
                414,
            ),
            (
                |l, n| {
                    l.try_with_max_header_bytes(straumr_http_core::ByteCount(n))
                        .unwrap()
                },
                section,
                431,
            ),
            (
                |l, n| {
                    l.try_with_max_headers(straumr_http_core::FieldCount(n))
                        .unwrap()
                },
                lines.len() - 1,
                431,
            ),
            (
                |l, n| {
                    l.try_with_max_field_line(straumr_http_core::ByteCount(n))
                        .unwrap()
                },
                longest,
                431,
            ),
            (
                |l, n| {
                    l.try_with_max_head_bytes(straumr_http_core::ByteCount(n))
                        .unwrap()
                },
                line + section,
                431,
            ),
        ];
        for (set, n, refusal) in exact {
            cases.push((set(Limits::new(), n), ask(), 200));
            cases.push((set(Limits::new(), n - 1), ask(), refusal));
        }
    }
    let default = Limits::new();
    let wide = "w".repeat(7900);
    cases.extend([
        (default, many(99), 200),
        (default, many(100), 431),
        (
            default,
            Ask::get("/".to_owned(), vec![("a", "y".repeat(9000))]),
            431,
        ),
        // All that the defaults allow, at once.
        (
            default,
            Ask::get(
                format!("/?{wide}"),
                vec![("a", wide.clone()), ("b", wide.clone())],
            ),
            200,
        ),
        (
            default,
            Ask::get(format!("/?{}", "q".repeat(9000)), vec![]),
            414,
        ),
        (
            default,
            Ask::get(format!("/?{}", "q".repeat(40_000)), vec![]),
            414,
        ),
        (
            default,
            Ask::get(
                format!("/?{}", "q".repeat(9000)),
                vec![("a", "y".repeat(40_000))],
            ),
            414,
        ),
        (
            default,
            Ask::get("/".to_owned(), vec![("a", "y".repeat(40_000))]),
            431,
        ),
        (
            default
                .try_with_max_trailer_fields(straumr_http_core::FieldCount(1))
                .unwrap(),
            upload(vec![("a", "1")]),
            200,
        ),
    ]);
    // Behind a body there is no answer of the server's own in HTTP/2.
    let trailers = [
        default
            .try_with_max_trailer_fields(straumr_http_core::FieldCount(1))
            .unwrap(),
        default
            .try_with_max_trailer_bytes(straumr_http_core::ByteCount(13))
            .unwrap(),
    ];
    everywhere(|at| {
        for (limits, ask, want) in &cases {
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.limits = limits.with_max_body(BodyLimit(1 << 24));
            });
            let mut client = server.client();
            let got = (ask.over_http1(&server), ask.over_http2(&mut client));
            assert_eq!(got, (*want, *want), "{limits:?} {}", ask.lines()[0].len());
            drop(client);
            server.finish();
        }
        for limits in trailers {
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.limits = limits;
            });
            let ask = upload(vec![("a", "1"), ("b", "2")]);
            let mut client = server.client();
            let got = (ask.over_http1(&server), ask.over_http2(&mut client));
            assert!(got.0 != 200 && got.1 != 200, "{limits:?} {got:?}");
            drop(client);
            server.finish();
        }
    });
}

/// The refusals of a head are the same answers in both versions, with what the app
/// puts on every answer, and the connection goes on in HTTP/2.
#[test]
fn both_versions_refuse_a_head_with_the_same_answer() {
    const WALL: straumr_base::time::UnixSecond = straumr_base::time::UnixSecond::new(784_111_777);
    const LIST: &str = "field section exceeds the configured limit";
    let big = |n| vec![("x-big", "y".repeat(n))];
    let heads = [
        (
            (431, "a field line exceeds the configured limit"),
            big(9000),
            "/".to_owned(),
        ),
        // Over the list limit of HTTP/2, which keeps nothing of the line.
        ((431, LIST), big(40_000), "/".to_owned()),
        (
            (414, "start line exceeds the configured limit"),
            vec![],
            format!("/?{}", "q".repeat(9000)),
        ),
        (
            (413, "body exceeds the configured limit"),
            vec![("content-length", "1001".to_owned())],
            "/".to_owned(),
        ),
    ];
    everywhere(|at| {
        for permissive in [false, true] {
            for errors in [HeadErrors::Detailed, HeadErrors::Empty] {
                let mut app = app();
                if permissive {
                    app.permissive_cors();
                }
                let server = start_with(at, app, |setup| {
                    let exchange = &mut setup.config.exchange;
                    exchange.head_errors = errors;
                    exchange.limits = exchange.limits.with_max_body(BodyLimit(1000));
                    setup.config.transport.clocks.wall =
                        straumr_base::Shared::new(HandClock::dated(WALL));
                });
                let mut client = server.client();
                let mut refused = 0;
                for ((status, message), fields, path) in &heads {
                    let status = *status;
                    let ask = Ask::get(path.clone(), fields.clone());
                    let mut io = server.stream(&[b"http/1.1"]);
                    // It can be refused before all of it is out.
                    let _sent = io.write_all((ask.lines().concat() + "\r\n").as_bytes());
                    refused += 1;
                    let mut wire = Vec::new();
                    // It closes with something unread, which can end in a reset.
                    let _end = io.read_to_end(&mut wire);
                    let wire = String::from_utf8(wire).unwrap();
                    let (head, body) = wire.split_once("\r\n\r\n").unwrap();
                    let detail = match errors {
                        HeadErrors::Detailed => *message,
                        HeadErrors::Empty => "",
                    };
                    if *message != LIST {
                        assert_eq!(body, detail);
                    }
                    let mut lines = head.split("\r\n");
                    let line = lines.next().unwrap();
                    assert!(line.starts_with(&format!("HTTP/1.1 {status} ")), "{line}");
                    let mut first: Fields = lines
                        .map(|line| line.split_once(": ").unwrap())
                        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
                        // Of the connection, which only HTTP/1.1 has to end.
                        .filter(|(name, _)| name != "connection")
                        .collect();
                    let length = first.iter_mut().find(|(name, _)| name == "content-length");
                    if *message == LIST {
                        length.unwrap().1 = detail.len().to_string();
                    }
                    first.sort();

                    let asked: Vec<_> = fields.iter().map(|(n, v)| (*n, &v[..])).collect();
                    for (method, end) in [
                        (Method::GET, true),
                        (Method::POST, false),
                        (Method::HEAD, true),
                    ] {
                        // A declared body that does not come is another fault.
                        if status == 413 && end {
                            continue;
                        }
                        refused += 1;
                        let bare = method == Method::HEAD;
                        let stream = client.ask(method, path, &asked, end);
                        client.wait(stream);
                        if !end {
                            client.until(|client| client.on(stream).reset.is_some());
                        }
                        let got = client.on(stream);
                        assert_eq!(got.status, status);
                        let reset =
                            matches!(got.reset, Some(ResetCause::Peer(ErrorCode::NO_ERROR)));
                        assert_eq!((reset, got.reset.is_some()), (!end, !end));
                        let mut second = got.fields.clone();
                        second.retain(|(name, _)| name != ":status");
                        second.sort();
                        if bare && errors == HeadErrors::Empty {
                            // To HEAD that would say it of GET.
                            first.retain(|(name, _)| name != "content-length");
                        }
                        assert_eq!(second, first);
                        let want = if bare { "" } else { detail };
                        assert_eq!(got.body, want.as_bytes());
                        let get = |name| field(&got.fields, name);
                        assert_eq!(get("date"), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
                        let open = permissive.then_some("*");
                        assert_eq!(get("access-control-allow-origin"), open);
                        assert_eq!(get("access-control-expose-headers"), open);
                        assert_eq!(get("vary"), None);
                    }
                    let next = client.get("/");
                    assert_eq!(client.wait(next).status, 200);
                }
                // Dropped while the server still reads, it would be one more failure:
                // a client that went without close_notify.
                server.stop();
                client.dismissed();
                let events = server.finish();
                let told = failures(&events);
                assert!(
                    told.iter().all(|(phase, _)| *phase == Phase::Head),
                    "{events:?}"
                );
                assert_eq!((told.len(), events.len()), (refused, refused));
            }
        }
    });
}
