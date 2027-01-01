use super::super::*;

/// The first request head of `input`, fed whole, checked by `f`.
fn with_head(
    input: &[u8],
    limits: Limits,
    f: impl FnOnce(&straumr_http_core::h1::RequestHead<'_>),
) {
    let mut conn = ServerConn::with_limits(limits);
    let _feed_result = conn.feed(input);
    match conn.poll() {
        Ok(ServerEvent::Request(r)) => f(&r),
        other => panic!(
            "expected a request for {:?}, got {other:?}",
            String::from_utf8_lossy(input)
        ),
    }
}

#[test]
fn test_method_of_eight_kib_is_start_line_too_long() {
    let mut input = vec![b'M'; 8 * 1024];
    input.extend_from_slice(b" / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(
        straumr_test_http1::server_error(&input).and_then(HttpRule::limit),
        Some(LimitKind::StartLine)
    );
}

#[test]
fn test_empty_query_is_some_empty() {
    with_head(b"GET /a? HTTP/1.1\r\nHost: a\r\n\r\n", Limits::new(), |r| {
        assert_eq!(r.path(), "/a");
        assert_eq!(r.query(), Some(""));
    });
    with_head(
        b"GET /a?b HTTP/1.1\r\nHost: a\r\n\r\n",
        Limits::new(),
        |r| {
            assert_eq!(r.query(), Some("b"));
        },
    );
}

#[test]
fn test_target_form_reports_all_four_forms() {
    // The four forms of RFC 9112 section 3.2.
    let cases: &[(&[u8], TargetForm, &str, &str)] = &[
        (
            b"GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n",
            TargetForm::Origin,
            "h",
            "/p",
        ),
        (
            b"GET ftp://h/ HTTP/1.1\r\nHost: other\r\n\r\n",
            TargetForm::Absolute,
            "h",
            "/",
        ),
        (
            b"GET http://h:8080 HTTP/1.1\r\nHost: other\r\n\r\n",
            TargetForm::Absolute,
            "h:8080",
            "/",
        ),
        (
            b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
            TargetForm::Authority,
            "h:443",
            "h:443",
        ),
        (
            b"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n",
            TargetForm::Asterisk,
            "h",
            "*",
        ),
    ];
    for (input, form, host, path) in cases {
        with_head(input, Limits::new(), |r| {
            assert_eq!(
                r.target_form(),
                *form,
                "{:?}",
                String::from_utf8_lossy(input)
            );
            assert_eq!(r.host(), Some(*host));
            assert_eq!(r.path(), *path);
        });
    }
}

#[test]
fn test_target_of_exactly_the_remaining_budget_is_accepted() {
    // "GET " + target + " HTTP/1.1\r\n" fills the start-line budget.
    let limits = Limits::new()
        .try_with_max_start_line(straumr_http_core::ByteCount(64))
        .unwrap();
    let line = |target_len: usize| {
        let mut v = b"GET /".to_vec();
        v.extend(std::iter::repeat_n(b'a', target_len - 1));
        v.extend_from_slice(b" HTTP/1.1\r\nHost: a\r\n\r\n");
        v
    };
    let fit = 64 - "GET  HTTP/1.1\r\n".len();
    with_head(&line(fit), limits, |r| assert_eq!(r.target().len(), fit));
    assert_eq!(
        drive_server(&[&line(fit + 1)], limits)
            .last()
            .and_then(Ev::over),
        Some(LimitKind::StartLine)
    );
}

#[test]
fn test_zero_header_budget_accepts_fieldless_http10_only() {
    let limits = Limits::new()
        .try_with_max_headers(straumr_http_core::FieldCount(0))
        .unwrap();
    with_head(b"GET / HTTP/1.0\r\n\r\n", limits, |r| {
        assert_eq!(r.headers().len(), 0);
    });
    assert_eq!(
        drive_server(&[b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"], limits)
            .last()
            .and_then(Ev::over),
        Some(LimitKind::Headers)
    );
}

#[test]
fn test_field_names_with_every_tchar_punctuation_are_accepted() {
    // The 15 punctuation characters of RFC 9110 section 5.6.2.
    for c in "!#$%&'*+-.^_`|~".chars() {
        let name = format!("X{c}Y");
        let input = format!("GET / HTTP/1.1\r\nHost: a\r\n{name}: v\r\n\r\n");
        with_head(input.as_bytes(), Limits::new(), |r| {
            assert_eq!(r.header(&name), Some(&b"v"[..]), "{name}");
        });
    }
}

#[test]
fn test_duplicate_fields_are_kept_in_order() {
    with_head(
        b"GET / HTTP/1.1\r\nHost: a\r\nAccept: text/html\r\naccept: */*\r\n\r\n",
        Limits::new(),
        |r| {
            assert_eq!(r.header("accept"), Some(&b"text/html"[..]));
            let all: Vec<&[u8]> = r.header_all("ACCEPT").collect();
            assert_eq!(all, [&b"text/html"[..], &b"*/*"[..]]);
            assert_eq!(r.header_all("x-missing").count(), 0);
        },
    );
}

#[test]
fn test_content_length_zero_is_distinct_from_absent() {
    with_head(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
        Limits::new(),
        |r| {
            assert_eq!(r.framing(), BodyFraming::None);
            assert_eq!(r.content_length(), Some(0));
        },
    );
    with_head(b"POST / HTTP/1.1\r\nHost: a\r\n\r\n", Limits::new(), |r| {
        assert_eq!(r.content_length(), None);
    });
    with_head(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 7\r\n\r\n",
        Limits::new(),
        |r| assert_eq!(r.content_length(), Some(7)),
    );
}

#[test]
fn test_te_request_field_does_not_affect_framing() {
    // `TE` is not `Transfer-Encoding`.
    with_head(
        b"GET / HTTP/1.1\r\nHost: a\r\nTE: trailers\r\n\r\n",
        Limits::new(),
        |r| assert_eq!(r.framing(), BodyFraming::None),
    );
    let events = drive_server(
        &[b"POST / HTTP/1.1\r\nHost: a\r\nTE: trailers, deflate\r\nContent-Length: 3\r\n\r\nabc"],
        Limits::new(),
    );
    assert!(events.contains(&Ev::Body(b"abc".to_vec())), "{events:?}");
}
