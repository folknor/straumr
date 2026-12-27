use super::*;

#[cfg(feature = "compression")]
#[test]
fn compression_preserves_policy_and_existing_vary() {
    let denied = head("Accept-Encoding: gzip, identity;q=0\r\n");
    let response = Response::text(straumr_server::FinalStatus::OK, "original")
        .header("cache-control", "no-transform")
        .header("vary", "Origin");
    let reply = Reply::from(response).compress(&denied.view());
    assert_eq!(reply.response().status(), 200);
    assert_eq!(reply.response().body_bytes(), Some(&b"original"[..]));
    assert_eq!(reply.response().header_value("vary"), Some(&b"Origin"[..]));

    for vary in ["Origin, aCcEpT-EnCoDiNg", "*"] {
        let reply = Reply::from(
            Response::text(straumr_server::FinalStatus::OK, "original").header("vary", vary),
        )
        .compress(&denied.view());
        assert_eq!(
            reply.response().header_value("content-encoding"),
            Some(&b"gzip"[..])
        );
        assert_eq!(
            reply
                .response()
                .header_fields()
                .filter(|(name, _)| name.eq_ignore_ascii_case(b"vary"))
                .count(),
            1
        );
    }
}

#[cfg(feature = "compression")]
#[test]
fn independent_codecs() {
    use std::{io::Write, process::Stdio};
    for (coding, tool) in [("gzip", "gzip"), ("zstd", "zstd")] {
        let h = head(&format!("Accept-Encoding: {coding}\r\n"));
        let data = b"abcdefghijk".repeat(100000);
        let mut out = vec![];
        let reply = Reply::reader(
            Response::new(straumr_server::FinalStatus::OK),
            Some(data.len() as u64),
            std::io::Cursor::new(data.clone()),
        )
        .compress(&h.view());
        assert_eq!(
            reply.response().header_value("content-encoding").unwrap(),
            coding.as_bytes()
        );
        block_on(reply.into_reader().unwrap().read_to_end(&mut out)).unwrap();
        assert!(out.len() < data.len() / 10);
        if let Some(decoder) = straumr_test_support::test_peer(tool) {
            let mut cmd = decoder
                .command()
                .arg("-dc")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = cmd.stdin.take().unwrap();
            let sender = std::thread::spawn(move || stdin.write_all(&out).unwrap());
            let got = cmd.wait_with_output().unwrap();
            sender.join().unwrap();
            assert!(got.status.success());
            assert!(got.stdout == data);
        }
        for r in [
            Response::new(straumr_server::FinalStatus::PARTIAL_CONTENT),
            Response::new(straumr_server::FinalStatus::OK)
                .header("content-type", "text/event-stream"),
            Response::new(straumr_server::FinalStatus::OK).header("cache-control", "No-Transform"),
        ] {
            assert!(
                Reply::from(r)
                    .compress(&h.view())
                    .response()
                    .header_value("content-encoding")
                    .is_none()
            );
        }
        assert_eq!(
            Reply::from(
                Response::new(straumr_server::FinalStatus::OK).header("content-encoding", "br")
            )
            .compress(&h.view())
            .response()
            .header_value("content-encoding")
            .unwrap(),
            b"br"
        );
    }
    for (v, expected) in [
        ("gzip;q=0, *;q=1", "zstd"),
        ("gzip;q=1.1, zstd;q=0", ""),
        ("gzip;q=0.5, zstd;q=0.4", "gzip"),
        ("gzip;q=0.5, identity;q=1", ""),
    ] {
        let reply = Reply::from(Response::text(
            straumr_server::FinalStatus::OK,
            &"x".repeat(256),
        ))
        .compress(&head(&format!("Accept-Encoding: {v}\r\n")).view());
        assert_eq!(
            reply
                .response()
                .header_value("content-encoding")
                .unwrap_or_default(),
            expected.as_bytes()
        );
    }
}

#[cfg(feature = "compression")]
#[test]
fn compression_leaves_what_does_not_gain() {
    use straumr_server::web::{BodyFilter, Compression};
    struct Swallow;
    impl BodyFilter for Swallow {
        fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        fn length(&self, _: Option<u64>) -> Option<u64> {
            Some(0)
        }
    }
    let ok = || Response::new(straumr_server::FinalStatus::OK);
    let sized = |n: usize| Reply::from(ok().body(vec![b'x'; n]));
    let typed = |kind: &[u8]| Reply::from(ok().header("content-type", kind).body(vec![b'x'; 300]));
    let from = |len| Reply::reader(ok(), len, std::io::Cursor::new([b'x'; 9]));
    for (what, reply, gains) in [
        ("a short body", sized(255), false),
        ("the shortest that gains", sized(256), true),
        ("a short stream", from(Some(9)), false),
        ("a stream of unknown length", from(None), true),
        ("nothing left", sized(300).filter_body(Swallow), false),
        ("json", typed(b"application/json; charset=utf-8"), true),
        ("an image", typed(b"IMAGE/PNG ;x=\"y\""), false),
        ("a vector image", typed(b"image/SVG+xml"), true),
        ("no type anybody could read", typed(b"image/\xff"), true),
    ] {
        let taken = head("Accept-Encoding: gzip\r\n");
        let r = reply.compress(&taken.view());
        let coded = r.response().header_value("content-encoding").is_some();
        assert_eq!(coded, gains, "{what}");
        // Another client might get another answer.
        let vary = r.response().header_value("vary");
        assert_eq!(vary, Some(&b"Accept-Encoding"[..]), "{what}");
    }
    // Gain is no permission, so it is not asked where the client insists.
    let insists = head("Accept-Encoding: gzip, identity;q=0\r\n");
    let picky = Compression {
        min_length: u64::MAX,
        worth_compressing: |_| false,
        ..Compression::default()
    };
    let mut out = Vec::new();
    let r = sized(0).compress_with(&insists.view(), picky);
    r.write_to(&mut out).unwrap();
    let empty = [
        31, 139, 8, 0, 0, 0, 0, 0, 4, 255, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(out, empty);

    // A refusal varies by all that the reply did.
    let refuses = head("Accept-Encoding: identity;q=0\r\n");
    let r = sized(9)
        .header("vary", "Accept-Language")
        .compress(&refuses.view());
    assert_eq!(r.response().status(), 406);
    let vary: Vec<_> = r.response().header_list("vary").collect();
    assert_eq!(vary, [&b"Accept-Language"[..], b"Accept-Encoding"]);
}

#[cfg(feature = "compression")]
#[test]
fn an_app_compresses_what_its_layers_have_let_through() {
    use straumr_server::{FinalStatus, Method, web::Compression};
    let mut app = App::default();
    app.permissive_cors();
    app.compress(Compression::default());
    let text = "original ".repeat(100);
    let page = text.clone();
    app.layer(move |req, next| {
        let page = page.clone();
        async move {
            // The client's preferences count, whatever happens to the request.
            let mut req = req;
            req.head = head("");
            let reply = next.run(req).await;
            assert_eq!(reply.response().header_value("content-encoding"), None);
            if reply.response().status() == 200 {
                assert_eq!(reply.response().body_bytes(), Some(page.as_bytes()));
            }
            reply.header("seen", "yes")
        }
    });
    let mut inner = App::default();
    inner.compress(Compression {
        gzip_os: 3,
        ..Compression::default()
    });
    let page = text.clone();
    inner.blocking_route(Method::GET, "/path", BodyLimit(0), move |_| {
        Response::text(FinalStatus::OK, &page)
    });
    let page = text.clone();
    app.blocking_route(Method::GET, "/path", BodyLimit(0), move |_| {
        Response::text(FinalStatus::OK, &page)
    });
    let page = text.clone();
    app.blocking_route(Method::GET, "/private", BodyLimit(0), move |_| {
        Response::text(FinalStatus::OK, &page).header("cache-control", "no-transform")
    });
    let mut outer = App::default();
    outer.compress(Compression::default());
    outer.route(Method::GET, "/path", BodyLimit(0), {
        let inner = Arc::new(inner);
        move |req| {
            let inner = Arc::clone(&inner);
            async move { inner.call(req).await }
        }
    });
    let ask = |app: &App, path: &str| {
        let wire = format!("GET {path} HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n");
        let mut conn = straumr_http_core::ServerConn::new();
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let Ok(straumr_http_core::ServerEvent::Request(h)) = conn.poll() else {
            panic!("request")
        };
        app.call_blocking(Request::new(h.to_owned(), Vec::new()))
    };
    let gunzip = |reply: Reply| {
        let mut packed = Vec::new();
        reply.write_to(&mut packed).unwrap();
        let mut plain = vec![0; 1000];
        let mut dec = zlib_rs::Inflate::new(true, 31);
        dec.decompress(&packed, &mut plain, zlib_rs::InflateFlush::Finish)
            .unwrap();
        plain.truncate(usize::try_from(dec.total_out()).unwrap());
        (packed, String::from_utf8(plain).unwrap())
    };

    let reply = ask(&app, "/path");
    let response = reply.response();
    assert_eq!(
        response.header_value("content-encoding"),
        Some(&b"gzip"[..])
    );
    assert_eq!(response.header_value("seen"), Some(&b"yes"[..]));
    let vary: Vec<_> = response.header_list("vary").collect();
    assert_eq!(vary, [&b"Accept-Encoding"[..], b"Origin"]);
    assert_eq!(gunzip(reply).1, text);

    let reply = ask(&app, "/private");
    assert_eq!(reply.response().body_bytes(), Some(text.as_bytes()));
    let reply = ask(&app, "/missing");
    assert_eq!(reply.response().status(), 404);
    assert_eq!(reply.response().header_value("content-encoding"), None);

    // The app that was asked first has done it, and nobody does it again.
    let (packed, plain) = gunzip(ask(&outer, "/path"));
    assert_eq!((packed[9], plain), (3, text));
}

#[cfg(feature = "compression")]
#[test]
fn reject_bombs_before_admission() {
    let mut app = App::default();
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(65536),
        |_| async { fails() },
    );
    for coding in ["gzip", "zstd"] {
        let h = head(&format!("Accept-Encoding: {coding}\r\n"));
        let mut bomb = vec![];
        let reader = std::io::Read::take(std::io::repeat(0), 4 << 20);
        let reply = Reply::reader(
            Response::new(straumr_server::FinalStatus::OK),
            Some(4 << 20),
            reader,
        )
        .compress(&h.view());
        block_on(reply.into_reader().unwrap().read_to_end(&mut bomb)).unwrap();
        assert!(bomb.len() < 65536);
        let mut req=format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: {coding}\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",bomb.len()).into_bytes();
        req.extend(bomb);
        let out = block_on(app.exchange(&req, Config::default())).unwrap();
        assert!(out.starts_with(b"HTTP/1.1 415"));
    }
}

#[cfg(feature = "compression")]
#[test]
fn http10_compression_ends_at_close() {
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |req| async move {
            Reply::from(Response::text(
                straumr_server::FinalStatus::OK,
                &"payload".repeat(40),
            ))
            .compress(&req.head.view())
        },
    );
    let out = block_on(app.exchange(
        b"GET / HTTP/1.0\r\nAccept-Encoding: gzip\r\n\r\n",
        Config::default(),
    ))
    .unwrap();
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&out[..end]).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(head.contains("content-encoding: gzip") && head.contains("connection: close"));
    assert!(!head.contains("transfer-encoding:") && !head.contains("content-length:"));
    let body = &out[end + 4..];
    assert!(body.starts_with(&[31, 139, 8]));
    assert!(body.ends_with(&280u32.to_le_bytes()));
}

#[cfg(all(feature = "files", feature = "compression"))]
#[test]
fn coding_aliases_exclusions_and_ties_agree() {
    use files::{Asset, embedded};
    use straumr_http_core::ContentCoding::*;
    let mut variants = [
        Asset {
            encoding: Zstd,
            data: b"z",
            etag: "\"z\"",
        },
        Asset {
            encoding: Gzip,
            data: b"g",
            etag: "\"g\"",
        },
        Asset {
            encoding: Identity,
            data: b"i",
            etag: "\"i\"",
        },
    ];
    for (offers, status, selected) in [
        ("X-GZIP", 200, Some("gzip")),
        ("identity, x-gzip, zstd", 200, Some("zstd")),
        ("gzip, x-gzip;q=0, identity;q=0", 406, None),
        ("x-gzip, gzip;q=0", 200, None),
        ("*;q=1, zstd;q=0, x-gzip;q=0, identity;q=0", 406, None),
    ] {
        let h = head(&format!("Accept-Encoding: {offers}\r\n"));
        let check = |r: Reply| {
            let r = r.response();
            assert_eq!(r.status(), status);
            assert_eq!(
                r.header_value("content-encoding"),
                selected.map(str::as_bytes)
            );
            assert_eq!(r.header_value("vary"), Some(&b"Accept-Encoding"[..]));
        };
        check(
            Reply::from(Response::text(
                straumr_server::FinalStatus::OK,
                &"x".repeat(256),
            ))
            .compress(&h.view()),
        );
        for _ in 0..2 {
            check(embedded(&h.view(), "text/plain", &variants));
            variants.reverse();
        }
    }
}

/// Without the field anything is acceptable (RFC 9110 section 12.5.3), and an empty one asks for
/// the plain form.
#[cfg(any(feature = "files", feature = "compression"))]
#[test]
fn no_field_and_an_empty_one_are_not_the_same() {
    use straumr_http_core::ContentCoding::*;
    use straumr_server::web::coding::ranked;
    let of = |fields: &str| -> Vec<_> { ranked(&head(fields).view()).collect() };
    assert_eq!(of(""), [Identity, Gzip, Br, Zstd]);
    for empty in ["\r\n", " , ,\r\n", "\r\nAccept-Encoding:\r\n"] {
        assert_eq!(of(&format!("Accept-Encoding:{empty}")), [Identity]);
    }
    let late = "Accept-Encoding:\r\nAccept-Encoding: gzip\r\n";
    assert_eq!(of(late), [Gzip, Identity]);
    assert_eq!(of("Accept-Encoding: *\r\n"), [Zstd, Br, Gzip, Identity]);
}

#[cfg(feature = "compression")]
#[test]
fn compression_waits_for_a_client_that_asks() {
    use straumr_server::{FinalStatus, Method, web::Compression};
    let text = "original ".repeat(100);
    let plain = |reply: &Reply| {
        assert_eq!(reply.response().header_value("content-encoding"), None);
        assert_eq!(reply.response().body_bytes(), Some(text.as_bytes()));
    };
    let reply = Reply::from(Response::text(FinalStatus::OK, &text));
    plain(&reply.compress(&head("").view()));

    let mut app = App::default();
    app.compress(Compression::default());
    let page = text.clone();
    app.blocking_route(Method::GET, "/path", BodyLimit(0), move |_| {
        Response::text(FinalStatus::OK, &page)
    });
    let request = Request::build(Method::GET, "/path").header("host", "a");
    plain(&app.call_blocking(request.body("").unwrap()));
}

#[cfg(feature = "compression")]
#[test]
fn web_contract_compression_respects_representation_metadata() {
    let h = head("Accept-Encoding: gzip\r\n");
    for (name, value) in [
        ("Repr-Digest", "sha-256=:YWJj:"),
        ("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT"),
    ] {
        let text = "original".repeat(40);
        let response = Response::text(straumr_server::FinalStatus::OK, &text).header(name, value);
        let reply = Reply::from(response).compress(&h.view());
        assert_eq!(
            reply.response().header_value("content-encoding"),
            None,
            "{name}"
        );
        assert_eq!(reply.response().body_bytes(), Some(text.as_bytes()));
    }
}
