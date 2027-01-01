use super::head;
#[cfg(feature = "compression")]
use straumr_server::web::*;
#[cfg(feature = "compression")]
use {
    super::fails,
    futures_lite::{AsyncReadExt, future::block_on},
    std::sync::Arc,
    straumr_server::{BodyLimit, Response},
};

#[cfg(feature = "compression")]
#[test]
fn compression_skips_brotli_without_losing_later_offers() {
    let get = |offers: &str| {
        let h = head(&format!("Accept-Encoding: {offers}, identity;q=0\r\n"));
        Reply::from(
            Response::text(straumr_server::FinalStatus::OK, "original").header("vary", "Origin"),
        )
        .compress(&h.view())
    };
    let refusal = get("br");
    assert_eq!(refusal.response().status(), 406);
    assert!(
        refusal
            .response()
            .header_list("vary")
            .any(|v| v == b"Origin")
    );
    assert!(
        refusal
            .response()
            .header_list("vary")
            .any(|v| v == b"Accept-Encoding")
    );
    assert_eq!(
        get("br, gzip;q=0.5")
            .response()
            .header_value("content-encoding"),
        Some(&b"gzip"[..])
    );
}

#[cfg(feature = "compression")]
#[test]
fn compression_preserves_policy_and_existing_vary() {
    let denied = head("Accept-Encoding: gzip, identity;q=0\r\n");
    let response = Response::text(straumr_server::FinalStatus::OK, "original")
        .header("cache-control", "no-transform")
        .header("vary", "Origin");
    let reply = Reply::from(response).compress(&denied.view());
    assert_eq!(reply.response().status(), 200);
    assert_eq!(reply.body_bytes(), Some(&b"original"[..]));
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
    for (coding, tool) in [
        ("gzip", straumr_test_base::HostTool::Gzip),
        ("zstd", straumr_test_base::HostTool::Zstd),
    ] {
        let h = head(&format!("Accept-Encoding: {coding}\r\n"));
        let data = b"abcdefghijk".repeat(100000);
        let mut out = vec![];
        let reply = Reply::reader(
            straumr_server::FinalStatus::OK,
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
        if let Some(decoder) = straumr_test_base::test_peer(tool) {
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
            straumr_test_wait::joined("sender", straumr_test_wait::patience(), sender);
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
    let from = |len| {
        Reply::reader(
            straumr_server::FinalStatus::OK,
            len,
            std::io::Cursor::new([b'x'; 9]),
        )
    };
    for (what, reply, gains) in [
        ("a short body", sized(255), false),
        ("the shortest that gains", sized(256), true),
        ("a short stream", from(Some(9)), false),
        ("a stream of unknown length", from(None), true),
        ("nothing left", sized(300).filter_body(Swallow), false),
        ("json", typed(b"application/json; charset=utf-8"), true),
        ("an image", typed(b"IMAGE/PNG ;x=\"y\""), false),
        ("a vector image", typed(b"image/SVG+xml"), true),
        ("non-text type", typed(b"image/\xff"), false),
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let counted = Compression {
        worth_compressing: straumr_base::Shared::new(std::sync::Arc::new(|_| {
            CALLS.fetch_add(1, Ordering::Relaxed);
            false
        })),
        ..Compression::default()
    };
    let json = || typed(b"application/json");
    let plain = head("Accept-Encoding: gzip\r\n");
    let r = json().compress_with(&plain.view(), &counted);
    assert_eq!(r.response().header_value("content-encoding"), None);
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    for field in [b"image/\xff".as_slice(), b"application/json; broken"] {
        let r = typed(field).compress_with(&plain.view(), &counted);
        assert!(r.response().header_value("content-encoding").is_none());
        let r = typed(field).compress_with(&insists.view(), &counted);
        assert_eq!(
            r.response().header_value("content-encoding"),
            Some(&b"gzip"[..])
        );
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    }
    let r = json().compress_with(&insists.view(), &counted);
    assert_eq!(
        r.response().header_value("content-encoding"),
        Some(&b"gzip"[..])
    );
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);

    let picky = Compression {
        min_length: u64::MAX,
        worth_compressing: straumr_base::Shared::new(std::sync::Arc::new(|_| false)),
        ..Compression::default()
    };
    let mut out = Vec::new();
    let r = sized(0).compress_with(&insists.view(), &picky);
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
    app.routes.layer(move |req, next| {
        let page = page.clone();
        async move {
            // The client's preferences count, whatever happens to the request.
            let mut req = req;
            req.replace_head(head("")).unwrap();
            let reply = next.run(req).await;
            assert_eq!(reply.response().header_value("content-encoding"), None);
            if reply.response().status() == 200 {
                assert_eq!(reply.body_bytes(), Some(page.as_bytes()));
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
    inner.routes.add(
        Method::GET,
        "/path",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| Response::text(FinalStatus::OK, &page)),
    );
    let page = text.clone();
    app.routes.add(
        Method::GET,
        "/path",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| Response::text(FinalStatus::OK, &page)),
    );
    let page = text.clone();
    app.routes.add(
        Method::GET,
        "/private",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            Response::text(FinalStatus::OK, &page).header("cache-control", "no-transform")
        }),
    );
    let mut outer = App::default();
    outer.compress(Compression::default());
    outer.routes.add(
        Method::GET,
        "/path",
        BodyLimit(0),
        straumr_server::web::Handler::future({
            let inner = Arc::new(inner);
            move |req| {
                let inner = Arc::clone(&inner);
                async move { inner.call(req).await }
            }
        }),
    );
    let ask = |app: &App, path: &str| {
        app.call_blocking(
            Request::build(Method::GET, path)
                .header("host", "a")
                .header("accept-encoding", "gzip")
                .body("")
                .unwrap(),
        )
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
    assert_eq!(vary, [&b"Accept-Encoding"[..]]);
    assert_eq!(gunzip(reply).1, text);

    let reply = ask(&app, "/private");
    assert_eq!(reply.body_bytes(), Some(text.as_bytes()));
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
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(65536),
        straumr_server::web::Handler::future(|_| async { fails() }),
    );
    for coding in ["gzip", "zstd"] {
        let h = head(&format!("Accept-Encoding: {coding}\r\n"));
        let mut bomb = vec![];
        let reader = std::io::Read::take(std::io::repeat(0), 4 << 20);
        let reply = Reply::reader(straumr_server::FinalStatus::OK, Some(4 << 20), reader)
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
    for (path, streamed) in [("/stream", true), ("/text", false)] {
        app.routes.add(
            straumr_server::Method::GET,
            path,
            BodyLimit(0),
            straumr_server::web::Handler::future(move |req| async move {
                let (ok, text) = (
                    straumr_server::Head::new(straumr_server::FinalStatus::OK),
                    "payload".repeat(40),
                );
                let reply = if streamed {
                    Reply::stream(ok, None, futures_lite::io::Cursor::new(text))
                } else {
                    ok.body(text).into()
                };
                reply.compress(&req.head())
            }),
        );
        let wire = format!(
            "GET {path} HTTP/1.0\r\nConnection: keep-alive\r\nAccept-Encoding: gzip\r\n\r\n"
        );
        let out = block_on(app.exchange(wire.as_bytes(), Config::default())).unwrap();
        let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&out[..end]).unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(head.contains("content-encoding: gzip"));
        assert_eq!(head.contains("connection: close"), streamed, "{head}");
        assert!(!head.contains("transfer-encoding:"));
        let body = &out[end + 4..];
        let length = format!("content-length: {}", body.len());
        assert_eq!(head.contains(&length), !streamed, "{head}");
        assert_eq!(head.contains("content-length:"), !streamed, "{head}");
        assert!(body.starts_with(&[31, 139, 8]));
        assert!(body.ends_with(&280u32.to_le_bytes()));
    }
}

/// Bytes without any repetition to speak of.
#[cfg(feature = "compression")]
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x2545_F491_u32;
    std::iter::repeat_with(|| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x.to_le_bytes()[1]
    })
    .take(len)
    .collect()
}

/// A small body that is there is encoded before the head, so the head tells its length, and
/// one that would get no shorter goes out as it is.
#[cfg(feature = "compression")]
#[test]
fn a_small_body_is_compressed_ahead_of_its_head() {
    const EAGER: usize = 16 * 1024;
    use straumr_server::{FinalStatus, Method, web::Compression};
    let ok = || Response::new(FinalStatus::OK);
    let text = |n: usize| b"{\"lat\":55.12,\"lon\":12.76},".repeat(n)[..n].to_vec();
    for coding in ["gzip", "zstd"] {
        for (body, accepts, coded, whole) in [
            (text(256), "", true, true),
            (text(EAGER), "", true, true),
            (text(EAGER + 1), "", true, false),
            (noise(256), "", false, true),
            (noise(EAGER), "", false, true),
            (noise(EAGER), ", identity;q=0", true, true),
            // It is not looked at ahead of its turn.
            (noise(EAGER + 1), "", true, false),
        ] {
            let mut app = App::default();
            app.compress(Compression::default());
            let sent = body.clone();
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| {
                    let reply = Reply::from(ok().body(sent.clone())).header("etc", "1");
                    async { reply }
                }),
            );
            let ask = |method: &str| {
                let wire = format!(
                    "{method} / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: {coding}{accepts}\r\n\r\n"
                );
                let mut out = block_on(app.exchange(wire.as_bytes(), Config::default())).unwrap();
                let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let body = out.split_off(end);
                let head = String::from_utf8(out).unwrap();
                let fields: Vec<_> = head
                    .lines()
                    .filter(|line| !line.starts_with("date:"))
                    .map(str::to_owned)
                    .collect();
                (fields, body)
            };
            let what = format!("{coding}{accepts}, {} bytes", body.len());
            let (head, got) = ask("GET");
            let has = |field: &str| head.iter().any(|line| line == field);
            assert!(has("etc: 1") && has("vary: Accept-Encoding"), "{what}");
            assert_eq!(has(&format!("content-encoding: {coding}")), coded, "{what}");
            let length = has(&format!("content-length: {}", got.len()));
            assert_eq!((length, has("transfer-encoding: chunked")), (whole, !whole));
            assert_eq!(got == body, !coded, "{what}");
            assert_eq!(ask("HEAD"), (head, Vec::new()), "{what}");
        }
    }
}

/// What a decoder makes of the bytes there are, which may not be all. That is at most so much.
#[cfg(feature = "compression")]
fn gunzip(packed: &[u8], most: usize) -> Vec<u8> {
    let mut plain = vec![0; most];
    let mut dec = zlib_rs::Inflate::new(true, 31);
    dec.decompress(packed, &mut plain, zlib_rs::InflateFlush::SyncFlush)
        .unwrap();
    plain.truncate(usize::try_from(dec.total_out()).unwrap());
    plain
}
/// Whether that is `whole`. Without a decoder nobody can tell, and it is.
#[cfg(feature = "compression")]
fn decodes(coding: &str, packed: &[u8], whole: &[u8]) -> bool {
    use std::{io::Write, process::Stdio};
    if coding == "gzip" {
        return gunzip(packed, whole.len() + 1) == whole;
    }
    let Some(peer) = straumr_test_base::test_peer(straumr_test_base::HostTool::Zstd) else {
        return true;
    };
    let mut child = peer
        .command()
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(packed).unwrap();
    // It fails over what is missing, after all that it could decode.
    child.wait_with_output().unwrap().stdout == whole
}

/// Whatever has been given is with the client while the source waits for it to say so.
#[cfg(feature = "compression")]
#[test]
fn a_compressed_stream_holds_nothing_back_while_its_source_waits() {
    use futures_lite::future::poll_once;
    use std::sync::{Mutex, mpsc};
    use straumr_server::{BLOCK, FinalStatus};
    use straumr_test_wait::patience;
    /// Gives a piece, and the next once somebody has seen it.
    struct Turns(mpsc::Receiver<()>, usize, Vec<u8>);
    impl std::io::Read for Turns {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.1 > 0 {
                self.0
                    .recv_timeout(patience())
                    .map_err(|_| std::io::Error::other("nobody saw it"))?;
            }
            self.1 += 1;
            if self.1 == 4 {
                return Ok(0);
            }
            buf[..self.2.len()].copy_from_slice(&self.2);
            Ok(self.2.len())
        }
    }
    for coding in ["gzip", "zstd"] {
        for kind in ["reader", "writer", "stream"] {
            for piece in [noise(5), noise(BLOCK)] {
                let what = format!("{coding}, {kind}, {}", piece.len());
                let (seen, turn) = mpsc::channel();
                let mut turns = Turns(turn, 0, piece.clone());
                let reply = match kind {
                    "reader" => Reply::reader(FinalStatus::OK, None, turns),
                    "writer" => Reply::writer(FinalStatus::OK, None, move |out| {
                        let mut block = vec![0; BLOCK];
                        loop {
                            let n = std::io::Read::read(&mut turns, &mut block)?;
                            if n == 0 {
                                return Ok(());
                            }
                            out.write_all(&block[..n])?;
                            out.flush()?;
                        }
                    }),
                    _ => {
                        let (turn, piece) = (Mutex::new(turns.0), piece.clone());
                        let mut given = 0;
                        let pieces = futures_lite::stream::poll_fn(move |_| {
                            if given > 0 && turn.lock().unwrap().try_recv().is_err() {
                                return std::task::Poll::Pending;
                            }
                            given += 1;
                            let piece = (given < 4).then(|| Ok(piece.clone()));
                            std::task::Poll::Ready(piece)
                        });
                        Reply::chunks(FinalStatus::OK, None, pieces)
                    }
                };
                let h = head(&format!("Accept-Encoding: {coding}\r\n"));
                let mut reader = reply.compress(&h.view()).into_reader().unwrap();
                let (mut packed, mut block) = (Vec::new(), vec![0; BLOCK]);
                let mut whole = Vec::new();
                for _ in 0..3 {
                    whole.extend_from_slice(&piece);
                    while let Some(n) = block_on(poll_once(reader.read(&mut block))) {
                        packed.extend_from_slice(&block[..n.unwrap()]);
                    }
                    // On a worker the rest of it may still be on its way.
                    while kind != "stream" && !decodes(coding, &packed, &whole) {
                        let n = block_on(reader.read(&mut block)).unwrap();
                        assert!(n > 0, "{what}");
                        packed.extend_from_slice(&block[..n]);
                    }
                    assert!(decodes(coding, &packed, &whole), "{what}");
                    seen.send(()).unwrap();
                }
                block_on(reader.read_to_end(&mut packed)).unwrap();
                assert!(decodes(coding, &packed, &whole), "{what}");
            }
        }
    }
}

/// A source that always has a little more never pauses, and is not kept waiting for a block.
#[cfg(feature = "compression")]
#[test]
fn a_trickle_that_never_pauses_comes_out() {
    let endless = futures_lite::stream::repeat_with(|| Ok("x"));
    let ok = straumr_server::Head::new(straumr_server::FinalStatus::OK);
    let h = head("Accept-Encoding: gzip\r\n");
    let reply = Reply::chunks(ok, None, endless).compress(&h.view());
    let mut reader = reply.into_reader().unwrap();
    let mut block = [0; 1024];
    let n = block_on(reader.read(&mut block)).unwrap();
    let plain = gunzip(&block[..n], 1 << 16);
    assert!((1..=1024).contains(&plain.len()), "{}", plain.len());
}

#[cfg(all(feature = "files", feature = "compression"))]
#[test]
fn coding_aliases_exclusions_and_ties_agree() {
    use files::{Asset, Embedded};
    use straumr_http_core::{ContentCoding::*, StrongTag};
    let mut variants = [
        Asset {
            encoding: Zstd,
            data: b"z",
            etag: StrongTag::parse(b"\"z\"").unwrap(),
        },
        Asset {
            encoding: Gzip,
            data: b"g",
            etag: StrongTag::parse(b"\"g\"").unwrap(),
        },
        Asset {
            encoding: Identity,
            data: b"i",
            etag: StrongTag::parse(b"\"i\"").unwrap(),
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
            check(
                Embedded::new(
                    straumr_server::web::MediaType::new("text/plain").unwrap(),
                    variants.clone(),
                )
                .unwrap()
                .serve(conditional::Conditions::new(h.view(), &Default::default())),
            );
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
        assert_eq!(reply.body_bytes(), Some(text.as_bytes()));
    };
    let reply = Reply::from(Response::text(FinalStatus::OK, &text));
    plain(&reply.compress(&head("").view()));

    let mut app = App::default();
    app.compress(Compression::default());
    let page = text.clone();
    app.routes.add(
        Method::GET,
        "/path",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| Response::text(FinalStatus::OK, &page)),
    );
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
        assert_eq!(reply.body_bytes(), Some(text.as_bytes()));
    }
}

#[cfg(feature = "compression")]
#[test]
fn only_a_single_valid_weak_tag_allows_compression() {
    let h = head("Accept-Encoding: gzip\r\n");
    let text = "original".repeat(100);
    let tagged =
        |tag: &str| Response::text(straumr_server::FinalStatus::OK, &text).header("etag", tag);
    let weak = r#"W/"a,b""#;
    let reply = Reply::from(tagged(weak)).compress(&h.view());
    let response = reply.response();
    assert_eq!(response.header_value("etag"), Some(weak.as_bytes()));
    assert_eq!(
        response.header_value("content-encoding"),
        Some(&b"gzip"[..])
    );
    assert_eq!(response.header_value("vary"), Some(&b"Accept-Encoding"[..]));

    for response in [
        tagged(r#""strong""#),
        tagged(r#"w/"lowercase""#),
        tagged(r#"W/"bad tag""#),
        tagged(r#"W/"one", W/"two""#),
        tagged(weak).header("ETag", weak),
        tagged(weak).header("ETag", r#""strong""#),
        tagged(weak).header("last-modified", "Sun, 06 Nov 1994 08:49:37 GMT"),
    ] {
        let reply = Reply::from(response).compress(&h.view());
        assert_eq!(reply.response().header_value("content-encoding"), None);
        assert_eq!(reply.body_bytes(), Some(text.as_bytes()));
    }
}

#[cfg(feature = "compression")]
#[test]
fn compressed_replies_match_the_whole_body_reading() {
    use straumr_test_wire::codings::{Coding, Reading, Verdict};
    for (name, coding) in [("gzip", Coding::Gzip), ("zstd", Coding::Zstd)] {
        let h = head(&format!("Accept-Encoding: {name}, identity;q=0\r\n"));
        let data = b"independent reading".repeat(10000);
        let mut out = Vec::new();
        let reply = Reply::from(Response::new(straumr_server::FinalStatus::OK).body(data.clone()))
            .compress(&h.view());
        assert_eq!(
            reply.response().header_value("content-encoding"),
            Some(name.as_bytes())
        );
        block_on(reply.into_reader().unwrap().read_to_end(&mut out)).unwrap();
        let mut reading = Reading::new(&out);
        assert_eq!(reading.run(coding), Verdict::Whole, "{}", reading.why);
        assert_eq!(reading.parts, 1);
        assert!(reading.bytes == data);
    }
}
