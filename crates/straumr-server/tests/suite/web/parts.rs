use super::head;
use crate::support::Running;
use futures_lite::future::block_on;
#[cfg(feature = "multipart")]
use straumr_server::MultipartLimit as Bound;
use straumr_server::{BodyLimit, Response, web::*};

#[cfg(feature = "multipart")]
fn form(data: &str, limits: multipart::Limits) -> multipart::Multipart {
    let kind = "Content-Type: multipart/form-data; boundary=\"abc\"\r\n";
    let mut req = Request::new(head(kind), data.as_bytes().to_vec()).unwrap();
    req.multipart(limits).unwrap()
}
/// Small fields whole, a large one as it comes, and one that nobody wants.
#[cfg(feature = "multipart")]
#[test]
fn a_part_is_read_whole_or_piece_by_piece_or_not_at_all() {
    use straumr_server::{BodyError, Format};
    let mut missing = form("bad", multipart::Limits::default());
    assert!(matches!(
        missing.next_blocking(),
        Err(BodyError::Content(
            straumr_server::ContentError::Multipart { part: None, .. }
        ))
    ));
    let mut short = form(
        "--abc--",
        multipart::Limits {
            total: BodyLimit(0),
            ..Default::default()
        },
    );
    assert!(matches!(
        short.next_blocking(),
        Err(BodyError::MultipartLimit {
            part: None,
            limit: Bound::Total
        })
    ));
    const FILE: usize = 100_000;
    let part = |name: &str, data: &str| {
        format!("--abc\r\nContent-Disposition: form-data; name={name}\r\n\r\n{data}\r\n")
    };
    let wire = [
        part("title", "bl\u{e5}b\u{e6}r"),
        part("none", ""),
        part("file", &"x".repeat(FILE)),
        part("unwanted", &"y".repeat(FILE)),
        part("half", &"z".repeat(FILE)),
        part("last", "\r\n--ab"),
    ]
    .concat()
        + "--abc--";
    let limits = multipart::Limits::default();
    let (mut fields, mut size) = (Vec::new(), 0);
    let mut reader = form(&wire, limits);
    block_on(async {
        while let Some(mut part) = reader.next().await.unwrap() {
            match part.name.as_str() {
                "file" => {
                    while let Some(data) = part.data().await.unwrap() {
                        size += data.len();
                    }
                }
                "unwanted" => {}
                "half" => assert!(part.data().await.unwrap().is_some()),
                _ => fields.push((part.name.clone(), part.text(BodyLimit(9)).await.unwrap())),
            }
        }
    });
    let expected = [
        ("title", "bl\u{e5}b\u{e6}r"),
        ("none", ""),
        ("last", "\r\n--ab"),
    ];
    assert_eq!(fields, expected.map(|(a, b)| (a.to_owned(), b.to_owned())));
    assert_eq!(size, FILE);

    let mut reader = form(&wire, limits);
    let title = reader.next_blocking().unwrap().unwrap();
    assert_eq!(
        title.text_blocking(BodyLimit(8)).unwrap(),
        "bl\u{e5}b\u{e6}r"
    );
    let none = reader.next_blocking().unwrap().unwrap();
    assert!(none.collect_blocking(BodyLimit(0)).unwrap().is_empty());
    let mut file = reader.next_blocking().unwrap().unwrap();
    assert!(file.data_blocking().unwrap().is_some());

    // The cap, bytes that are no text, and a limit met by what is passed over: each is
    // the end of the form.
    let bytes = part("title", "bl\u{e5}b\u{e6}r") + "--abc--";
    let mut reader = form(&bytes, limits);
    let title = reader.next_blocking().unwrap().unwrap();
    let error = title.collect_blocking(BodyLimit(7)).unwrap_err();
    assert!(matches!(
        error,
        BodyError::MultipartLimit {
            part: Some(std::num::NonZeroUsize::MIN),
            limit: Bound::Collection
        }
    ));
    assert!(matches!(
        reader.next_blocking(),
        Err(BodyError::MultipartLimit {
            part: Some(std::num::NonZeroUsize::MIN),
            limit: Bound::Collection
        })
    ));
    let kind = "Content-Type: multipart/form-data; boundary=abc\r\n";
    let mut data = bytes.into_bytes();
    let at = data.iter().position(|b| *b == 0xc3).unwrap();
    data[at] = 0xff;
    let mut req = Request::new(head(kind), data).unwrap();
    let mut reader = req.multipart(limits).unwrap();
    let title = reader.next_blocking().unwrap().unwrap();
    for error in [
        title.text_blocking(BodyLimit(8)).unwrap_err(),
        reader.next_blocking().unwrap_err(),
    ] {
        assert!(
            matches!(error, BodyError::Content(of @ straumr_server::ContentError::Multipart{part: Some(std::num::NonZeroUsize::MIN), problem:straumr_server::MultipartProblem::Text}) if of.format() == Format::Body(straumr_server::BodyFormat::Multipart))
        );
    }
    let small = multipart::Limits {
        part: BodyLimit(9),
        ..limits
    };
    let mut reader = form(&(part("a", &"x".repeat(10)) + "--abc--"), small);
    drop(reader.next_blocking().unwrap().unwrap());
    assert!(matches!(
        reader.next_blocking(),
        Err(BodyError::MultipartLimit {
            part: Some(std::num::NonZeroUsize::MIN),
            limit: Bound::Part
        })
    ));
}
/// On the server whose thread waits for the client itself if it may, and has another
/// one do that if not. The two ways take turns, and the client is late every time.
#[cfg(feature = "multipart")]
#[test]
fn a_form_can_be_read_in_both_ways_by_turns() {
    use std::{
        cell::Cell,
        io::{Read as _, Write as _},
        sync::mpsc,
    };
    use straumr_test_host::AskedClock;
    use straumr_test_wait::patience;

    // Only a clock query inside next_blocking on the handler thread counts.
    // Each piece ends exactly at the end of the headers, so the upload pump
    // has no bytes left when it consults the clock for the next read.
    thread_local! {
        static READING: Cell<bool> = const { Cell::new(false) };
    }
    let (asked, asks) = mpsc::channel();
    let blocking = asked.clone();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(1 << 10),
        straumr_server::web::Handler::blocking(move |mut req| {
            let mut form = req.multipart(multipart::Limits::default())?;
            let mut names = String::new();
            for turn in 0.. {
                let part = if turn % 2 == 0 {
                    READING.set(true);
                    let part = form.next_blocking()?;
                    assert!(!READING.get());
                    part
                } else {
                    let mut next = std::pin::pin!(form.next());
                    assert!(block_on(futures_lite::future::poll_once(next.as_mut())).is_none());
                    asked.send(()).unwrap();
                    block_on(next)?
                };
                let Some(part) = part else { break };
                names.push_str(&part.name);
            }
            Ok::<_, straumr_server::BodyError>(Response::text(
                straumr_server::FinalStatus::OK,
                &names,
            ))
        }),
    );
    let part = |name: &str| format!("--abc\r\nContent-Disposition: form-data; name={name}\r\n\r\n");
    let pieces = [
        part("a"),
        format!("x\r\n{}", part("b")),
        format!("x\r\n{}", part("c")),
        format!("x\r\n{}", part("d")),
        "x\r\n--abc--".into(),
    ];
    let mut server = blocking::Server::new(app);
    server.config.transport.clocks.monotonic =
        Some(straumr_base::Shared::new(AskedClock::new(move || {
            if READING.replace(false) {
                blocking.send(()).unwrap();
            }
        })));
    let running = Running::start(server);
    let mut peer = running.connect();
    let length: usize = pieces.iter().map(String::len).sum();
    write!(
        peer,
        "POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: {length}\r\n\
         Content-Type: multipart/form-data; boundary=abc\r\n\r\n"
    )
    .unwrap();
    for piece in pieces {
        asks.recv_timeout(patience()).unwrap();
        peer.write_all(piece.as_bytes()).unwrap();
    }
    let mut out = String::new();
    peer.read_to_string(&mut out).unwrap();
    assert!(
        out.starts_with("HTTP/1.1 200 ") && out.ends_with("\r\n\r\nabcd"),
        "{out}"
    );
    running.finish();
}
/// The head and the captures are still there beside the form.
#[cfg(feature = "multipart")]
#[test]
fn a_form_needs_its_type_and_a_boundary() {
    use straumr_server::BodyError;
    for (kind, status) in [
        ("multipart/form-data; boundary=abc", None),
        (
            "Multipart/Form-Data; charset=utf-8; Boundary=\"abc\";",
            None,
        ),
        ("", Some(415)),
        ("text/plain; boundary=abc", Some(415)),
        ("multipart/mixed; boundary=abc", Some(415)),
        ("multipart/form-data; boundary=", Some(415)),
        ("multipart/form-data; boundary = abc", Some(415)),
        ("multipart/form-data; boundary=\"a\tc\"", Some(400)),
        ("multipart/form-data", Some(400)),
        ("multipart/form-data; boundary=\"\"", Some(400)),
        ("multipart/form-data; boundary=abc; boundary=abc", Some(400)),
    ] {
        let data = b"--abc--".to_vec();
        let mut req = Request::new(head(&format!("Content-Type: {kind}\r\n")), data).unwrap();
        let made = req.multipart(multipart::Limits::default());
        assert_eq!(req.head().path(), "/path");
        match (made, status) {
            (Ok(mut form), None) => assert!(form.next_blocking().unwrap().is_none(), "{kind}"),
            (Err(error), Some(status)) => {
                assert_eq!(error.status(), status, "{kind}");
                let own = matches!(error, BodyError::Content(_));
                assert_eq!(own, status == 400, "{kind}");
                // Nothing was read for that.
                assert_eq!(
                    block_on(req.body().collect(BodyLimit(7))).unwrap(),
                    b"--abc--"
                );
            }
            (made, _) => panic!("{kind}: {}", made.is_ok()),
        }
    }
}
#[cfg(feature = "multipart")]
#[test]
fn multipart_limits() {
    use multipart::*;
    let parse = |data: &str, limits: Limits| {
        block_on(async {
            let mut form = form(data, limits);
            let mut data: Vec<u8> = vec![];
            let read = async {
                while let Some(mut part) = form.next().await? {
                    while let Some(piece) = part.data().await? {
                        assert!(!piece.is_empty());
                        data.extend(piece);
                    }
                    // It says so again, though another part may be there.
                    assert!(part.data().await?.is_none());
                    assert!(part.collect(BodyLimit(0)).await?.is_empty());
                }
                Ok::<_, straumr_server::BodyError>(())
            };
            if let Err(error) = read.await {
                let again = form.next().await.unwrap_err();
                assert_eq!(format!("{again:?}"), format!("{error:?}"));
                return Err(error);
            }
            assert!(form.next().await.unwrap().is_none());
            Ok(data)
        })
    };
    let limits = Limits::default();
    let sample = "--abc\r\nContent-Disposition: form-data; name=\"n\"; filename=\"../file;a\"\r\n\r\nfirst\r\n--abcXY\r\n--abc\r\nContent-Disposition: form-data; name=b\r\n\r\nlast\r\n--abc--\r\n";
    assert_eq!(parse(sample, limits).unwrap(), b"first\r\n--abcXYlast");
    for (l, expected, ordinal) in [
        (
            Limits {
                parts: PartCount(1),
                ..limits
            },
            Bound::Parts,
            2,
        ),
        (
            Limits {
                part: BodyLimit(3),
                ..limits
            },
            Bound::Part,
            1,
        ),
        (
            Limits {
                header: HeaderBytes(10),
                ..limits
            },
            Bound::Header,
            1,
        ),
        (
            Limits {
                total: BodyLimit(10),
                ..limits
            },
            Bound::Total,
            1,
        ),
    ] {
        let error = parse(sample, l).unwrap_err();
        assert_eq!(error.status(), 413);
        assert!(
            matches!(error, straumr_server::BodyError::MultipartLimit {part,limit} if part == std::num::NonZeroUsize::new(ordinal) && limit == expected),
            "{error:?}"
        );
    }
    // What is within the limit is looked at first, however much comes in one read.
    let within = |data: &str, total| {
        parse(
            data,
            Limits {
                total: BodyLimit(total),
                ..limits
            },
        )
    };
    let error = within("--abX and a lot more", 7).unwrap_err();
    assert!(matches!(error, straumr_server::BodyError::Content(_)));
    assert_eq!(within("--abc--\r\n", 9).unwrap(), b"");
    for total in [0, 8] {
        let error = within("--abc--\r\n", total).unwrap_err();
        assert!(matches!(
            error,
            straumr_server::BodyError::MultipartLimit {
                limit: Bound::Total,
                ..
            }
        ));
    }
    for data in [
        // Behind a later boundary white space is no more content than behind
        // the first.
        sample.replacen("--abc\r\n", "--abc \r\n", 1),
        sample.replace("\r\n--abc\r\n", "\r\n--abc \r\n"),
        sample.replace("\r\n--abc\r\n", "\r\n--abc\t\r\n"),
        sample.replace("name=b", "name=b; name=a"),
        sample.replace("last", "last\r\n--abc--"),
        sample.replace("--abc--", "--abc"),
        sample.replace("name=b", "name=b\r\nContent-Type: multipart/mixed"),
    ] {
        let error = parse(&data, limits).unwrap_err();
        assert!(matches!(error, straumr_server::BodyError::Content(_)));
    }
    assert_eq!(parse("--abc--\r\n", limits).unwrap(), b"");
    // Behind `form-data`: what the reader makes of it, or that it refuses it.
    for (params, names) in [
        (
            "name=a; filename=b; filename*=UTF-8''c",
            Some(("a", Some("b"))),
        ),
        (
            "filename*=UTF-8''c; name=a; filename=b",
            Some(("a", Some("b"))),
        ),
        ("name=a; filename*=UTF-8''c", Some(("a", None))),
        ("name=a; name*=UTF-8''b; NAME*=c", Some(("a", None))),
        (
            "name=a; x=\"b; filename=c\"; filename=d; x=e",
            Some(("a", Some("d"))),
        ),
        ("Name=a; FileName=\"\"", Some(("a", Some("")))),
        // As browsers write them.
        (
            "name=\"a\\\"; filename=\"C:\\b\\\"",
            Some(("a\\", Some("C:\\b\\"))),
        ),
        (
            "name=\"a%22; filename=%22x\"; filename=\"%0D%0A%\"",
            Some(("a%22; filename=%22x", Some("%0D%0A%"))),
        ),
        ("name=\"a\\\"b\"", None),
        ("name*=UTF-8''b", None),
        ("name=a; NAME=b", None),
        ("name=a; name=\"\"", None),
        ("name=\"\"; name=a", None),
        ("name=a; filename=b; FILENAME=c", None),
        ("name=a; filename=\"\"; filename=c", None),
        ("name=a; x=\"b", None),
        ("name=a; x = b", None),
        ("name=a; x", None),
    ] {
        let data = format!("--abc\r\nContent-Disposition: form-data; {params}\r\n\r\n\r\n--abc--");
        let mut form = form(&data, limits);
        let made = match form.next_blocking() {
            Ok(part) => {
                let part = part.unwrap();
                Some((part.name.clone(), part.filename.clone()))
            }
            Err(error) => {
                assert!(
                    matches!(error, straumr_server::BodyError::Content(of) if of.is_malformed())
                );
                None
            }
        };
        let names = names.map(|(name, file)| (name.to_owned(), file.map(str::to_owned)));
        assert_eq!(made, names, "{params}");
    }
    assert!(
        parse(
            &sample.replace("name=b", "name=b\r\nContent-Transfer-Encoding: base64"),
            limits
        )
        .is_err()
    );
    // The boundary comes to be where one read of the form ends.
    for n in straumr_server::BLOCK - 110..straumr_server::BLOCK {
        let s = sample.replace("first", &"a".repeat(n));
        assert_eq!(parse(&s, limits).unwrap().len(), n + 13);
    }
}

#[cfg(feature = "multipart")]
#[test]
fn web_contract_multipart_debug_shows_only_lengths() {
    let data = "--abc\r\nContent-Disposition: form-data; name=field; filename=photo.png\r\nContent-Type: image/png\r\n\r\ncontents\r\n--abc--";
    let mut form = form(data, multipart::Limits::default());
    let part = form.next_blocking().unwrap().unwrap();
    assert_eq!(part.raw_content_type.as_deref(), Some("image/png"));
    assert_eq!(
        format!("{part:?}"),
        "Part { name_len: 5, filename_len: Some(9), raw_content_type_len: Some(9), .. }"
    );
}

#[cfg(feature = "multipart")]
#[test]
fn multipart_matches_the_whole_body_reading() {
    use straumr_test_wire::multipart::{self as plain, End};
    let limits = multipart::Limits::default();
    let bounds = plain::Limits {
        parts: limits.parts.0,
        header: limits.header.0,
        part: limits.part.0,
        total: limits.total.0,
    };
    for name in [
        "x",
        "!#$%&'*+-.^_\u{60}|~",
        "\"a;b\"",
        "\"a\\\"",
        "\"a\\\"b\"",
        "\"%22\\b\"",
        "a b",
        "a:b",
        "",
    ] {
        let wire = format!(
            "--abc\r\nContent-Disposition: form-data; name={name}; filename=\"a;b\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--abc--\r\n"
        );
        let expected = plain::read(wire.as_bytes(), "abc", bounds, |_| {
            plain::Collection::default()
        });
        let mut reader = form(&wire, limits);
        if expected.end == End::Malformed {
            assert!(reader.next_blocking().is_err(), "{name}");
            continue;
        }
        assert_eq!(expected.end, End::Good);
        for item in expected.parts {
            let part = reader.next_blocking().unwrap().unwrap();
            assert_eq!(part.name, item.head.name);
            assert_eq!(part.filename, item.head.filename);
            assert_eq!(part.raw_content_type, item.head.content_type);
            assert_eq!(part.collect_blocking(BodyLimit(5)).unwrap(), item.content);
        }
        assert!(reader.next_blocking().unwrap().is_none());
    }
}
