use super::*;

/// What a layer saw: the status, how the upload failed, the handler's error.
type Seen = (u16, Option<BodyError>, Option<ErrorKind>);

/// The cap of every handler that reads.
const CAP: u64 = 256;

/// `json`, `form` and `multipart`, sync and async, and what a layer sees.
fn formats(seen: mpsc::Sender<Seen>) -> App {
    let mut app = App::default();
    app.routes.layer(move |req, next| {
        let seen = seen.clone();
        async move {
            let reply = next.run(req).await;
            if reply.response().status() != 200 {
                let error = reply.outcome().failure().map(io::Error::kind);
                let status = reply.response().status().as_u16();
                seen.send((status, reply.outcome().upload.cloned(), error))
                    .unwrap();
            }
            reply
        }
    });
    type Fields = HashMap<String, String>;
    app.routes.add(
        Method::GET,
        "/ok",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { ok() }),
    );
    app.routes.add(
        Method::POST,
        "/json",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::future(|mut req| async move {
            let fields: Fields = req.json(BodyLimit(CAP)).await?;
            Ok::<_, BodyError>(ok().body(fields.len().to_string().into_bytes()))
        }),
    );
    app.routes.add(
        Method::POST,
        "/sync-json",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::blocking(|mut req| {
            let fields: Fields = req.json_blocking(BodyLimit(CAP))?;
            io::Result::Ok(ok().body(fields.len().to_string().into_bytes()))
        }),
    );
    // Any bytes are a form of some kind, so this one asks for more.
    type Numbers = HashMap<String, u32>;
    app.routes.add(
        Method::POST,
        "/form",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::future(|mut req| async move {
            let fields: Numbers = req.form(BodyLimit(CAP)).await?;
            io::Result::Ok(ok().body(fields.len().to_string().into_bytes()))
        }),
    );
    app.routes.add(
        Method::POST,
        "/sync-form",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::blocking(|mut req| {
            let fields: Numbers = req.form_blocking(BodyLimit(CAP))?;
            Ok::<_, BodyError>(ok().body(fields.len().to_string().into_bytes()))
        }),
    );
    let limits = Limits {
        total: BodyLimit(CAP),
        ..Limits::default()
    };
    app.routes.add(
        Method::POST,
        "/multipart",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::future(move |mut req| async move {
            let mut form = req.multipart(limits)?;
            while form.next().await?.is_some() {}
            Ok::<_, BodyError>(ok())
        }),
    );
    app.routes.add(
        Method::POST,
        "/sync-multipart",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::blocking(move |mut req| {
            let mut form = req.multipart(limits)?;
            while form.next_blocking()?.is_some() {}
            io::Result::Ok(ok())
        }),
    );
    // Its kind says nothing about the client.
    app.routes.add(
        Method::POST,
        "/own",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::future(|req| async {
            req.body().collect(BodyLimit(CAP)).await?;
            Err::<Response, _>(io::Error::new(ErrorKind::InvalidData, "a broken database"))
        }),
    );
    app
}

fn post(path: &str, framing: &str, body: &str) -> Vec<u8> {
    let kind = match path.rsplit(['/', '-']).next().unwrap() {
        "json" => "Content-Type: application/json\r\n",
        "form" => "Content-Type: application/x-www-form-urlencoded\r\n",
        "multipart" => "Content-Type: multipart/form-data; boundary=b\r\n",
        _ => "",
    };
    format!("POST {path} HTTP/1.1\r\nHost: a\r\n{kind}{framing}\r\n\r\n{body}{GET}").into_bytes()
}
fn sized(path: &str, body: &str) -> Vec<u8> {
    post(path, &format!("Content-Length: {}", body.len()), body)
}

#[test]
fn returned_body_errors_keep_their_status_through_io() {
    for (error, status) in [
        (
            BodyError::Receive(straumr_server::ReceiveError::TooLarge),
            413,
        ),
        (BodyError::Unavailable, 500),
    ] {
        let wrapped = io::Error::from(error.clone());
        for reply in [Reply::from(error), Reply::from(wrapped)] {
            assert_eq!(reply.response().status(), status);
            assert_eq!(
                BodyError::of(reply.outcome().failure().unwrap())
                    .unwrap()
                    .status(),
                status
            );
            assert!(reply.outcome().refusal().is_none());
        }
    }
    // That there was no room is no error of the body.
    let thread = BodyError::NoThread(Arc::new(io::Error::other("no thread")));
    for reply in [
        Reply::from(thread.clone()),
        Reply::from(io::Error::from(thread)),
    ] {
        assert_eq!(reply.response().status(), 503);
        assert!(matches!(
            reply.outcome().refusal(),
            Some(web::Refusal::Upload(_))
        ));
        assert!(reply.outcome().failure().is_none());
    }
}

#[test]
fn a_body_gives_the_status_that_says_whose_fault_it_was() {
    const PART: &str = "--b\r\nContent-Disposition: form-data; name=n\r\n\r\n";
    const QUOTED: &str = "secret";
    let bad = |path: &str| match path.rsplit(['/', '-']).next().unwrap() {
        // Neither the form nor the type it is read as.
        "json" => format!("{{\"a\":\n [\"{QUOTED}\"]}}"),
        "form" => format!("a={QUOTED}"),
        _ => format!("--{QUOTED}--\r\n"),
    };
    let paths = [
        "/json",
        "/sync-json",
        "/multipart",
        "/sync-multipart",
        "/form",
        "/sync-form",
    ];
    for &driver in crate::drivers::WebListener::ALL {
        let tokio = driver == crate::drivers::WebListener::TokioServer;
        for path in paths {
            let run = |wire: Vec<u8>, stay: bool| {
                let (tx, seen) = mpsc::channel();
                let set = move |config: &mut Config| {
                    if stay {
                        config.upload_timeout = straumr_base::time::Timeout::After(SHORT);
                    }
                };
                let (out, events) =
                    serve(tokio, formats(tx), set, move |addr| ask(addr, &wire, stay));
                let seen: Vec<_> = seen.iter().collect();
                assert!(seen.len() <= 1, "{path}");
                let failed = failures(events);
                for (_, cause, error) in &failed {
                    assert!(!format!("{error:?} {error} {cause:?}").contains(QUOTED));
                }
                let causes: Vec<_> = failed.iter().map(|f| (f.0, f.1)).collect();
                (out, seen.into_iter().next(), causes, failed)
            };
            let status = |out: &str| out[9..12].parse::<u16>().unwrap();
            let kept = |out: &str| out.matches("HTTP/1.1 ").count() == 2;
            let at = format!("{path} tokio={tokio}");

            let (out, seen, causes, failed) = run(sized(path, &bad(path)), false);
            assert_eq!(status(&out), 400, "{at}: {out}");
            assert!(kept(&out), "all of it was read, {at}: {out}");
            let (seen, upload, error) = seen.unwrap();
            assert_eq!((seen, error), (400, Some(ErrorKind::InvalidData)), "{at}");
            assert!(upload.is_none(), "{at}");
            assert_eq!(causes, [(Phase::Handler, FailureCause::Content)], "{at}");
            let Some(BodyError::Content(content)) = BodyError::of(&failed[0].2) else {
                panic!("{at}")
            };
            let json = path.ends_with("json");
            assert_eq!(content.line(), json.then_some(2), "{at}");
            let format = match path.rsplit(['/', '-']).next().unwrap() {
                "json" => Format::Body(straumr_server::BodyFormat::Json),
                "form" => Format::Body(straumr_server::BodyFormat::Form),
                _ => Format::Body(straumr_server::BodyFormat::Multipart),
            };
            assert_eq!(content.format(), format, "{at}");

            let long = "x".repeat(4096);
            let body = if path.ends_with("multipart") {
                format!("{PART}{long}")
            } else {
                long
            };
            let (out, seen, causes, _) = run(sized(path, &body), false);
            assert_eq!((status(&out), kept(&out)), (413, false), "{at}: {out}");
            let (seen, upload, _) = seen.unwrap();
            assert_eq!(seen, 413, "{at}");
            // The reader's own limits are no failure of the upload, but most of
            // it is left all the same.
            assert_eq!(upload.is_none(), path.ends_with("multipart"), "{at}");
            assert_eq!(causes[0], (Phase::Handler, FailureCause::Limit), "{at}");

            let chunked = "Transfer-Encoding: chunked";
            let (out, seen, causes, _) = run(post(path, chunked, "Z\r\n"), false);
            assert_eq!((status(&out), kept(&out)), (400, false), "{at}: {out}");
            assert!(
                matches!(seen, Some((400, Some(BodyError::Receive(straumr_server::ReceiveError::Peer(peer))), _)) if !matches!(peer, straumr_server::HttpRule::OverLimit(_))),
                "{at}"
            );
            let malformed = |cause| matches!(cause, FailureCause::Peer(peer) if !matches!(peer, straumr_server::HttpRule::OverLimit(_)));
            assert!(
                causes.len() == 2 && causes.iter().all(|c| malformed(c.1)),
                "{at}"
            );

            // Nothing of it was asked for, so a client that waits keeps it.
            let expects = "Expect: 100-continue\r\nContent-Length: 9";
            let other = String::from_utf8(post(path, expects, "")).unwrap();
            let other = other.replace("Content-Type: ", "Content-Type: text/plain, ");
            let (out, seen, causes, _) = run(other.into_bytes(), false);
            assert_eq!(status(&out), 415, "{at}: {out}");
            assert!(!out.contains("100 Continue"), "{at}: {out}");
            let (seen, upload, error) = seen.unwrap();
            assert_eq!((seen, error), (415, Some(ErrorKind::InvalidData)), "{at}");
            assert!(upload.is_none(), "{at}");
            assert_eq!(causes, [(Phase::Handler, FailureCause::Content)], "{at}");

            let head = post(path, "Content-Length: 9999", "");
            let (out, seen, causes, _) = run(head[..head.len() - GET.len()].to_vec(), true);
            assert_eq!((status(&out), kept(&out)), (408, false), "{at}: {out}");
            let progress =
                BodyError::Receive(straumr_server::ReceiveError::Timeout(UploadLimit::Progress));
            let (seen, upload, _) = seen.unwrap();
            assert_eq!(seen, 408, "{at}");
            assert_eq!(upload.unwrap().to_string(), progress.to_string(), "{at}");
            let expected = [Phase::Handler, Phase::Body].map(|p| (p, FailureCause::Timeout));
            assert_eq!(causes, expected, "{at}");
        }
        let (tx, seen) = mpsc::channel();
        let (out, events) = serve(
            tokio,
            formats(tx),
            |_| {},
            |addr| ask(addr, &sized("/own", "x"), false),
        );
        assert!(out.starts_with("HTTP/1.1 500 "), "{out}");
        assert_eq!(out.matches("HTTP/1.1 ").count(), 2);
        let (status, upload, error) = seen.recv().unwrap();
        assert_eq!((status, error), (500, Some(ErrorKind::InvalidData)));
        assert!(upload.is_none());
        let failed = failures(events);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].1, FailureCause::Application);
        // It says so itself, and nobody prints it unasked.
        assert_eq!(failed[0].2.to_string(), "a broken database");
    }
}

#[test]
fn an_event_shows_no_text_of_the_applications_error() {
    let (tx, _seen) = mpsc::channel();
    let (_, events) = serve(
        false,
        formats(tx),
        |_| {},
        |addr| ask(addr, &sized("/own", "x"), false),
    );
    let text = format!("{events:?}");
    assert!(
        text.contains("InvalidData") && !text.contains("database"),
        "{text}"
    );
}
